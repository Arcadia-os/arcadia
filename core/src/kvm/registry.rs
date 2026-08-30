//! Shared MicroVM registry — the correlation layer between the KVM service and
//! the IPC listener.
//!
//! The audit turned up the one gap that stops the pieces composing: when a
//! guest dials the host over vsock, the [`crate::ipc`] listener sees only a
//! `(peer_cid, peer_port)` — it has no way to know *which* [`VmId`] that CID
//! belongs to, so it can't route RPC replies or attribute log/leak events to a
//! workload. This registry is the missing map.
//!
//! It is deliberately **not** feature-gated on `kvm-backend`: the IPC layer
//! (built by default via `localhost`) needs the CID→VM lookup, and the KVM
//! service (built under `kvm-backend`) needs the VM→record store. Keeping the
//! type here, gate-free, is what lets both sides share one source of truth
//! instead of each inventing its own.
//!
//! Records are inserted by the KVM service the moment a launch succeeds and
//! removed on shutdown. Lookups are cheap; the guarded map is only touched on
//! launch, shutdown, and connection-accept, never on the per-frame data path.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::VmId;

/// What the registry knows about one running (or launching) guest. Grows as
/// later phases attach more per-VM state (attestation handle, settlement id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmRecord {
    pub id:         VmId,
    pub vsock_cid:  u32,
    /// Hypervisor child PID. `None` until the backend reports it (or always, in
    /// the no-backend build where nothing is spawned).
    pub child_pid:  Option<u32>,
}

/// Cheap-to-clone handle to the shared VM table. Cloning shares the same
/// underlying map (it's an `Arc`), so the KVM service and the IPC listener hold
/// clones of the *same* registry.
#[derive(Debug, Clone, Default)]
pub struct VmRegistry {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Authoritative record store, keyed by VM id.
    by_id:  HashMap<VmId, VmRecord>,
    /// Reverse index: guest CID → VM id. Maintained in lockstep with `by_id`
    /// so [`VmRegistry::vm_for_cid`] is an O(1) lookup on the accept path.
    by_cid: HashMap<u32, VmId>,
}

impl VmRegistry {
    /// Fresh, empty registry.
    #[must_use]
    pub fn new() -> Self { Self::default() }

    /// Record a launched guest. Overwrites any prior record for the same id and
    /// keeps the CID index consistent (dropping a stale CID mapping if the id
    /// is being re-registered with a different CID).
    pub fn insert(&self, record: VmRecord) {
        let mut inner = self.lock();
        let stale_cid = inner
            .by_id
            .get(&record.id)
            .filter(|old| old.vsock_cid != record.vsock_cid)
            .map(|old| old.vsock_cid);
        if let Some(cid) = stale_cid {
            inner.by_cid.remove(&cid);
        }
        inner.by_cid.insert(record.vsock_cid, record.id);
        inner.by_id.insert(record.id, record);
    }

    /// Remove a guest by id (on shutdown). Returns the record if it was present.
    /// Keeps the CID index consistent.
    pub fn remove(&self, id: VmId) -> Option<VmRecord> {
        let mut inner = self.lock();
        let record = inner.by_id.remove(&id)?;
        inner.by_cid.remove(&record.vsock_cid);
        Some(record)
    }

    /// Resolve an inbound guest CID to its VM id — the lookup the IPC accept
    /// loop needs. `None` means "no VM owns this CID": either a stale
    /// connection racing shutdown, or an unexpected peer.
    #[must_use]
    pub fn vm_for_cid(&self, cid: u32) -> Option<VmId> {
        self.lock().by_cid.get(&cid).copied()
    }

    /// Snapshot of a single record by id.
    #[must_use]
    pub fn get(&self, id: VmId) -> Option<VmRecord> {
        self.lock().by_id.get(&id).cloned()
    }

    /// Number of live records. Used by the service loop for logging + tests.
    #[must_use]
    pub fn len(&self) -> usize { self.lock().by_id.len() }

    /// Whether the registry holds no records.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.lock().by_id.is_empty() }

    /// Remove and return every record, clearing both indexes. Used by the KVM
    /// service on shutdown to tear down all still-running guests in one shot.
    #[must_use]
    pub fn drain(&self) -> Vec<VmRecord> {
        let mut inner = self.lock();
        inner.by_cid.clear();
        inner.by_id.drain().map(|(_, record)| record).collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock means a prior holder panicked mid-mutation. The map is
        // small and every mutation is a couple of infallible inserts/removes, so
        // recovering the guard is safe and strictly better than taking PID 1
        // down over a poisoned metadata table.
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u64, cid: u32) -> VmRecord {
        VmRecord { id: VmId(id), vsock_cid: cid, child_pid: Some(1000 + id as u32) }
    }

    #[test]
    fn insert_then_lookup_by_cid() {
        let reg = VmRegistry::new();
        reg.insert(rec(1, 42));
        assert_eq!(reg.vm_for_cid(42), Some(VmId(1)));
        assert_eq!(reg.get(VmId(1)).unwrap().vsock_cid, 42);
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn unknown_cid_is_none() {
        let reg = VmRegistry::new();
        reg.insert(rec(1, 42));
        assert_eq!(reg.vm_for_cid(99), None);
    }

    #[test]
    fn remove_clears_both_indexes() {
        let reg = VmRegistry::new();
        reg.insert(rec(1, 42));
        let removed = reg.remove(VmId(1)).expect("record present");
        assert_eq!(removed.vsock_cid, 42);
        assert_eq!(reg.vm_for_cid(42), None);
        assert_eq!(reg.get(VmId(1)), None);
        assert!(reg.is_empty());
    }

    #[test]
    fn remove_absent_is_none() {
        let reg = VmRegistry::new();
        assert_eq!(reg.remove(VmId(7)), None);
    }

    #[test]
    fn reinsert_with_new_cid_drops_stale_reverse_mapping() {
        let reg = VmRegistry::new();
        reg.insert(rec(1, 42));
        reg.insert(rec(1, 43)); // same id, new CID
        assert_eq!(reg.vm_for_cid(42), None, "stale CID must be dropped");
        assert_eq!(reg.vm_for_cid(43), Some(VmId(1)));
        assert_eq!(reg.len(), 1, "still one VM, not two");
    }

    #[test]
    fn clones_share_one_table() {
        let a = VmRegistry::new();
        let b = a.clone();
        a.insert(rec(5, 500));
        assert_eq!(b.vm_for_cid(500), Some(VmId(5)), "clone sees inserts");
    }
}
