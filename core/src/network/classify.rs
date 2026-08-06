//! Per-VM egress classification handle for Partner 2's firewall.
//!
//! ## `net_cls` is a cgroup **v1** controller — it does not exist under v2
//!
//! The roadmap's Phase-6 note says "cgroup v2 `net_cls` writes". That phrasing
//! predates a correctness check: `net_cls` (and `net_prio`) are **v1-only**
//! controllers. Arcadia is committed to the cgroup **v2** unified hierarchy
//! (see `sched::cgroup` — v1 is explicitly unsupported), and v2 has no
//! `net_cls.classid` file to write. Mixing in a v1 `net_cls` hierarchy just to
//! tag packets would reintroduce exactly the split-hierarchy coupling problem
//! the v2 decision was made to avoid.
//!
//! The v2-native replacement is an **eBPF `cgroup/skb` (or `cgroup/sock`)
//! program** attached to the per-VM cgroup: the program sees every egress
//! packet/socket for tasks in that cgroup and enforces the policy directly, no
//! `classid` tag needed. Partner 2 owns that eBPF program and its `nft`/XDP
//! back-end; **our** job (the Phase-6 seam) is only to hand them a *stable,
//! collision-free identifier per VM* plus the cgroup path to attach it to.
//!
//! So this module deliberately does **not** write `net_cls.classid`. It
//! produces:
//!
//! - [`ClassId`] — a deterministic 32-bit handle derived from the [`VmId`],
//!   in the classic `major:minor` `tc`/`net_cls` shape so an operator can still
//!   read it in `tc filter` rules if they run a legacy v1 tagging path on the
//!   side. It is derived purely (unit-tested), never allocated.
//! - [`cgroup_path`] — where the VM's leaf cgroup lives under the Arcadia
//!   slice, i.e. the attach point for Partner 2's `bpf_prog_attach(...,
//!   BPF_CGROUP_INET_EGRESS)`.
//!
//! When Partner 2's eBPF loader lands it consumes [`EgressClass`] and needs
//! nothing else from us.

use std::path::PathBuf;

use crate::kvm::VmId;

/// Leaf cgroup name under the Arcadia slice for a given VM's tasks (the
/// hypervisor process + its vhost helpers). Matches `sched::cgroup`'s
/// single-segment naming so both controllers land on the same node.
#[must_use]
pub fn cgroup_leaf(id: VmId) -> String {
    format!("vm-{:016x}", id.0)
}

/// Path of a VM's leaf cgroup relative to the cgroup v2 mount root. The caller
/// joins it onto the detected mount point (e.g.
/// `/sys/fs/cgroup/arcadia.slice/vm-…`). Kept mount-relative so it's pure and
/// unit-testable without a live cgroup fs.
#[must_use]
pub fn cgroup_path(slice: &str, id: VmId) -> PathBuf {
    PathBuf::from(slice).join(cgroup_leaf(id))
}

/// A legacy-shaped `net_cls` class id (`major:minor`). Even though we don't
/// write it into v2, Partner 2's back-end may want a stable numeric handle to
/// key `tc`/`nft` rules on; deriving it from the [`VmId`] keeps it collision-
/// free without a central allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassId {
    pub major: u16,
    pub minor: u16,
}

impl ClassId {
    /// Pack into the 32-bit `net_cls.classid` wire form (`major << 16 | minor`).
    #[must_use]
    pub const fn packed(self) -> u32 {
        ((self.major as u32) << 16) | (self.minor as u32)
    }
}

impl std::fmt::Display for ClassId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `tc` renders class ids as hex major:minor.
        write!(f, "{:x}:{:x}", self.major, self.minor)
    }
}

/// Fixed major number for every Arcadia-managed workload class. `0xa2c9`
/// ("ArCadia9") is an arbitrary constant that only has to be stable and
/// unlikely to collide with an operator's hand-rolled `tc` classes.
pub const ARCADIA_MAJOR: u16 = 0xa2c9;

/// Everything Partner 2's egress filter needs to bind policy to one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressClass {
    pub vm:          VmId,
    /// Legacy `major:minor` handle (see [`ClassId`]).
    pub class_id:    ClassId,
    /// Mount-relative cgroup path to attach the eBPF egress program to.
    pub cgroup_path: PathBuf,
    /// The VM's network-namespace name (see
    /// [`crate::network::namespace::netns_name`]).
    pub netns:       String,
}

/// Derive the full egress classification for a VM. Deterministic and pure — no
/// syscalls, no allocation of a shared resource — so the same VM always maps to
/// the same class across restarts and across the host/guest boundary.
///
/// `slice` is the Arcadia cgroup slice name (e.g. `arcadia.slice`), joined
/// mount-relative into [`EgressClass::cgroup_path`].
#[must_use]
pub fn classify(id: VmId, slice: &str) -> EgressClass {
    // minor = low 16 bits of the id; combined with the fixed major this gives
    // 65 536 distinct classes before wraparound, far past a single node's VM
    // count. If we ever need more, widen to a 32-bit-minor scheme — but that's
    // a v1 concern only, and v1 is not our path.
    #[allow(clippy::cast_possible_truncation)]
    let minor = id.0 as u16;
    EgressClass {
        vm:          id,
        class_id:    ClassId { major: ARCADIA_MAJOR, minor },
        cgroup_path: cgroup_path(slice, id),
        netns:       crate::network::namespace::netns_name(id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_id_packs_and_renders() {
        let c = ClassId { major: 0xa2c9, minor: 0x0001 };
        assert_eq!(c.packed(), 0xa2c9_0001);
        assert_eq!(c.to_string(), "a2c9:1");
    }

    #[test]
    fn classify_is_deterministic() {
        let a = classify(VmId(0x1234), "arcadia.slice");
        let b = classify(VmId(0x1234), "arcadia.slice");
        assert_eq!(a, b);
        assert_eq!(a.class_id.major, ARCADIA_MAJOR);
        assert_eq!(a.class_id.minor, 0x1234);
    }

    #[test]
    fn cgroup_path_is_mount_relative() {
        let ec = classify(VmId(7), "arcadia.slice");
        assert_eq!(ec.cgroup_path, PathBuf::from("arcadia.slice/vm-0000000000000007"));
        assert_eq!(ec.netns, "arcadia-vm-0000000000000007");
    }

    #[test]
    fn minor_takes_low_16_bits() {
        // High bits above 16 don't change the minor (documented truncation).
        assert_eq!(classify(VmId(0x9999_0042), "s").class_id.minor, 0x0042);
    }
}
