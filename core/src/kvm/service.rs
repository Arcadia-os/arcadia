//! KVM service actor — the launch-request loop that owns the backend.
//!
//! Phase 4 left [`crate::kvm::serve`] as a `pending()` no-op: the supervisor
//! spawned it, but it accepted no commands and never touched the [`Backend`], so
//! the whole Cloud Hypervisor path was only reachable from `bench-launch`. This
//! module closes that gap.
//!
//! The service is a classic actor: callers hold a cheap [`KvmHandle`] and send
//! [`Request`]s down an mpsc channel; the loop in [`run`] owns the single
//! `Backend` and the shared [`VmRegistry`], serialising all lifecycle
//! transitions on one task. That ordering is deliberate — VM launch/shutdown
//! touch `/run/arcadia`, the sandbox manager, and vCPU placement, and funneling
//! them through one task means no cross-launch races without a lock per
//! resource.
//!
//! ## Feature split, without a forked body
//!
//! The command loop is identical whether or not `kvm-backend` is compiled in;
//! only the "actually spawn a hypervisor" step differs. That step lives in one
//! `launch_one` / `shutdown_one` pair with two cfg'd bodies, so the actor logic
//! (channel handling, registry bookkeeping, audit, reply plumbing) is written
//! exactly once. Without `kvm-backend` a launch fails fast with a clear error
//! per request rather than the old silent forever-pending — the caller learns
//! the build can't launch, instead of hanging.

use tokio::sync::{mpsc, oneshot};
use tracing::{info, instrument, warn};

use super::registry::VmRegistry;
use super::{VmId, VmSpec};
use crate::config::KvmConfig;
use crate::error::{Error, Result};
use crate::sandbox;

/// Depth of the launch-request queue. Launches are heavyweight and rare
/// relative to the data path; a shallow queue surfaces a wedged service loop
/// fast rather than letting requests pile up unboundedly.
const REQUEST_QUEUE: usize = 32;

/// A command sent to the KVM service loop. Each carries a `oneshot` reply so the
/// caller (supervisor, `bench-launch`, or the future settlement layer) learns
/// the outcome.
pub enum Request {
    /// Launch a guest from this spec. Replies with the assigned [`VmId`].
    Launch {
        spec:  Box<VmSpec>,
        reply: oneshot::Sender<Result<VmId>>,
    },
    /// Shut a running guest down and drop it from the registry.
    Shutdown {
        id:    VmId,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Cheap-to-clone handle onto the KVM service.
///
/// Held by the supervisor and handed to any subsystem that needs to launch or
/// stop a guest. Also carries a clone of the [`VmRegistry`] so the IPC listener
/// can resolve inbound CIDs without a round-trip through the actor.
#[derive(Clone)]
pub struct KvmHandle {
    tx:       mpsc::Sender<Request>,
    registry: VmRegistry,
}

impl KvmHandle {
    /// The shared VM registry. Clone it into the IPC listener so guest
    /// connections can be correlated back to their [`VmId`].
    #[must_use]
    pub fn registry(&self) -> VmRegistry { self.registry.clone() }

    /// Request a launch and await the assigned id.
    ///
    /// # Errors
    /// [`Error::Kvm`] if the service loop has shut down, or whatever the backend
    /// launch returns (missing kernel, spawn failure, `kvm-backend` disabled).
    pub async fn launch(&self, spec: VmSpec) -> Result<VmId> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Request::Launch { spec: Box::new(spec), reply })
            .await
            .map_err(|_| Error::Kvm("kvm service is not running".into()))?;
        rx.await
            .map_err(|_| Error::Kvm("kvm service dropped the launch reply".into()))?
    }

    /// Request a shutdown and await completion.
    ///
    /// # Errors
    /// [`Error::Kvm`] if the service loop has shut down, or whatever the backend
    /// shutdown returns.
    pub async fn shutdown(&self, id: VmId) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Request::Shutdown { id, reply })
            .await
            .map_err(|_| Error::Kvm("kvm service is not running".into()))?;
        rx.await
            .map_err(|_| Error::Kvm("kvm service dropped the shutdown reply".into()))?
    }
}

/// Build the service: returns the caller handle and the future to spawn.
///
/// The handle can be cloned and distributed before the loop is even spawned,
/// which is what lets the supervisor hand the registry to the IPC task up front.
#[must_use]
pub fn channel(cfg: KvmConfig, sandbox: sandbox::Manager) -> (KvmHandle, Service) {
    let (tx, rx) = mpsc::channel(REQUEST_QUEUE);
    let registry = VmRegistry::new();
    let handle = KvmHandle { tx, registry: registry.clone() };
    let service = Service { cfg, sandbox, rx, registry };
    (handle, service)
}

/// Owned half of the service: the receiver end plus everything a launch needs.
/// Move it onto a task and call [`Service::run`].
pub struct Service {
    cfg:      KvmConfig,
    sandbox:  sandbox::Manager,
    rx:       mpsc::Receiver<Request>,
    registry: VmRegistry,
}

impl Service {
    /// Drive the command loop until every [`KvmHandle`] is dropped (the channel
    /// closes) or the task is aborted. On shutdown, best-effort tears down any
    /// still-running guests so we don't leak hypervisor processes.
    #[instrument(skip_all, fields(backend = ?self.cfg.backend))]
    pub async fn run(mut self) -> anyhow::Result<()> {
        info!(
            kvm_backend = cfg!(feature = "kvm-backend"),
            sandbox_enabled = self.sandbox.config().enabled,
            "kvm service: command loop up",
        );

        // The backend is constructed once, up front, and reused for every
        // launch. Under `kvm-backend` this is the real Cloud Hypervisor driver;
        // otherwise it's the zero-sized `()` slot and launches fail fast — hence
        // the unit-value binding in the default build.
        #[cfg_attr(not(feature = "kvm-backend"), allow(clippy::let_unit_value))]
        let backend = self.build_backend();

        while let Some(req) = self.rx.recv().await {
            match req {
                Request::Launch { spec, reply } => {
                    let outcome = self.launch_one(&backend, *spec).await;
                    // The caller may have gone away; that's fine — the launch
                    // already happened and the registry is the source of truth.
                    let _ = reply.send(outcome);
                }
                Request::Shutdown { id, reply } => {
                    let outcome = self.shutdown_one(&backend, id).await;
                    let _ = reply.send(outcome);
                }
            }
        }

        info!(live = self.registry.len(), "kvm service: channel closed, draining guests");
        self.drain(&backend).await;
        Ok(())
    }

    /// Tear down every still-registered guest on service exit. `registry.drain`
    /// empties the table up front so we hold no lock across the awaits.
    async fn drain(&self, backend: &BackendSlot) {
        for record in self.registry.drain() {
            if let Err(e) = self.shutdown_backend(backend, record.id).await {
                warn!(vm = record.id.0, error = %e, "drain: shutdown failed");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Backend seam: one pair of cfg'd bodies, so the actor loop above is gate-free.
// ---------------------------------------------------------------------------

#[cfg(feature = "kvm-backend")]
type BackendSlot = super::ch::Backend;

/// Placeholder backend for builds without `kvm-backend`. Zero-sized; its
/// presence keeps `Service::run`'s signature identical across feature combos.
#[cfg(not(feature = "kvm-backend"))]
type BackendSlot = ();

impl Service {
    #[cfg(feature = "kvm-backend")]
    fn build_backend(&self) -> BackendSlot {
        super::ch::Backend::new(self.cfg.clone(), self.sandbox.clone())
    }

    // Signature must mirror the `kvm-backend` variant (takes `&self`, not const)
    // so `run` calls it uniformly; the no-backend body is genuinely empty.
    #[cfg(not(feature = "kvm-backend"))]
    #[allow(clippy::unused_self, clippy::missing_const_for_fn)]
    fn build_backend(&self) -> BackendSlot {}

    /// Launch one guest and register it. Backend-specific spawn is the only
    /// gated part; the registry bookkeeping is shared.
    #[cfg(feature = "kvm-backend")]
    async fn launch_one(&self, backend: &BackendSlot, spec: VmSpec) -> Result<VmId> {
        use super::Hypervisor;
        let id = spec.id;
        let handle = backend.launch(spec).await?;
        self.registry.insert(super::registry::VmRecord {
            id:        handle.id,
            vsock_cid: handle.vsock_cid,
            child_pid: Some(handle.child_pid),
        });
        info!(vm = id.0, cid = handle.vsock_cid, pid = handle.child_pid, "guest launched + registered");
        Ok(id)
    }

    #[cfg(not(feature = "kvm-backend"))]
    #[allow(clippy::unused_async)] // signature must match the gated variant
    async fn launch_one(&self, _backend: &BackendSlot, spec: VmSpec) -> Result<VmId> {
        let _ = &self.sandbox; // held for the real build; acknowledged here
        warn!(vm = spec.id.0, "launch requested but kvm-backend is disabled");
        Err(Error::Kvm(
            "cannot launch: rebuild with --features kvm-backend (needs /dev/kvm + cloud-hypervisor)".into(),
        ))
    }

    async fn shutdown_one(&self, backend: &BackendSlot, id: VmId) -> Result<()> {
        // Drop from the registry first so no new inbound connection resolves to
        // a VM we're tearing down, then ask the backend to stop it.
        self.registry.remove(id);
        self.shutdown_backend(backend, id).await
    }

    #[cfg(feature = "kvm-backend")]
    async fn shutdown_backend(&self, backend: &BackendSlot, id: VmId) -> Result<()> {
        use super::Hypervisor;
        backend.shutdown(id).await
    }

    #[cfg(not(feature = "kvm-backend"))]
    #[allow(clippy::unused_async)]
    async fn shutdown_backend(&self, _backend: &BackendSlot, _id: VmId) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> KvmConfig { KvmConfig::default() }

    fn test_sandbox() -> sandbox::Manager {
        // A disabled sandbox + tracing-only audit — no filesystem side effects.
        let audit = crate::audit::AuditLogger::open(&crate::audit::AuditConfig {
            log_path:  None,
            buffer_mb: 1,
        })
        .expect("tracing-only audit opens");
        let mut scfg = crate::sandbox::SandboxConfig::default();
        scfg.enabled = false;
        sandbox::Manager::new(scfg, audit)
    }

    #[tokio::test]
    async fn handle_exposes_shared_registry() {
        let (handle, service) = channel(test_cfg(), test_sandbox());
        let reg = handle.registry();
        // Registry starts empty and is the same table the service holds.
        assert!(reg.is_empty());
        drop(handle); // closes the channel so run() returns
        service.run().await.expect("service exits cleanly when channel closes");
    }

    /// Without `kvm-backend`, a launch must fail fast with a clear message —
    /// never hang. This is the regression guard against the old `pending()`.
    #[cfg(not(feature = "kvm-backend"))]
    #[tokio::test]
    async fn launch_without_backend_fails_fast() {
        use crate::kvm::{VmId, VmSpec};
        let (handle, service) = channel(test_cfg(), test_sandbox());
        let task = tokio::spawn(service.run());

        let spec = VmSpec {
            id:         VmId(1),
            vcpus:      1,
            memory_mib: 128,
            kernel:     std::path::PathBuf::from("/nonexistent"),
            rootfs:     None,
            vsock_cid:  3,
        };
        let err = handle.launch(spec).await.expect_err("must error, not hang");
        assert!(
            err.to_string().contains("kvm-backend"),
            "error should name the missing feature: {err}"
        );
        // Registry stays empty on a failed launch.
        assert!(handle.registry().is_empty());

        drop(handle);
        task.await.expect("join").expect("clean exit");
    }
}
