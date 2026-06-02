//! KVM MicroVM lifecycle.
//!
//! Target backend: **Cloud Hypervisor**. Picked over Firecracker because it
//! supports PCI passthrough (needed for GPUs) and SEV-SNP attestation (Month 4+).
//! Both expose the same `rust-vmm` crate surface, so the trait below can grow a
//! Firecracker impl later for narrow benchmark comparison.
//!
//! This module is feature-gated on `kvm-backend` so `cargo check` works on dev
//! machines without `/dev/kvm` access during scaffolding.

use async_trait::async_trait;
use tracing::{info, warn};

use crate::{config::KvmConfig, error::Result, sandbox};

/// Stable identifier for a managed MicroVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VmId(pub u64);

/// MicroVM spec assembled by the orchestrator and passed to the backend.
#[derive(Debug, Clone)]
pub struct VmSpec {
    pub id:           VmId,
    pub vcpus:        u32,
    pub memory_mib:   u32,
    /// Path to the guest kernel image (Linux bzImage or PVH).
    pub kernel:       std::path::PathBuf,
    /// Optional initrd / rootfs image.
    pub rootfs:       Option<std::path::PathBuf>,
    /// vsock CID assigned to this guest.
    pub vsock_cid:    u32,
}

/// Backend abstraction so we can swap Cloud Hypervisor ↔ Firecracker without
/// touching the supervisor.
#[async_trait]
pub trait Hypervisor: Send + Sync {
    async fn launch(&self, spec: VmSpec) -> Result<VmHandle>;
    async fn shutdown(&self, id: VmId) -> Result<()>;
}

/// Opaque handle returned by `launch`. Internally holds the API socket path or
/// the in-process vmm instance, depending on backend.
pub struct VmHandle {
    pub id: VmId,
}

/// Long-running service task: accepts launch/shutdown commands over an internal
/// channel and drives the backend. Spawned by the supervisor.
///
/// `sandbox` is held for the lifetime of the service because every launch
/// request first asks the manager for a [`crate::sandbox::Prepared`] before
/// the hypervisor is spawned. The handle is cheap to clone, so a per-request
/// `clone()` is fine.
pub async fn serve(cfg: KvmConfig, sandbox: sandbox::Manager) -> anyhow::Result<()> {
    info!(
        backend = ?cfg.backend,
        sandbox_enabled = sandbox.config().enabled,
        sandbox_strict  = sandbox.config().strict,
        "kvm service starting (stub)",
    );
    if !cfg!(feature = "kvm-backend") {
        warn!("kvm-backend feature disabled — running as a no-op service");
    }
    // Hold the sandbox manager alive even though the stub doesn't launch
    // anything yet. Once the real Cloud Hypervisor backend lands, this loop
    // will receive `VmSpec`s and call `sandbox.prepare(...)` per launch.
    let _ = &sandbox;
    futures::future::pending::<()>().await;
    Ok(())
}
