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

use crate::error::Result;

pub mod bench;
#[cfg(feature = "kvm-backend")]
pub mod ch;
pub mod placement;
pub mod registry;
pub mod service;

pub use registry::{VmRecord, VmRegistry};
pub use service::{KvmHandle, Service};

/// Stable identifier for a managed MicroVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize)]
pub struct VmId(pub u64);
/// MicroVM spec assembled by the orchestrator and passed to the backend.
#[derive(Debug, Clone, serde::Deserialize)]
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

/// Handle returned by `launch`. Carries everything the supervisor needs to
/// talk to, place, and later tear down a running guest:
///
/// - `api_socket` — the Cloud Hypervisor REST control socket for this VM.
/// - `child_pid` — the hypervisor process PID (the sandbox re-exec child), used
///   for reaping and for `kvm::placement` to find the vCPU threads under it.
/// - `vsock_cid` — the guest's assigned context id, so the IPC layer can
///   correlate an inbound vsock connection back to its VM.
/// - `netns` — the per-VM network namespace name (Phase 6). `Some` once the
///   guest has been placed in its own firewall-ready netns; `None` when netns
///   provisioning was skipped (non-Linux, or provisioning failed non-fatally).
///   Partner 2's egress firewall attaches policy to this namespace by name.
pub struct VmHandle {
    pub id:         VmId,
    pub api_socket: std::path::PathBuf,
    pub child_pid:  u32,
    pub vsock_cid:  u32,
    pub netns:      Option<String>,
}

/// Build the KVM service. Returns the caller [`KvmHandle`] (clone it to launch
/// guests or hand the [`VmRegistry`] to the IPC listener) and the [`Service`]
/// future the supervisor spawns on its own task.
///
/// Splitting construction from running is what lets the supervisor distribute
/// the handle — in particular the shared registry — to other tasks *before* the
/// command loop starts. `sandbox` is owned by the service for its lifetime:
/// every launch asks the manager for a [`crate::sandbox::Prepared`] before the
/// hypervisor is spawned.
///
/// This replaces the old `serve` no-op: the returned service actually accepts
/// launch/shutdown commands and drives the [`ch::Backend`] (under `kvm-backend`)
/// or fails launches fast with a clear message (without it) — never the former
/// silent forever-pending.
#[must_use]
pub fn service(
    cfg: crate::config::KvmConfig,
    sandbox: crate::sandbox::Manager,
) -> (KvmHandle, Service) {
    service::channel(cfg, sandbox)
}
