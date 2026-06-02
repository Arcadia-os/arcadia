//! Daemon configuration.
//!
//! Source-of-truth precedence (highest wins):
//! 1. `--config` CLI argument.
//! 2. `/etc/arcadia/daemon.toml`.
//! 3. Compiled-in defaults (see `Default for DaemonConfig`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::audit::AuditConfig;
use crate::error::{Error, Result};
use crate::sandbox::SandboxConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub sched:    SchedConfig,
    #[serde(default)]
    pub kvm:      KvmConfig,
    #[serde(default)]
    pub ipc:      IpcConfig,
    #[serde(default)]
    pub zerocopy: ZeroCopyConfig,
    /// Defense-in-depth host-side process isolation around the hypervisor.
    /// See [`crate::sandbox`] for the layered model.
    #[serde(default)]
    pub sandbox:  SandboxConfig,
    /// BLAKE3 hash-chained evidence log. Records every VM launch/shutdown,
    /// policy violation, and credential leak. See [`crate::audit`].
    #[serde(default)]
    pub audit:    AuditConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            sched:    SchedConfig::default(),
            kvm:      KvmConfig::default(),
            ipc:      IpcConfig::default(),
            zerocopy: ZeroCopyConfig::default(),
            sandbox:  SandboxConfig::default(),
            audit:    AuditConfig::default(),
        }
    }
}

impl DaemonConfig {
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        let path = match explicit {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let default = Path::new("/etc/arcadia/daemon.toml");
                default.exists().then(|| default.to_path_buf())
            }
        };

        let Some(path) = path else { return Ok(Self::default()); };

        let text = std::fs::read_to_string(&path).map_err(Error::from)?;
        toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedConfig {
    /// cgroup v2 slice name for Arcadia-managed workloads.
    pub slice_name:   String,
    /// CPUs reserved for the orchestrator daemon (housekeeping).
    pub orchestrator_cpus: Vec<u32>,
    /// CPUs reserved for compute jobs (isolated from housekeeping noise).
    pub compute_cpus: Vec<u32>,
    /// SCHED_FIFO priority for vCPU threads. Real-time priorities require
    /// `CAP_SYS_NICE`; we drop to SCHED_OTHER if unavailable.
    pub vcpu_rt_priority: i32,
}

impl Default for SchedConfig {
    fn default() -> Self {
        Self {
            slice_name:        "arcadia.slice".into(),
            orchestrator_cpus: vec![0],
            compute_cpus:      vec![],          // populated at runtime from /sys/devices/system/cpu
            vcpu_rt_priority:  50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvmConfig {
    /// Hypervisor backend. Cloud Hypervisor is the production target.
    pub backend: HypervisorBackend,
    /// Default guest memory size in MiB.
    pub guest_mem_mib: u32,
    /// Default guest vCPU count.
    pub guest_vcpus: u32,
}

impl Default for KvmConfig {
    fn default() -> Self {
        Self {
            backend:       HypervisorBackend::CloudHypervisor,
            guest_mem_mib: 512,
            guest_vcpus:   2,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HypervisorBackend {
    CloudHypervisor,
    /// Firecracker is supported for narrow micro-bench comparison only; it can't
    /// do GPU passthrough so it will never be the production backend.
    Firecracker,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcConfig {
    /// vsock context ID assigned to the host side.
    pub host_cid:    u32,
    /// vsock port the orchestrator listens on.
    pub listen_port: u32,
}

impl Default for IpcConfig {
    fn default() -> Self {
        // VMADDR_CID_HOST is 2 by convention; we listen on 1024 to stay clear of
        // privileged port semantics that some vsock implementations enforce.
        Self { host_cid: 2, listen_port: 1024 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroCopyConfig {
    pub primary:  ZeroCopyKind,
    pub fallback: Option<ZeroCopyKind>,
    /// Per-direction queue depth (frames). 4096 mirrors what AF_XDP UMEM rings
    /// typically reserve and keeps the loopback impl honest about backpressure.
    #[serde(default = "default_queue_depth")]
    pub queue_depth: usize,
}

fn default_queue_depth() -> usize { 4096 }

impl Default for ZeroCopyConfig {
    fn default() -> Self {
        Self {
            primary:     ZeroCopyKind::AfXdp,
            fallback:    Some(ZeroCopyKind::Loopback),
            queue_depth: default_queue_depth(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ZeroCopyKind {
    /// AF_XDP socket + dma-buf hand-off. Commodity hardware default.
    AfXdp,
    /// GPUDirect RDMA. Datacenter NIC + GPU required.
    GpuDirect,
    /// In-process loopback channel — used in `--userspace` and tests so the
    /// pipeline can be exercised without any kernel features at all.
    Loopback,
}
