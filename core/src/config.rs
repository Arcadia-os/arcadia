//! Daemon configuration.
//!
//! Source-of-truth precedence (highest wins):
//! 1. `--config` CLI argument.
//! 2. `/etc/arcadia/daemon.toml`.
//! 3. Compiled-in defaults (see `Default for DaemonConfig`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::audit::AuditConfig;
use crate::error::{Error, Result};
use crate::sandbox::SandboxConfig;

/// Base directory for runtime state (UDS sockets, etc.) that must not be
/// hardcoded: `/run/arcadia` requires root and won't exist in `--userspace`
/// dev mode.
///
/// Resolution order (highest wins):
/// 1. `ARCADIA_RUNTIME_DIR` env var (escape hatch for CI / custom staging).
/// 2. `/run/arcadia` in PID-1 (production) mode.
/// 3. `/tmp/arcadia` in `--userspace` mode.
pub fn runtime_dir(userspace: bool) -> PathBuf {
    if let Ok(dir) = std::env::var("ARCADIA_RUNTIME_DIR") {
        return PathBuf::from(dir);
    }
    if userspace {
        PathBuf::from("/tmp/arcadia")
    } else {
        PathBuf::from("/run/arcadia")
    }
}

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
    /// Observability endpoint. Prometheus scrape target, localhost-only.
    #[serde(default)]
    pub metrics:  MetricsConfig,
}

/// `[metrics]` config. The exposer always binds `127.0.0.1` (never off-host);
/// only the port and enable flag are operator-tunable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Serve the localhost `/metrics` HTTP endpoint.
    pub enabled: bool,
    /// Port for `127.0.0.1:<port>/metrics`. Defaults to 9090 (team convention).
    pub port:    u16,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self { enabled: true, port: crate::metrics::exposer::DEFAULT_PORT }
    }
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
            metrics:  MetricsConfig::default(),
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

    /// Enforce cross-field invariants that TOML parsing can't express.
    ///
    /// `userspace` controls the *policy*, not the *checks*: the same invariants
    /// are evaluated either way, but in PID-1 (production) mode a violation is a
    /// hard [`Error::Config`], while in `--userspace` (dev) mode it's a logged
    /// warning so local iteration isn't blocked. This is the runtime half of the
    /// roadmap's "flip prod `strict=true`" item — dev stays permissive, prod
    /// refuses to boot mis-configured.
    ///
    /// # Errors
    /// [`Error::Config`] in PID-1 mode if any invariant is violated.
    pub fn validate(&self, userspace: bool) -> Result<()> {
        let mut problems: Vec<String> = Vec::new();

        // Production security posture: the sandbox must run in strict mode
        // (every isolation layer required, no best-effort silent downgrade) and
        // must not disable itself. Dev mode legitimately relaxes both.
        if self.sandbox.enabled && !self.sandbox.strict {
            problems.push(
                "sandbox.strict = false (production must require every isolation layer)".into(),
            );
        }
        if !self.sandbox.enabled {
            problems.push("sandbox.enabled = false (production must not disable isolation)".into());
        }

        // A vCPU RT priority outside the kernel's SCHED_FIFO range [1, 99] can
        // never be honoured; catch the typo at load rather than at promotion.
        if !(1..=99).contains(&self.sched.vcpu_rt_priority) {
            problems.push(format!(
                "sched.vcpu_rt_priority {} out of SCHED_FIFO range [1, 99]",
                self.sched.vcpu_rt_priority
            ));
        }

        // vsock listen port 0 is a wildcard the guest can't dial deterministically.
        if self.ipc.listen_port == 0 {
            problems.push("ipc.listen_port = 0 (guests need a fixed port to dial)".into());
        }

        if problems.is_empty() {
            return Ok(());
        }

        let summary = problems.join("; ");
        if userspace {
            tracing::warn!(problems = %summary, "config: invariants relaxed in userspace mode");
            Ok(())
        } else {
            Err(Error::Config(format!("production config invariants violated: {summary}")))
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A config that satisfies every production invariant.
    fn strict_prod() -> DaemonConfig {
        let mut cfg = DaemonConfig::default();
        cfg.sandbox.enabled = true;
        cfg.sandbox.strict = true;
        cfg
    }

    #[test]
    fn strict_prod_config_validates_in_pid1_mode() {
        strict_prod().validate(false).unwrap();
    }

    #[test]
    fn non_strict_sandbox_is_fatal_in_pid1_mode() {
        let mut cfg = strict_prod();
        cfg.sandbox.strict = false;
        let err = cfg.validate(false).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn non_strict_sandbox_is_tolerated_in_userspace() {
        // The default config (strict=false) is what dev runs; it must not block
        // `--userspace`.
        DaemonConfig::default().validate(true).unwrap();
    }

    #[test]
    fn bad_rt_priority_and_zero_port_are_caught() {
        let mut cfg = strict_prod();
        cfg.sched.vcpu_rt_priority = 200;
        cfg.ipc.listen_port = 0;
        assert!(cfg.validate(false).is_err());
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
