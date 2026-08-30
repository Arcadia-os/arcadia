//! Defense-in-depth process isolation for MicroVM-adjacent host processes.
//!
//! Arcadia's primary isolation boundary is the KVM MicroVM itself — every
//! untrusted workload runs in a Cloud Hypervisor guest with SEV-SNP/TDX
//! attestation. The sandbox manager defined here adds a *second*, host-side
//! ring around the hypervisor process so a compromised vmm cannot reach
//! beyond the resources the orchestrator handed it.
//!
//! The actual isolation primitives live in `agent-sandbox` (vendored at
//! `vendor/agent-isolate/crates/agent-sandbox`). That crate gives us:
//!
//! - **Landlock LSM** filesystem confinement (ABI v1–v5 with auto-negotiation).
//! - **Seccomp BPF** syscall filter (~130 allowed, ~400 denied).
//! - **Linux namespaces** (user / network / mount / pid) via `unshare(2)` in
//!   the parent + a re-exec child.
//! - **Capability bounding set** drop after entering the user namespace.
//!
//! ## Re-exec contract
//!
//! `agent-sandbox` uses the parent/child re-exec pattern: the parent process
//! forks itself with `__PIPELOCK_SANDBOX_INIT=1` in the environment, the
//! re-exec'd child detects the marker and applies seccomp/Landlock/caps
//! *before* `execve`-ing the actual workload binary.
//!
//! That means `main.rs` MUST short-circuit to [`run_sandbox_init`] before
//! the tokio runtime starts — bringing up tokio in a process that's about to
//! call `unshare(CLONE_NEWPID)` deadlocks the runtime. The hook is wired in
//! `core/src/main.rs`; do not move it.
//!
//! ## Workload identification
//!
//! Every isolated launch carries a [`WorkloadId`] string that the audit log,
//! metrics, and policy violations tag onto their events. Today the
//! orchestrator just stringifies the [`crate::kvm::VmId`]; once the AMM
//! settlement layer lands we'll bind the Solana workload-account pubkey
//! instead.

pub mod leak;

use std::path::PathBuf;
use std::time::Instant;

use agent_sandbox::{LaunchConfig, Policy, SandboxError};
use serde::{Deserialize, Serialize};
use tracing::{info, instrument, warn};

use crate::audit::AuditLogger;
use crate::error::{Error, Result};

/// Workload-side identifier carried into every audit event. Today: stringified
/// `VmId`. Future: Solana workload-account pubkey.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkloadId(pub String);

impl From<u64> for WorkloadId {
    fn from(id: u64) -> Self { Self(format!("vm-{id:016x}")) }
}

impl std::fmt::Display for WorkloadId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}

/// Daemon-config view of the sandbox. Maps to `[sandbox]` in `daemon.toml`.
///
/// We deliberately do not let the operator override the seccomp syscall list
/// here. That list is built from `agent-sandbox`'s vetted allowlist; opening
/// it up to TOML editing is a sharp footgun that the design doc explicitly
/// rejects. If a workload needs an extra syscall, it has to be added in code
/// with a code review attached.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Master switch. When `false` the manager builds in pass-through mode and
    /// the launcher just runs the hypervisor without isolation. Used in
    /// `--userspace` smoke runs on kernels that lack Landlock.
    pub enabled: bool,
    /// Strict mode: any unavailable layer fails the launch. The opposite,
    /// best-effort, logs a warning and continues with the remaining layers.
    /// Production wants strict; dev wants best-effort.
    pub strict: bool,
    /// Read-only paths inside the hypervisor sandbox. The hypervisor needs
    /// `/usr` and friends to dlopen vfio/virtio modules at runtime.
    pub read_only_paths: Vec<PathBuf>,
    /// Read-write paths. The orchestrator chroots scratch state under
    /// `/var/lib/arcadia/<workload>/` and grants only that subtree.
    pub read_write_paths: Vec<PathBuf>,
    /// Executable paths. Defaults cover `/usr/bin/cloud-hypervisor` and the
    /// dynamic linker; do not loosen without a security review.
    pub exec_paths: Vec<PathBuf>,
    /// Deny network entirely. Default `false` because Cloud Hypervisor opens
    /// vhost-net sockets on the host; Month-3 will flip this to `true` once
    /// the egress lockdown lands.
    pub deny_network: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // Best-effort during scaffolding; production override sets strict = true
            // through daemon.toml once we have a stable kernel target.
            strict:  false,
            read_only_paths: vec![
                PathBuf::from("/usr"),
                PathBuf::from("/lib"),
                PathBuf::from("/lib64"),
                PathBuf::from("/etc/arcadia"),
                PathBuf::from("/proc"),
                PathBuf::from("/sys/devices/system/cpu"),
            ],
            read_write_paths: vec![
                PathBuf::from("/var/lib/arcadia"),
                PathBuf::from("/var/log/arcadia"),
                PathBuf::from("/dev/kvm"),
                PathBuf::from("/dev/vhost-net"),
                PathBuf::from("/dev/vhost-vsock"),
            ],
            exec_paths: vec![
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/bin"),
            ],
            deny_network: false,
        }
    }
}

/// Outcome of a `Manager::prepare` call. The hypervisor-launching path turns it
/// into a spawnable command via [`Prepared::into_command`]: the [`Self::Isolated`]
/// arm re-execs through the sandbox launcher, while [`Self::PassThrough`] invokes
/// the hypervisor directly (isolation disabled / kernel support absent).
pub enum Prepared {
    /// Sandbox is configured. Re-execs `arcadia-init` with the sandbox-init env
    /// marker, which applies Landlock/seccomp/caps and then `execve`s the
    /// hypervisor argv held in the [`LaunchConfig`].
    Isolated(LaunchConfig),
    /// Sandbox is disabled or skipped (e.g. `--userspace` on a kernel without
    /// Landlock). Carries the raw hypervisor argv to invoke directly.
    PassThrough { command: Vec<String> },
}

impl Prepared {
    /// Turn the prepared launch into a spawnable [`tokio::process::Command`].
    ///
    /// For [`Self::Isolated`] this is the sandbox re-exec wrapper (via
    /// `agent_sandbox::prepare_sandbox_cmd`); for [`Self::PassThrough`] it's the
    /// hypervisor argv directly. Either way the caller just `.spawn()`s it.
    ///
    /// # Errors
    /// [`Error::Supervisor`] if the sandbox launcher rejects the config, or
    /// [`Error::Kvm`] if a pass-through command is empty.
    #[cfg(target_os = "linux")]
    pub fn into_command(self) -> Result<tokio::process::Command> {
        match self {
            Self::Isolated(launch) => {
                let std_cmd = agent_sandbox::prepare_sandbox_cmd(launch).map_err(map_sandbox_err)?;
                Ok(tokio::process::Command::from(std_cmd))
            }
            Self::PassThrough { command } => {
                let (bin, args) = command
                    .split_first()
                    .ok_or_else(|| Error::Kvm("pass-through command is empty".into()))?;
                let mut cmd = tokio::process::Command::new(bin);
                cmd.args(args);
                Ok(cmd)
            }
        }
    }
}

#[derive(Clone)]
pub struct Manager {
    cfg:   SandboxConfig,
    audit: AuditLogger,
}

impl Manager {
    pub fn new(cfg: SandboxConfig, audit: AuditLogger) -> Self { Self { cfg, audit } }

    pub fn config(&self) -> &SandboxConfig { &self.cfg }

    /// Build a [`LaunchConfig`] for a specific workload command. The caller
    /// supplies the hypervisor argv (`/usr/bin/cloud-hypervisor --api-socket
    /// /run/arcadia/<id>.sock`) and per-workload workspace.
    ///
    /// Validation happens here so any policy error surfaces *before* we fork —
    /// once we've started the re-exec dance, errors only surface to the child
    /// stderr.
    #[instrument(skip(self), fields(workload = %workload, command = ?command))]
    pub fn prepare(
        &self,
        workload: &WorkloadId,
        workspace: PathBuf,
        command: Vec<String>,
    ) -> Result<Prepared> {
        if !self.cfg.enabled {
            info!(%workload, "sandbox disabled; falling back to pass-through launch");
            return Ok(Prepared::PassThrough { command });
        }

        let started = Instant::now();
        let policy  = self.build_policy()?;
        let launch  = LaunchConfig {
            command,
            workspace,
            policy:      Some(policy),
            strict:      self.cfg.strict,
            best_effort: !self.cfg.strict,
            extra_env:   vec![format!("ARCADIA_WORKLOAD={workload}")],
        };

        let elapsed_us = started.elapsed().as_micros();
        // The 10 ms ceiling is a soft requirement from the integration spec.
        // We log past 5 ms so the metric system can alert before we burn the
        // budget; the hypervisor launch itself dominates this anyway.
        if elapsed_us > 5_000 {
            warn!(%workload, elapsed_us, "sandbox prepare exceeded 5 ms warning threshold");
        }

        self.audit.vm_launch(&workload.0, &isolation_summary(&launch));
        Ok(Prepared::Isolated(launch))
    }

    /// Build the per-launch [`Policy`] from config. We attach the workload's
    /// per-instance scratch dir to `read_write_paths` so each MicroVM gets a
    /// fresh writable scratch namespace without seeing siblings.
    fn build_policy(&self) -> Result<Policy> {
        // Drop paths that don't exist on the running host so Landlock doesn't
        // silently ignore them. Logging dropped entries keeps surprises out
        // of the steady-state — `agent-sandbox::Policy::validate` would refuse
        // to apply an empty policy otherwise.
        let read_only_paths = filter_existing(&self.cfg.read_only_paths);
        let read_write_paths = filter_existing(&self.cfg.read_write_paths);
        let exec_paths = filter_existing(&self.cfg.exec_paths);

        let policy = Policy {
            read_only_paths,
            read_write_paths,
            exec_paths,
            deny_network: self.cfg.deny_network,
        };
        policy.validate().map_err(map_sandbox_err)?;
        Ok(policy)
    }

    /// Emit a policy violation event. Called from the supervisor when the
    /// re-exec'd child exits with the sentinel `seccomp killed` signal, and
    /// from the leak scanner when an output stream blocks.
    pub fn report_violation(&self, workload: &WorkloadId, kind: &str, detail: &str) {
        self.audit.policy_violation(&workload.0, kind, detail);
    }

    /// Borrow the audit logger so subsystems that already hold a `Manager`
    /// don't need a separate `AuditLogger` clone.
    pub fn audit(&self) -> &AuditLogger { &self.audit }
}

fn filter_existing(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter(|p| {
            let exists = p.exists();
            if !exists {
                warn!(path = %p.display(), "sandbox: dropping non-existent path from policy");
            }
            exists
        })
        .cloned()
        .collect()
}

fn isolation_summary(cfg: &LaunchConfig) -> String {
    format!(
        "strict={} ro={} rw={} exec={} deny_net={}",
        cfg.strict,
        cfg.policy.as_ref().map(|p| p.read_only_paths.len()).unwrap_or(0),
        cfg.policy.as_ref().map(|p| p.read_write_paths.len()).unwrap_or(0),
        cfg.policy.as_ref().map(|p| p.exec_paths.len()).unwrap_or(0),
        cfg.policy.as_ref().map(|p| p.deny_network).unwrap_or(false),
    )
}

fn map_sandbox_err(e: SandboxError) -> Error {
    Error::Supervisor(format!("sandbox: {e}"))
}

/// Entry point for the re-exec'd sandbox-init child. Called from `main.rs`
/// before tokio is constructed. Never returns; either execs the workload or
/// exits non-zero.
#[cfg(target_os = "linux")]
pub fn run_sandbox_init() -> ! { agent_sandbox::run_init() }

#[cfg(not(target_os = "linux"))]
pub fn run_sandbox_init() -> ! {
    eprintln!("sandbox-init: unsupported on this platform");
    std::process::exit(2);
}

/// True if the current process is a re-exec'd sandbox child. Cheap; safe to
/// call before logging is initialised.
pub fn is_sandbox_init() -> bool {
    #[cfg(target_os = "linux")]
    { agent_sandbox::is_sandbox_init() }
    #[cfg(not(target_os = "linux"))]
    { false }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditConfig;

    fn audit() -> AuditLogger {
        AuditLogger::open(&AuditConfig { log_path: None, buffer_mb: 1 }).unwrap()
    }

    #[test]
    fn disabled_sandbox_passes_through() {
        let mgr = Manager::new(
            SandboxConfig { enabled: false, ..SandboxConfig::default() },
            audit(),
        );
        let workload = WorkloadId::from(42u64);
        let prepared = mgr.prepare(
            &workload,
            std::env::temp_dir(),
            vec!["/usr/bin/true".into()],
        ).unwrap();
        assert!(matches!(prepared, Prepared::PassThrough { .. }));
    }

    #[test]
    fn workload_id_format() {
        assert_eq!(WorkloadId::from(1u64).to_string(), "vm-0000000000000001");
    }
}
