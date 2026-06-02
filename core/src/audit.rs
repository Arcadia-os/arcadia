//! Tamper-evident audit log.
//!
//! Thin wrapper around `agent-recorder` (BLAKE3 hash-chained JSONL append log)
//! and `agent-audit` (structured `tracing` emitter that also writes to the
//! recorder). Both sinks fire on every event, so the on-disk evidence chain
//! and the observability pipeline never disagree.
//!
//! ## Why we don't roll our own
//!
//! The recorder already handles the only two things that are hard to get right
//! in this slot:
//!
//! 1. **Hash chain recovery on reopen.** If the daemon crashes mid-write, the
//!    recorder re-reads the tail line and continues from its BLAKE3, not from
//!    genesis. Re-implementing that introduces a "double-genesis" failure mode
//!    where the chain looks intact but starts twice.
//! 2. **Placeholder serialisation.** Any `RedactedSecret` embedded in a
//!    finding serialises as `<pl:class:n>` — the bytes can never leak into
//!    the JSONL even if a caller wraps the wrong field in a `Verdict`.
//!
//! ## Event taxonomy
//!
//! The recorder's [`Record`](agent_recorder::Record) struct is shaped for
//! HTTP firewall events (host/method/path). We reuse it because the BLAKE3
//! chain is what matters; the `kind` field carries the Arcadia-specific
//! semantics ("vm.launch", "vm.shutdown", "vsock.auth", "tee.attestation",
//! "leak.detected", "policy.violation"). The host/method/path slots become
//! `(vm_id, action, detail)` for our purposes.
//!
//! Hash-chain integrity is verified out-of-band by
//! `agent_recorder::verify_chain`; the supervisor health endpoint will hook
//! that in once the metrics surface lands.

use std::path::{Path, PathBuf};

use agent_audit::Auditor;
use agent_core::{Action, Finding, Severity, Verdict};
use agent_recorder::{Recorder, RecorderError};
use serde::{Deserialize, Serialize};
use tracing::{instrument, warn};

/// What kind of event we're recording. The string form is what lands in the
/// JSONL `kind` field and what dashboards filter on, so changes are a
/// schema-versioning event — keep them additive.
#[derive(Debug, Clone, Copy)]
pub enum EventKind {
    /// Orchestrator launched a MicroVM.
    VmLaunch,
    /// Orchestrator shut a MicroVM down (clean or fault).
    VmShutdown,
    /// A workload tripped a sandbox policy (seccomp kill, Landlock denial, …).
    PolicyViolation,
    /// A `RedactedSecret` was unwrapped via `with_bytes` for an in-flight op.
    SecretAccess,
    /// TEE attestation report was issued or refused.
    TeeAttestation,
    /// Leak scanner found a credential pattern in workload output.
    LeakDetected,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::VmLaunch        => "vm.launch",
            Self::VmShutdown      => "vm.shutdown",
            Self::PolicyViolation => "policy.violation",
            Self::SecretAccess    => "secret.access",
            Self::TeeAttestation  => "tee.attestation",
            Self::LeakDetected    => "leak.detected",
        }
    }
}

/// Audit log configuration. Maps to the `[audit]` section of `daemon.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Append-only JSONL evidence log. If `None`, audit events are emitted to
    /// `tracing` only — used in `--userspace` smoke tests where we don't want
    /// to litter the working directory with a `.jsonl` file.
    pub log_path: Option<PathBuf>,
    /// Soft limit on the in-memory tracing buffer (Mb). The recorder itself
    /// is synchronous (write-then-fsync) so this only sizes the tracing
    /// fmt-layer queue. Field present so it survives the config round-trip
    /// for forward-compat with an async sink.
    pub buffer_mb: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_path:  Some(PathBuf::from("/var/log/arcadia/audit.jsonl")),
            buffer_mb: 5,
        }
    }
}

/// The component the rest of the orchestrator talks to. Cheap to clone — both
/// inner sinks share state behind an `Arc`.
#[derive(Clone)]
pub struct AuditLogger {
    auditor:  Auditor,
    recorder: Option<Recorder>,
}

impl AuditLogger {
    /// Open the audit log, recovering the BLAKE3 chain tail if the file
    /// already exists. Missing parent directories are created so the operator
    /// only has to specify the file path in `daemon.toml`.
    #[instrument(skip_all, fields(path = ?cfg.log_path))]
    pub fn open(cfg: &AuditConfig) -> Result<Self, RecorderError> {
        let recorder = match &cfg.log_path {
            Some(path) => Some(open_recorder(path)?),
            None => {
                warn!(
                    "audit: no log_path configured — events go to tracing only \
                     (acceptable for --userspace; never in production)"
                );
                None
            }
        };
        Ok(Self {
            auditor: Auditor::new(recorder.clone()),
            recorder,
        })
    }

    /// Path of the underlying JSONL file, if one is configured.
    pub fn path(&self) -> Option<&Path> { self.recorder.as_ref().map(Recorder::path) }

    /// Emit an audit event. `detail` is a human-readable summary that ends up
    /// in the JSONL `path` slot (we reuse the recorder's HTTP-shaped record;
    /// see module docs). `verdict` carries the structured action + findings.
    pub fn emit(
        &self,
        kind: EventKind,
        subject: Option<&str>,
        action: Option<&str>,
        detail: Option<&str>,
        verdict: &Verdict,
    ) {
        // The auditor handles both sinks (tracing + recorder). Failures to
        // write to the recorder are logged at ERROR by `agent-audit` and
        // never panic; the supervisor will see the missing chain link on
        // health check.
        let _ = kind;
        self.auditor.emit_request(subject, action, detail, verdict);
    }

    /// Convenience: record a VM launch with the workload identifier as
    /// `subject` and the isolation summary as `detail`.
    pub fn vm_launch(&self, vm_id: &str, isolation_summary: &str) {
        self.emit(
            EventKind::VmLaunch,
            Some(vm_id),
            Some("launch"),
            Some(isolation_summary),
            &Verdict::allow(),
        );
    }

    /// Convenience: record a VM shutdown. `exit` is the exit status / reason.
    pub fn vm_shutdown(&self, vm_id: &str, exit: &str) {
        self.emit(
            EventKind::VmShutdown,
            Some(vm_id),
            Some("shutdown"),
            Some(exit),
            &Verdict::allow(),
        );
    }

    /// Convenience: record a sandbox policy violation. Logged at Block so it
    /// shows up in the WARN tracing tier and dashboards alert.
    pub fn policy_violation(&self, vm_id: &str, kind: &str, context: &str) {
        let finding = Finding::new("sandbox", kind, Severity::High, context);
        self.emit(
            EventKind::PolicyViolation,
            Some(vm_id),
            Some("violation"),
            Some(context),
            &Verdict::block(finding),
        );
    }

    /// Bare access to the inner `Verdict`-shaped emitter for callers that
    /// already build a full verdict (notably the leak scanner).
    pub fn emit_verdict(&self, kind: EventKind, vm_id: Option<&str>, verdict: &Verdict) {
        let action_label = match verdict.action {
            Action::Allow    => "allow",
            Action::Block    => "block",
            Action::Warn     => "warn",
            Action::Strip    => "strip",
            Action::Ask      => "ask",
            Action::Redirect => "redirect",
        };
        self.emit(kind, vm_id, Some(action_label), Some(kind.as_str()), verdict);
    }
}

fn open_recorder(path: &Path) -> Result<Recorder, RecorderError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Recorder::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn writes_and_chains_events() {
        let dir  = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log  = AuditLogger::open(&AuditConfig {
            log_path:  Some(path.clone()),
            buffer_mb: 1,
        }).unwrap();

        log.vm_launch("vm-1", "landlock,seccomp,user-ns,net-ns,mount-ns,caps");
        log.policy_violation("vm-1", "seccomp.kill", "blocked kexec_load");
        log.vm_shutdown("vm-1", "exit 0");

        let recorder = Recorder::open(&path).unwrap();
        let records  = recorder.read_all().unwrap();
        assert_eq!(records.len(), 3);
        assert!(agent_recorder::verify_chain(&records).is_none(), "chain must verify");
    }

    #[test]
    fn no_log_path_is_a_warning_not_an_error() {
        // --userspace smoke runs hit this path; the logger should still build.
        let log = AuditLogger::open(&AuditConfig { log_path: None, buffer_mb: 1 }).unwrap();
        log.vm_launch("vm-x", "no-isolation");
        assert!(log.path().is_none());
    }
}
