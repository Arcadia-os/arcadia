//! Credential leak scanner for workload outputs.
//!
//! Wraps `agent-scanner`'s 11-layer URL/text scanner so the orchestrator can
//! check stdout/stderr (or any byte buffer) before forwarding it to a remote
//! observer. Findings carry [`agent_core::RedactedSecret`]s, so even an
//! unredacted scan result, if logged, only ever discloses
//! `<pl:<class>:<len>>`.
//!
//! ## Why the scanner lives next to the sandbox
//!
//! The scanner is *defense in depth* on top of Landlock + RedactedSecret: the
//! orchestrator should never have raw secrets in its memory in the first
//! place. If it does — say a workload prints its own private key — the leak
//! scanner catches the literal before it leaves the process, and the audit
//! log records the discovery without recording the secret itself.
//!
//! The 5 ms/KB performance budget from the integration spec is satisfied by
//! `agent-scanner`'s compiled `RegexSet`; we just hand off the bytes.

use agent_config::Config;
use agent_core::{ScanInput, Verdict};
use agent_scanner::Scanner;

use crate::audit::{AuditLogger, EventKind};
use crate::sandbox::WorkloadId;

#[derive(Clone)]
pub struct LeakScanner {
    inner: std::sync::Arc<Scanner>,
    audit: AuditLogger,
}

impl LeakScanner {
    pub fn new(audit: AuditLogger) -> Self {
        // The default config enables DLP across the full URL/text and runs
        // the SSRF heuristics. We keep allowlist/blocklist empty here — the
        // orchestrator doesn't issue HTTP requests on behalf of workloads,
        // so the host/scheme checks are dead weight in this context but
        // cheap. Leaving them on means we get a single code path for both
        // URL and free-text inputs.
        Self::with_config(audit, Config::default())
    }

    pub fn with_config(audit: AuditLogger, cfg: Config) -> Self {
        Self { inner: std::sync::Arc::new(Scanner::new(cfg)), audit }
    }

    /// Scan a UTF-8 string. Returns the scanner's verdict. The audit log
    /// emits a `leak.detected` event for any blocked verdict (the recorded
    /// findings carry [`RedactedSecret`]s, so the BLAKE3 chain captures the
    /// detection without persisting raw secrets).
    pub fn scan_text(&self, workload: Option<&WorkloadId>, text: &str) -> Verdict {
        let v = self.inner.scan(ScanInput::Text(text));
        self.maybe_audit(workload, &v);
        v
    }

    /// Scan raw bytes. Non-UTF-8 input is treated as allow (text scanners
    /// can't reason about binary blobs; that's a job for the audit recorder
    /// on the receiving side).
    pub fn scan_bytes(&self, workload: Option<&WorkloadId>, bytes: &[u8]) -> Verdict {
        let v = self.inner.scan(ScanInput::Bytes(bytes));
        self.maybe_audit(workload, &v);
        v
    }

    /// Scan a URL. Wraps the standard 11-layer pipeline (scheme, CRLF,
    /// traversal, blocklist/allowlist, DLP, SSRF).
    pub fn scan_url(&self, workload: Option<&WorkloadId>, url: &str) -> Verdict {
        let v = self.inner.scan(ScanInput::Url(url));
        self.maybe_audit(workload, &v);
        v
    }

    fn maybe_audit(&self, workload: Option<&WorkloadId>, verdict: &Verdict) {
        if !verdict.is_blocked() {
            return;
        }
        let wid = workload.map(|w| w.0.as_str());
        self.audit.emit_verdict(EventKind::LeakDetected, wid, verdict);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditConfig, AuditLogger};

    fn audit() -> AuditLogger {
        AuditLogger::open(&AuditConfig { log_path: None, buffer_mb: 1 }).unwrap()
    }

    #[test]
    fn redacts_aws_key_in_text() {
        let s = LeakScanner::new(audit());
        let v = s.scan_text(None, "leaked: AKIAIOSFODNN7EXAMPLE");
        assert!(v.is_blocked());
        let json = serde_json::to_string(&v).unwrap();
        // Raw secret never appears in serialized verdict.
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(json.contains("<pl:aws_access_id:"));
    }

    #[test]
    fn allows_benign_text() {
        let s = LeakScanner::new(audit());
        assert!(!s.scan_text(None, "hello world").is_blocked());
    }
}
