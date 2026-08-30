//! Trusted Execution Environment (TEE) integration. Month-3+ deliverable.
//!
//! This module exposes only the trait surface for Month 2, so other modules can
//! depend on it without conditional compilation. The concrete backends land in
//! Month 3+. What it *does* pin down now is which TEE model Arcadia targets and,
//! importantly, the validation caveats that a 2026 survey of the tooling turned
//! up — so whoever implements a backend inherits the constraints, not just an
//! empty trait.
//!
//! ## Model: attest the guest VM, not user enclaves
//!
//! Arcadia isolates untrusted workloads in KVM MicroVMs (Cloud Hypervisor). The
//! confidential-computing story is therefore **memory-encrypted, attested guest
//! VMs**, not user-space enclaves:
//!
//! - **AMD SEV-SNP** — encrypted guest memory + remote attestation of the guest.
//!   The intended production path inside the MicroVM model.
//! - **Intel TDX** — same idea on the Intel side.
//! - **Intel SGX** — user-level *enclaves*, not a VM property. It has no place
//!   *inside* an Arcadia guest: if we ever need SGX we run it on the host,
//!   before MicroVM entry, never within one. (This matches the wider ecosystem —
//!   e.g. Google Cloud Confidential VM attests SEV/SEV-SNP/TDX but **not** SGX.)
//!
//! ## Validation caveats (read before implementing a backend)
//!
//! A cited review of Cloud Hypervisor + confidential-VM tooling (2026-08) found
//! the SGX/SEV story is a caveat, not a guarantee:
//!
//! - Cloud Hypervisor's README documents **TDX only, and as experimental**; it
//!   does **not** document SEV/SEV-SNP. So "SEV-SNP under Cloud Hypervisor" needs
//!   primary hardware validation before we depend on it — treat [`TeeKind::SevSnp`]
//!   as unproven-on-CH until a real attested boot is demonstrated.
//! - SGX under CH exists via a separate `--sgx-epc` path (documented outside the
//!   README), reinforcing that it's a host/EPC concern, not a guest attestation.
//! - Measured/attested guest boot bundles firmware + kernel + cmdline + initramfs
//!   (optionally a Unified Kernel Image); the [`AttestationReport`] a backend
//!   returns should ultimately cover that launch measurement.
//!
//! These are recorded here (not just in the roadmap) so a `TeeKind` added to the
//! enum without a validated boot behind it is a conscious, visible choice.

use crate::error::Result;

/// Which trusted-execution technology produced (or is expected to produce) an
/// attestation. Tagging reports with their kind means a verifier knows how to
/// parse and check the evidence rather than guessing from opaque bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeeKind {
    /// AMD SEV-SNP guest attestation. Intended production path; **unvalidated on
    /// Cloud Hypervisor** — see the module-level validation caveats.
    SevSnp,
    /// Intel TDX guest attestation. Experimental in Cloud Hypervisor upstream.
    Tdx,
    /// Intel SGX enclave attestation. Host-side only — never inside an Arcadia
    /// MicroVM. Present in the enum so host-level flows can name it, not because
    /// guests use it.
    Sgx,
    /// No TEE (dev hosts / bare KVM). Reports are unavailable; see [`NullAttester`].
    None,
}

/// A raw attestation blob plus the [`TeeKind`] that produced it. The bytes are
/// technology-specific (SNP attestation report, TDX quote, …); the `kind` tells
/// a verifier which parser + trust root to use.
#[derive(Debug, Clone)]
pub struct AttestationReport {
    pub kind:     TeeKind,
    pub evidence: Vec<u8>,
}

impl AttestationReport {
    #[must_use]
    pub const fn new(kind: TeeKind, evidence: Vec<u8>) -> Self {
        Self { kind, evidence }
    }
}

/// Produces an attestation over a caller-supplied `nonce` (for freshness). The
/// `kind()` a backend reports must match the [`AttestationReport::kind`] it
/// returns, so a verifier can be selected before the evidence is fetched.
pub trait Attester: Send + Sync {
    /// The TEE technology this attester speaks.
    fn kind(&self) -> TeeKind;

    /// Produce an attestation report binding `nonce`.
    ///
    /// # Errors
    /// [`crate::error::Error::Unsupported`] when no TEE backend is present, or a
    /// backend-specific error once real backends land.
    fn attest(&self, nonce: &[u8]) -> Result<AttestationReport>;
}

/// Placeholder attester used when no TEE is available (dev hosts). Reports
/// [`TeeKind::None`] and refuses to attest, so callers can't mistake a dev host
/// for an attested one.
pub struct NullAttester;

impl Attester for NullAttester {
    fn kind(&self) -> TeeKind { TeeKind::None }

    fn attest(&self, _nonce: &[u8]) -> Result<AttestationReport> {
        Err(crate::error::Error::Unsupported("no TEE backend in this build"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_attester_reports_no_tee_and_refuses() {
        let a = NullAttester;
        assert_eq!(a.kind(), TeeKind::None);
        let err = a.attest(b"nonce").unwrap_err();
        assert!(matches!(err, crate::error::Error::Unsupported(_)));
    }

    #[test]
    fn report_carries_its_kind() {
        let r = AttestationReport::new(TeeKind::SevSnp, vec![1, 2, 3]);
        assert_eq!(r.kind, TeeKind::SevSnp);
        assert_eq!(r.evidence, vec![1, 2, 3]);
    }
}
