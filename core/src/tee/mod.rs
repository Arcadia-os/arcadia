//! Trusted Execution Environment (TEE) integration. Month-3+ deliverable.
//!
//! Planned backends:
//! - **AMD SEV-SNP** under Cloud Hypervisor — encrypted guest memory + remote
//!   attestation. Works inside the MicroVM model we're building this month.
//! - **Intel TDX** — same idea, Intel side.
//! - **Intel SGX** — explicitly *not* supported inside Firecracker; if we ever
//!   need user-level enclaves we'll run them on the host before microVM entry,
//!   never inside one.
//!
//! For Month 2 this module just exposes the trait surface so other modules can
//! depend on it without conditional compilation.

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct AttestationReport(pub Vec<u8>);

pub trait Attester: Send + Sync {
    fn attest(&self, nonce: &[u8]) -> Result<AttestationReport>;
}

/// Placeholder attester used when no TEE is available (dev hosts).
pub struct NullAttester;

impl Attester for NullAttester {
    fn attest(&self, _nonce: &[u8]) -> Result<AttestationReport> {
        Err(crate::error::Error::Unsupported("no TEE backend in this build"))
    }
}
