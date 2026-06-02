//! Typed credential wrappers.
//!
//! All secret material the orchestrator handles is wrapped in a typed alias of
//! [`RedactedSecret`] from `agent-core`. The wrapper enforces three properties
//! that the compiler then carries through every call site:
//!
//! - `Debug` / `Display` print the placeholder `<pl:<class>:<len>>`.
//! - `Serialize` emits the same placeholder; `Deserialize` is intentionally
//!   not implemented — a redacted secret should never round-trip back into
//!   raw bytes through a config file or wire format.
//! - Bytes are zeroized on drop.
//!
//! The only way to look at the underlying material is via
//! [`RedactedSecret::with_bytes`], which hands the slice to a closure that
//! cannot outlive the call. That is the access pattern used by the Solana
//! signer, the vsock auth handshake, and the TEE attestation flow.
//!
//! Typed aliases (rather than a single `RedactedSecret`) keep the secret's
//! *kind* visible at every API boundary: a function that takes a
//! [`SolanaKey`] cannot accidentally be handed an [`AttestationKey`], even
//! though both are byte buffers under the hood.

pub use agent_core::RedactedSecret;

/// Class label embedded in the redaction placeholder, e.g. `<pl:solana:64>`.
const CLASS_SOLANA:      &str = "solana";
const CLASS_VSOCK:       &str = "vsock";
const CLASS_ATTESTATION: &str = "attestation";

/// Solana keypair material used to sign settlement transactions on the AMM.
/// Always 64 bytes (ed25519 secret + public concatenated) in production but the
/// type does not enforce length so callers can wrap derived sub-keys too.
#[derive(Clone, Debug)]
pub struct SolanaKey(RedactedSecret);

impl SolanaKey {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(RedactedSecret::new(bytes, CLASS_SOLANA))
    }

    pub fn inner(&self) -> &RedactedSecret { &self.0 }

    /// Borrow the secret bytes inside a closure. The slice cannot escape — use
    /// this for signing or hashing, never for logging.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R { self.0.with_bytes(f) }
}

/// Credential authorising a guest to open a vsock connection back to the host
/// daemon. Rotated per-MicroVM at launch.
#[derive(Clone, Debug)]
pub struct VsockCred(RedactedSecret);

impl VsockCred {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(RedactedSecret::new(bytes, CLASS_VSOCK))
    }

    pub fn inner(&self) -> &RedactedSecret { &self.0 }

    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R { self.0.with_bytes(f) }
}

/// Private key used by the TEE (SGX/SEV) attestation flow to sign quote
/// reports. Lives in the orchestrator only long enough to seal it into the
/// enclave; the host process never logs or persists it.
#[derive(Clone, Debug)]
pub struct AttestationKey(RedactedSecret);

impl AttestationKey {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(RedactedSecret::new(bytes, CLASS_ATTESTATION))
    }

    pub fn inner(&self) -> &RedactedSecret { &self.0 }

    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R { self.0.with_bytes(f) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_carries_class() {
        let k = SolanaKey::new(vec![0u8; 64]);
        assert_eq!(format!("{}", k.inner()), "<pl:solana:64>");
        assert_eq!(format!("{:?}", k.inner()), "<pl:solana:64>");
    }

    #[test]
    fn serialize_emits_placeholder_not_bytes() {
        let k = AttestationKey::new(b"super-secret-quote-key".to_vec());
        let s = serde_json::to_string(k.inner()).unwrap();
        assert!(s.contains("<pl:attestation:"));
        assert!(!s.contains("super-secret"));
    }

    #[test]
    fn with_bytes_grants_scoped_access() {
        let k = VsockCred::new(vec![0xAA; 16]);
        let sum: u32 = k.with_bytes(|b| b.iter().map(|&x| u32::from(x)).sum());
        assert_eq!(sum, 0xAA * 16);
    }
}
