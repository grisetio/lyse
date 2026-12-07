#![forbid(unsafe_code)]

//! Pinned Ed25519 attestation signature verification (§3.2, §7.1, INV-ATT-4).

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use lyse_proto::attest::AttestationPayload;
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::Sha256;

use crate::error::CliError;

/// Verifier loaded from the root-pinned `trust.pub` public key.
#[derive(Debug, Clone)]
pub struct TrustVerifier {
    key: VerifyingKey,
    expected_key_id: [u8; 16],
}

impl TrustVerifier {
    /// Load and parse `trust.pub` (supports raw 32-byte key or 64-char hex, optionally
    /// prefixed with `lyse-pub-v1:`). Any read or format failure exits with code 9.
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let bytes = fs::read(path).map_err(|_| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: cannot read trust public key at {}",
                path.display()
            ))
        })?;

        let raw_key: [u8; 32] = if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        } else {
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                CliError::integrity("E_INTEGRITY_FAILURE: malformed trust.pub encoding")
            })?;
            let trimmed = text.trim();
            let hex_part = trimmed.strip_prefix("lyse-pub-v1:").unwrap_or(trimmed);
            let lower = hex_part.to_ascii_lowercase();
            hex_decode_lower_fixed::<32>(&lower).ok_or_else(|| {
                CliError::integrity(
                    "E_INTEGRITY_FAILURE: trust.pub must be 32 raw bytes or 64 hex chars",
                )
            })?
        };

        let key = VerifyingKey::from_bytes(&raw_key).map_err(|_| {
            CliError::integrity("E_INTEGRITY_FAILURE: invalid Ed25519 public key in trust.pub")
        })?;
        let expected_key_id = Sha256::digest(key.as_bytes()).key_id();

        Ok(Self {
            key,
            expected_key_id,
        })
    }

    /// Strictly verify the Ed25519 signature over `payload_blob`, decode the 20-field
    /// `AttestationPayload`, and verify `key_id` matches the pinned public key (INV-ATT-4).
    pub fn verify_attestation(
        &self,
        payload_blob: &[u8],
        signature_blob: &[u8],
    ) -> Result<AttestationPayload, CliError> {
        let sig = Signature::from_slice(signature_blob).map_err(|_| {
            CliError::integrity("E_INTEGRITY_FAILURE: invalid attestation signature length")
        })?;

        self.key.verify_strict(payload_blob, &sig).map_err(|_| {
            CliError::integrity("E_INTEGRITY_FAILURE: attestation Ed25519 signature mismatch")
        })?;

        let payload = AttestationPayload::decode_signing_bytes(payload_blob).map_err(|e| {
            CliError::integrity(format!(
                "E_INTEGRITY_FAILURE: malformed attestation payload: {e}"
            ))
        })?;

        if payload.key_id != self.expected_key_id {
            return Err(CliError::integrity(
                "E_INTEGRITY_FAILURE: attestation key_id does not match pinned trust.pub",
            ));
        }

        Ok(payload)
    }
}
