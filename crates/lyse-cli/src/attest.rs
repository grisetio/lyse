#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use lyse_proto::attest::AttestationPayload;
use lyse_proto::hash::hex_decode_lower_fixed;
use lyse_proto::id::Sha256;

use crate::error::CliError;

#[derive(Debug, Clone)]
pub struct TrustVerifier {
    key: VerifyingKey,
    expected_key_id: [u8; 16],
}

impl TrustVerifier {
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
