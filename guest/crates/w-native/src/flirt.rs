#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use lancelot_flirt::{FlirtSignature, FlirtSignatureSet, pat, sig};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::demangle::{Demangler, match_safe_token};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlirtMatch {
    pub safe_token: Option<u16>,
}

pub struct FlirtBank {
    set: FlirtSignatureSet,
    count: usize,
}

impl Default for FlirtBank {
    fn default() -> Self {
        Self::empty()
    }
}

impl FlirtBank {
    pub fn empty() -> Self {
        Self {
            set: FlirtSignatureSet::with_signatures(Vec::new()),
            count: 0,
        }
    }

    pub fn from_signatures(sigs: Vec<FlirtSignature>) -> Self {
        let count = sigs.len();
        Self {
            set: FlirtSignatureSet::with_signatures(sigs),
            count,
        }
    }

    pub fn parse_pat(pat_text: &str) -> Result<Vec<FlirtSignature>, TypedError> {
        pat::parse(pat_text).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 20))
    }

    pub fn parse_sig(sig_bytes: &[u8]) -> Result<Vec<FlirtSignature>, TypedError> {
        sig::parse(sig_bytes).map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 21))
    }

    pub fn load_file(path: &Path) -> Result<Vec<FlirtSignature>, TypedError> {
        let bytes = fs::read(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 22))?;
        if bytes.starts_with(b"IDASGN") {
            Self::parse_sig(&bytes)
        } else {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 23))?;
            Self::parse_pat(text)
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn match_bytes(&self, func_bytes: &[u8], demangler: &dyn Demangler) -> Option<FlirtMatch> {
        if self.count == 0 || func_bytes.is_empty() {
            return None;
        }
        let matches = self.set.r#match(func_bytes);
        if matches.is_empty() {
            return None;
        }
        let best = matches.iter().max_by_key(|sig| {
            let safe_hit = sig
                .get_name()
                .and_then(|n| match_safe_token(n, demangler))
                .is_some();
            (sig.byte_sig_size, sig.size_of_bytes_crc16, safe_hit)
        })?;
        let safe_token = best
            .get_name()
            .and_then(|name| match_safe_token(name, demangler));
        Some(FlirtMatch { safe_token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangle::CompositeDemangler;
    use lyse_proto::token::safe_token_name;

    #[test]
    fn matches_pat_signature_and_maps_safe_token_only() {
        let pat_text = "554889e54883ec10897dfc8b45fcc9c3 00 0000 0010 :0000 _malloc\n---";
        let sigs = FlirtBank::parse_pat(pat_text).unwrap();
        let bank = FlirtBank::from_signatures(sigs);
        assert_eq!(bank.len(), 1);

        let bytes: [u8; 16] = [
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc,
            0xc9, 0xc3,
        ];
        let m = bank.match_bytes(&bytes, &CompositeDemangler).unwrap();
        assert_eq!(m.safe_token.and_then(safe_token_name), Some("malloc"));

        let pat_custom = "554889e54883ec10897dfc8b45fcc9c3 00 0000 0010 :0000 CANARY_LIB_NAME\n---";
        let bank2 = FlirtBank::from_signatures(FlirtBank::parse_pat(pat_custom).unwrap());
        let m2 = bank2.match_bytes(&bytes, &CompositeDemangler).unwrap();
        assert_eq!(m2.safe_token, None);
    }
}
