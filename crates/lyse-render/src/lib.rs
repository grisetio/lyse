#![forbid(unsafe_code)]

use core::fmt;

use lyse_proto::manifest::FnRenderKind;
use lyse_proto::token::TokenError;

mod atomic;
mod idx;
mod overlay;
mod render;

#[cfg(target_vendor = "apple")]
pub use atomic::APPLE_O_DSYNC;
pub use atomic::{
    PublishMode, sync_dir_data, write_atomic, write_atomic_batch_file, write_atomic_synced_data,
};
pub use idx::{
    CallRow, CallTarget, FnOrigin, FunctionRow, IDX_FILE_NAMES, IDX_FN_HASH_PREFIX_HEX, IdxFile,
    ImportRow, SegKind, SegPerms, SegmentRow, StrEncoding, StringRow, WorkspaceFacts, XrefKind,
    XrefRow, idx_manifest_entries, publish_idx_files, publish_idx_files_cached, render_idx_files,
};
pub use overlay::{ApplyOutcome, ClaimSubject, ClaimsOverlay, DataModel, OverlayError};
pub use render::{
    fn_file_name, publish_fn_file, publish_fn_file_batch, render_function_asm, render_function_c,
    render_tokens,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostTable {
    SafeToken,
    Mnemonic,
    Register,
}

impl HostTable {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeToken => "safe_token",
            Self::Mnemonic => "mnemonic",
            Self::Register => "register",
        }
    }
}

impl fmt::Display for HostTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderError {
    InvalidTableIndex {
        table: HostTable,
        index: u16,
    },
    InvalidNumberWidth(u8),
    HeaderKindMismatch {
        expected: FnRenderKind,
        found: FnRenderKind,
    },
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTableIndex { table, index } => {
                write!(f, "{table} table index out of bounds: {index}")
            }
            Self::InvalidNumberWidth(w) => write!(f, "invalid numeric bit width: {w}"),
            Self::HeaderKindMismatch { expected, found } => write!(
                f,
                "fn header kind mismatch: expected {}, found {}",
                expected.as_str(),
                found.as_str()
            ),
        }
    }
}

impl std::error::Error for RenderError {}

impl From<TokenError> for RenderError {
    fn from(e: TokenError) -> Self {
        match e {
            TokenError::InvalidMnemonicIndex(index) => Self::InvalidTableIndex {
                table: HostTable::Mnemonic,
                index,
            },
            TokenError::InvalidRegisterIndex(index) => Self::InvalidTableIndex {
                table: HostTable::Register,
                index,
            },
            TokenError::InvalidSafeTokenIndex(index) => Self::InvalidTableIndex {
                table: HostTable::SafeToken,
                index,
            },
            TokenError::InvalidNumberWidth(w) => Self::InvalidNumberWidth(w),
        }
    }
}

pub(crate) fn safe_token(index: u16) -> Result<&'static str, RenderError> {
    lyse_proto::token::safe_token_name(index).ok_or(RenderError::InvalidTableIndex {
        table: HostTable::SafeToken,
        index,
    })
}

pub const TIER_WORDS: [&str; 4] = ["guess", "evidenced", "verified", "human"];

pub fn contains_tier_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    TIER_WORDS.iter().any(|w| lower.contains(w))
}

#[cfg(test)]
mod tests;
