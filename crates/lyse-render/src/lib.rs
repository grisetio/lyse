#![forbid(unsafe_code)]

//! Trusted host renderer for `lyse` (clean-room component #2, §8.3).
//!
//! `lyse-render` produces every display byte of the `fn/` and `idx/` files of a
//! workspace (§3.5). Its inputs are limited to (INV-RED-4):
//!
//! - the closed Token IR of [`lyse_proto::token`],
//! - host-owned tables ([`SAFE_TOKENS`](lyse_proto::token::SAFE_TOKENS),
//!   [`MNEMONICS`](lyse_proto::token::MNEMONICS),
//!   [`REGISTERS`](lyse_proto::token::REGISTERS)),
//! - numbers, closed enums, and canonical handles,
//! - winning claim values held by a [`ClaimsOverlay`], which re-validates each
//!   value against the INV-CLM-1 grammar and never stores a tier.
//!
//! Every table index is bounds-checked (INV-RED-3). Rendered files never carry
//! tier labels (INV-CLM-3): the overlay has no tier field, the host vocabulary
//! contains no tier word, and a claim value that spells a tier word is masked
//! and falls back to the host-generated default name.
//!
//! Publication writes a temporary file in the destination directory, sets the
//! final mode, then `rename()`s it (INV-GEN-1, INV-DB-1). [`write_atomic`] adds
//! `sync_all()` for durable files; [`write_atomic_synced_data`] and
//! [`write_atomic_batch_file`] + [`sync_dir_data`] are the cheaper levels for
//! rebuildable workspace caches (`fn/`, `idx/`, `MANIFEST`).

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

/// Host-owned lookup table addressed by a token index (INV-RED-3).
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

/// Typed rendering errors. Every variant carries enums and numbers only (INV-RED-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderError {
    /// A token or row referenced an index outside a host table (INV-RED-3).
    InvalidTableIndex { table: HostTable, index: u16 },
    /// A `Number` token carried a bit width outside `1..=64`.
    InvalidNumberWidth(u8),
    /// The header kind does not match the requested rendering.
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

/// Resolve a safe-token index against the host allowlist (INV-RED-3).
pub(crate) fn safe_token(index: u16) -> Result<&'static str, RenderError> {
    lyse_proto::token::safe_token_name(index).ok_or(RenderError::InvalidTableIndex {
        table: HostTable::SafeToken,
        index,
    })
}

/// Lowercase tier words. `verified-stale` and `verified(degraded)` contain `verified`.
pub const TIER_WORDS: [&str; 4] = ["guess", "evidenced", "verified", "human"];

/// True when `text` contains a tier word, compared case-insensitively as a
/// substring (INV-CLM-3). This is deliberately stricter than a word match, so
/// that a plain `grep -i` over rendered files can never find a tier label.
pub fn contains_tier_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    TIER_WORDS.iter().any(|w| lower.contains(w))
}

#[cfg(test)]
mod tests;
