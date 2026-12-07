//! Closed WARP library matching (Vector35 WARP 1.0.1).
//!
//! A WARP signature file maps function GUIDs (UUIDv5 over masked basic-block
//! bytes) to symbol names. The user provides the file; lyse never ships one.
//!
//! Names from a signature file are never shown as text (INV-RED-3). The index
//! keeps only `GUID -> allowlist index`: a name becomes a
//! [`lyse_proto::token::SAFE_TOKENS`] index when it is allowlisted, and is
//! otherwise forgotten. A matched function is still marked as a library
//! function (`is_lib = true`) so T2 and T3 skip it (§8.2 rule 4).
//!
//! - Always built: [`WarpIndex`], [`WarpMatch`], and [`match_functions`].
//! - Feature `warp`: [`WarpIndex::from_warp_bytes`] parses `.warp` files with
//!   the `warp` crate, and [`function_guid_from_blocks`] computes WARP GUIDs
//!   from already-masked basic-block bytes. The live backend uses
//!   `warp_ninja::function_guid`, which applies WARP's own masking.

use std::collections::HashMap;

use lyse_proto::token::lookup_safe_token;

use crate::backend::RawFacts;

/// A 16-byte WARP function GUID.
pub type Guid = [u8; 16];

/// Largest signature file accepted, in bytes.
pub const MAX_WARP_FILE_BYTES: usize = 256 << 20;
/// Most distinct GUIDs kept in an index.
pub const MAX_WARP_ENTRIES: usize = 4 << 20;

/// What a GUID resolves to. Closed: an allowlist index or nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// Every name seen for this GUID maps to the same allowlist index.
    Safe(u16),
    /// The GUID is a known library function whose name is not shown.
    Library,
}

/// GUID to allowlist-index lookup. Holds no target or signature text.
#[derive(Debug, Default, Clone)]
pub struct WarpIndex {
    by_guid: HashMap<Guid, Entry>,
    /// Entries dropped by [`MAX_WARP_ENTRIES`].
    pub dropped: u64,
}

/// Why a signature file was rejected. Closed and text-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpError {
    TooLarge,
    Malformed,
}

/// One closed library match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpMatch {
    pub entry_va: u64,
    pub guid: Guid,
    /// Allowlist index of the matched name, if allowlisted (INV-RED-3).
    pub lib_safe_token: Option<u16>,
}

impl WarpIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.by_guid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_guid.is_empty()
    }

    /// Add one `(GUID, name)` pair. The name is only looked up in the
    /// allowlist and is not stored.
    pub fn insert(&mut self, guid: Guid, name: &str) {
        let new = match lookup_safe_token(name) {
            Some(idx) => Entry::Safe(idx),
            None => Entry::Library,
        };
        self.insert_entry(guid, new);
    }

    /// Fold another index into this one, with the same conflict rule.
    pub fn merge(&mut self, other: WarpIndex) {
        self.dropped = self.dropped.saturating_add(other.dropped);
        for (g, e) in other.by_guid {
            self.insert_entry(g, e);
        }
    }

    fn insert_entry(&mut self, guid: Guid, new: Entry) {
        let len = self.by_guid.len();
        match self.by_guid.get_mut(&guid) {
            Some(e) => {
                // Conflicting names for one GUID: keep it a library function
                // but show no name.
                if *e != new {
                    *e = Entry::Library;
                }
            }
            None if len < MAX_WARP_ENTRIES => {
                self.by_guid.insert(guid, new);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    pub fn from_entries<'a>(entries: impl IntoIterator<Item = (Guid, &'a str)>) -> Self {
        let mut idx = Self::new();
        for (g, n) in entries {
            idx.insert(g, n);
        }
        idx
    }

    /// `None`: no match. `Some(None)`: library function with no shown name.
    pub fn lookup(&self, guid: &Guid) -> Option<Option<u16>> {
        self.by_guid.get(guid).map(|e| match e {
            Entry::Safe(i) => Some(*i),
            Entry::Library => None,
        })
    }

    /// Parse a WARP signature file and index every function in its signature
    /// chunks.
    #[cfg(feature = "warp")]
    pub fn from_warp_bytes(bytes: &[u8]) -> Result<Self, WarpError> {
        use ::warp::WarpFile;
        use ::warp::chunk::ChunkKind;

        if bytes.len() > MAX_WARP_FILE_BYTES {
            return Err(WarpError::TooLarge);
        }
        let file = WarpFile::from_bytes(bytes).ok_or(WarpError::Malformed)?;
        let mut idx = Self::new();
        for chunk in &file.chunks {
            if let ChunkKind::Signature(sc) = &chunk.kind {
                for f in sc.functions() {
                    idx.insert(*f.guid.guid.as_bytes(), &f.symbol.name);
                }
            }
        }
        Ok(idx)
    }
}

/// WARP function GUID from basic blocks whose bytes are already masked, in
/// ascending address order, per the WARP specification:
/// `UUIDv5(NS_FUNCTION, concat(UUIDv5(NS_BASICBLOCK, block_bytes)))`.
#[cfg(feature = "warp")]
pub fn function_guid_from_blocks<B: AsRef<[u8]>>(blocks: &[B]) -> Guid {
    use ::warp::signature::basic_block::BasicBlockGUID;
    use ::warp::signature::function::FunctionGUID;

    let bbs: Vec<BasicBlockGUID> = blocks
        .iter()
        .map(|b| BasicBlockGUID::from(b.as_ref()))
        .collect();
    *FunctionGUID::from_basic_blocks(&bbs).guid.as_bytes()
}

/// Match every function that carries a WARP GUID against the index.
pub fn match_functions(facts: &RawFacts, index: &WarpIndex) -> Vec<WarpMatch> {
    facts
        .functions
        .iter()
        .filter_map(|f| {
            let guid = f.warp_guid?;
            let lib_safe_token = index.lookup(&guid)?;
            Some(WarpMatch {
                entry_va: f.start,
                guid,
                lib_safe_token,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RawFunction;
    use lyse_proto::caps::TargetFormatIsa;

    fn func(start: u64, guid: Option<Guid>) -> RawFunction {
        RawFunction {
            start,
            end: start + 0x10,
            blocks: vec![(start, start + 0x10)],
            is_lib: false,
            name: None,
            bytes: vec![0xc3],
            warp_guid: guid,
        }
    }

    #[test]
    fn index_keeps_only_allowlist_indices() {
        let idx = WarpIndex::from_entries([([1; 16], "memcpy"), ([2; 16], "secret_internal_fn")]);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.lookup(&[1; 16]), Some(lookup_safe_token("memcpy")));
        assert_eq!(idx.lookup(&[2; 16]), Some(None));
        assert_eq!(idx.lookup(&[3; 16]), None);
        assert!(!format!("{idx:?}").contains("secret_internal_fn"));
    }

    #[test]
    fn conflicting_names_hide_the_name() {
        let idx = WarpIndex::from_entries([([1; 16], "memcpy"), ([1; 16], "memmove")]);
        assert_eq!(idx.lookup(&[1; 16]), Some(None));
        let same = WarpIndex::from_entries([([1; 16], "memcpy"), ([1; 16], "memcpy")]);
        assert_eq!(same.lookup(&[1; 16]), Some(lookup_safe_token("memcpy")));
    }

    #[test]
    fn merge_applies_the_conflict_rule() {
        let mut a = WarpIndex::from_entries([([1; 16], "memcpy"), ([2; 16], "strlen")]);
        let b = WarpIndex::from_entries([([1; 16], "memset"), ([3; 16], "free")]);
        a.merge(b);
        assert_eq!(a.len(), 3);
        assert_eq!(a.lookup(&[1; 16]), Some(None));
        assert_eq!(a.lookup(&[2; 16]), Some(lookup_safe_token("strlen")));
        assert_eq!(a.lookup(&[3; 16]), Some(lookup_safe_token("free")));
    }

    #[test]
    fn matches_only_functions_with_known_guids() {
        let mut facts = RawFacts::empty(TargetFormatIsa::ElfX86_64);
        facts.functions.push(func(0x1000, Some([1; 16])));
        facts.functions.push(func(0x2000, Some([9; 16])));
        facts.functions.push(func(0x3000, None));
        let idx = WarpIndex::from_entries([([1; 16], "strlen")]);
        let m = match_functions(&facts, &idx);
        assert_eq!(
            m,
            vec![WarpMatch {
                entry_va: 0x1000,
                guid: [1; 16],
                lib_safe_token: lookup_safe_token("strlen"),
            }]
        );
    }

    #[cfg(feature = "warp")]
    #[test]
    fn guid_matches_warp_reference_vector() {
        // Reference vector from the warp crate's own test suite.
        use ::warp::signature::basic_block::BasicBlockGUID;
        use ::warp::signature::function::FunctionGUID;
        use std::str::FromStr;
        let bbs = [
            "e930c560-7b77-4f73-8b59-2ef6da75dcd4",
            "3a4bf915-666f-44ad-8a7e-a2fea8f3a62a",
            "0ffbfcd4-ac77-4b47-9696-006fa040167c",
        ]
        .map(|s| BasicBlockGUID::from_str(s).unwrap());
        let want = FunctionGUID::from_str("1bef6187-74d9-5ebe-a0eb-4dbe6a97e578").unwrap();
        assert_eq!(FunctionGUID::from_basic_blocks(&bbs), want);

        // Our helper hashes block bytes first, then the function.
        let blocks: [&[u8]; 2] = [&[0x55, 0x48, 0x89, 0xe5], &[0xc3]];
        let manual = FunctionGUID::from_basic_blocks(&[
            BasicBlockGUID::from(blocks[0]),
            BasicBlockGUID::from(blocks[1]),
        ]);
        assert_eq!(function_guid_from_blocks(&blocks), *manual.guid.as_bytes());
    }

    #[cfg(feature = "warp")]
    #[test]
    fn parses_warp_signature_files() {
        use ::warp::chunk::{Chunk, ChunkKind, CompressionType};
        use ::warp::mock::mock_function;
        use ::warp::signature::chunk::SignatureChunk;
        use ::warp::{WarpFile, WarpFileHeader};

        let funcs = vec![mock_function("memset"), mock_function("hidden_LYSECANARY")];
        let sc = SignatureChunk::new(&funcs).unwrap();
        let chunk = Chunk::new(ChunkKind::Signature(sc), CompressionType::None);
        let bytes = WarpFile::new(WarpFileHeader::new(), vec![chunk]).to_bytes();

        let idx = WarpIndex::from_warp_bytes(&bytes).unwrap();
        assert_eq!(idx.len(), 2);
        assert_eq!(
            idx.lookup(funcs[0].guid.guid.as_bytes()),
            Some(lookup_safe_token("memset"))
        );
        assert_eq!(idx.lookup(funcs[1].guid.guid.as_bytes()), Some(None));
        assert!(!format!("{idx:?}").contains("LYSECANARY"));

        assert_eq!(
            WarpIndex::from_warp_bytes(b"not a warp file").err(),
            Some(WarpError::Malformed)
        );
    }
}
