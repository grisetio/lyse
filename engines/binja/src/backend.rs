//! Engine backends. A backend opens one sample read-only and hands raw,
//! untrusted engine output to [`crate::translate`].
//!
//! Everything in this module that holds text ([`RawFacts`], [`RawToken`]) is
//! hostile target-derived data. It never leaves the process: the only consumer
//! is the closed translator, and [`BackendError`] carries no text.
//!
//! - [`UnavailableBackend`] is the default build. It answers every call with
//!   [`BackendError::SdkNotBuilt`], so `w-binja` speaks the full protocol on
//!   any host without a Binary Ninja installation.
//! - `BinjaBackend` (feature `binja-sdk`) drives the user's Binary Ninja
//!   through the `binaryninja` crate at `stable/6.0.10905`. It is a read-only
//!   producer of facts (NG-3).

use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::wire::{SegKind, XrefKind};

/// Why a backend call failed. Closed and text-free (INV-RED-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    /// This build has no live engine (the `binja-sdk` feature is off).
    SdkNotBuilt,
    /// The core could not be initialized (missing install or license).
    InitFailed,
    /// The sample or database could not be staged or opened.
    OpenFailed,
    /// No function starts at the requested address.
    NotFound,
    /// The engine reported a failure for this function.
    EngineFailed,
}

/// Segment as reported by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSegment {
    pub start: u64,
    pub end: u64,
    /// Bit 0 = R, bit 1 = W, bit 2 = X.
    pub perms: u8,
    pub kind: SegKind,
    /// File offset of `start`, when the segment is file-backed.
    pub file_off: Option<u64>,
    pub file_size: u64,
}

/// Function as reported by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFunction {
    pub start: u64,
    pub end: u64,
    /// Basic blocks as `[start, end)` ranges.
    pub blocks: Vec<(u64, u64)>,
    /// The engine marked this a library function.
    pub is_lib: bool,
    /// Engine name. Untrusted target text.
    pub name: Option<String>,
    /// Function bytes `[start, end)`, capped by the backend.
    pub bytes: Vec<u8>,
    /// WARP function GUID, when the backend computed one.
    pub warp_guid: Option<[u8; 16]>,
}

/// A string the engine found. `bytes` is untrusted target data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawString {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub file_off: Option<u64>,
}

/// A name the engine knows at an address. `name` is untrusted target text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawName {
    pub va: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawXref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
}

/// Whole-view facts for T0+T1 and for symbol resolution in T3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFacts {
    pub format: TargetFormatIsa,
    pub segments: Vec<RawSegment>,
    pub functions: Vec<RawFunction>,
    pub names: Vec<RawName>,
    pub strings: Vec<RawString>,
    /// Imported names. Untrusted target text.
    pub imports: Vec<RawName>,
    pub xrefs: Vec<RawXref>,
}

impl RawFacts {
    pub fn empty(format: TargetFormatIsa) -> Self {
        Self {
            format,
            segments: Vec::new(),
            functions: Vec::new(),
            names: Vec::new(),
            strings: Vec::new(),
            imports: Vec::new(),
            xrefs: Vec::new(),
        }
    }
}

/// Backend-neutral mirror of the `binaryninja::disassembly::
/// InstructionTextTokenKind` variants the translator understands. Payloads
/// are the engine's numbers; the token's display text lives in
/// [`RawToken::text`] and is untrusted.
#[derive(Debug, Clone, PartialEq)]
pub enum RawTokenKind {
    /// Generic syntax text: spaces, parentheses, separators.
    Text,
    Keyword,
    /// Operators such as `+`, `=`, `->`.
    Operation,
    Brace,
    Integer {
        value: u64,
        size: Option<usize>,
    },
    PossibleAddress {
        value: u64,
    },
    CodeRelativeAddress {
        value: u64,
    },
    FloatingPoint,
    CharacterConstant,
    /// A string literal whose bytes live at `value`.
    String {
        value: u64,
    },
    CodeSymbol {
        value: u64,
    },
    DataSymbol {
        value: u64,
    },
    Import {
        target: u64,
    },
    IndirectImport {
        target: u64,
    },
    ExternalSymbol {
        value: u64,
    },
    LocalVariable {
        variable_id: u64,
    },
    StackVariable {
        variable_id: u64,
    },
    ArgumentName,
    GotoLabel {
        target: u64,
    },
    FieldName {
        offset: u64,
        type_names: Vec<String>,
    },
    StructOffset {
        offset: u64,
        type_names: Vec<String>,
    },
    TypeName,
    EnumerationMember {
        value: u64,
    },
    ArrayIndex {
        index: u64,
    },
    Register,
    Instruction,
    Indentation,
    NewLine,
    /// Everything the translator drops: comments, annotations, tags, hex
    /// dumps, opcodes, address displays, collapse indicators, namespaces,
    /// possible-value annotations, and any kind added later.
    Dropped,
}

/// One engine token. `text` is untrusted target text.
#[derive(Debug, Clone, PartialEq)]
pub struct RawToken {
    pub kind: RawTokenKind,
    pub text: String,
}

impl RawToken {
    pub fn new(kind: RawTokenKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// "Pseudo C" output for one function, one `Vec` per display line.
#[derive(Debug, Clone, PartialEq)]
pub struct RawPseudocode {
    pub entry_va: u64,
    pub lines: Vec<Vec<RawToken>>,
}

/// A read-only engine session over one sample.
pub trait Backend {
    /// Whole-view facts. Called once per session; the service caches it.
    fn facts(&mut self) -> Result<RawFacts, BackendError>;
    /// "Pseudo C" for the function that starts at `entry_va`.
    fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError>;
}

/// The default backend when the `binja-sdk` feature is off.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableBackend;

impl Backend for UnavailableBackend {
    fn facts(&mut self) -> Result<RawFacts, BackendError> {
        Err(BackendError::SdkNotBuilt)
    }

    fn decompile(&mut self, _entry_va: u64) -> Result<RawPseudocode, BackendError> {
        Err(BackendError::SdkNotBuilt)
    }
}

/// Most bytes read per function for the `range-v1` content hash.
pub const MAX_FN_BYTES: usize = 1 << 20;
/// Most bytes read per string.
pub const MAX_STRING_BYTES: usize = 1 << 16;
/// Most "Pseudo C" lines read per function.
pub const MAX_LINES: usize = 1 << 16;

#[cfg(feature = "binja-sdk")]
pub use live::{BinjaBackend, BinjaConfig};

#[cfg(feature = "binja-sdk")]
mod live {
    //! Live Binary Ninja backend over the `binaryninja` crate.
    //!
    //! Read-only by construction (NG-3):
    //!
    //! - The input (a raw sample or an existing `.bndb`) is copied into a
    //!   private `0700` scratch directory, and the core loads the copy. The
    //!   directory is deleted on drop.
    //! - This module never saves, never creates a database, and never calls a
    //!   view or function mutator. The unit test
    //!   `backend_source_has_no_view_writes` enforces this.
    //! - Analysis runs in memory only (`update_analysis_and_wait`), and the
    //!   file metadata is closed without saving on drop.
    //! - User plugins and repository plugins are not loaded, so no third-party
    //!   code runs in the worker or prints to stdout (INV-RED-5).

    use std::fs;
    use std::path::{Path, PathBuf};

    use binaryninja::binary_view::BinaryView;
    use binaryninja::disassembly::{
        DisassemblyOption, DisassemblySettings, InstructionTextToken, InstructionTextTokenKind,
    };
    use binaryninja::function::Function;
    use binaryninja::headless::{InitializationOptions, Session};
    use binaryninja::linear_view::LinearViewObject;
    use binaryninja::rc::Ref;
    use binaryninja::symbol::SymbolType;
    use lyse_proto::caps::TargetFormatIsa;
    use lyse_proto::wire::{SegKind, XrefKind};

    use super::{
        Backend, BackendError, MAX_FN_BYTES, MAX_LINES, MAX_STRING_BYTES, RawFacts, RawFunction,
        RawName, RawPseudocode, RawSegment, RawString, RawToken, RawTokenKind, RawXref,
    };

    /// How to open the user's sample.
    #[derive(Debug, Clone)]
    pub struct BinjaConfig {
        /// The raw sample.
        pub sample: PathBuf,
        /// An existing `.bndb` to read instead of re-analysing `sample`.
        pub bndb: Option<PathBuf>,
        /// Parent of the private scratch directory.
        pub scratch_root: PathBuf,
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_scratch(root: &Path) -> Result<Scratch, BackendError> {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let nonce = lyse_proto::hash::sha256(format!("{t}:{}", std::process::id()).as_bytes());
        let dir = root.join(format!(
            "lyse-binja-{}",
            lyse_proto::hash::hex_encode(&nonce[..8])
        ));
        fs::create_dir(&dir).map_err(|_| BackendError::OpenFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| BackendError::OpenFailed)?;
        }
        Ok(Scratch(dir))
    }

    pub struct BinjaBackend {
        // Field order matters: the view closes before the session shuts the
        // core down, and both before the scratch directory is removed.
        view: Ref<BinaryView>,
        _session: Session,
        _scratch: Scratch,
    }

    impl Drop for BinjaBackend {
        fn drop(&mut self) {
            // Close without saving.
            self.view.file().close();
        }
    }

    impl BinjaBackend {
        pub fn open(cfg: &BinjaConfig) -> Result<Self, BackendError> {
            let opts = InitializationOptions::default()
                .with_user_plugins(false)
                .with_repo_plugins(false);
            let session = Session::new_with_opts(opts).map_err(|_| BackendError::InitFailed)?;
            let scratch = make_scratch(&cfg.scratch_root)?;
            let (input, name) = match &cfg.bndb {
                Some(db) => (db.as_path(), "input.bndb"),
                None => (cfg.sample.as_path(), "input.bin"),
            };
            let staged = scratch.0.join(name);
            fs::copy(input, &staged).map_err(|_| BackendError::OpenFailed)?;
            let view = session.load(&staged).ok_or(BackendError::OpenFailed)?;
            // In-memory analysis only; nothing is persisted.
            view.update_analysis_and_wait();
            Ok(Self {
                view,
                _session: session,
                _scratch: scratch,
            })
        }

        fn format(&self) -> TargetFormatIsa {
            let arch = self
                .view
                .default_arch()
                .map(|a| a.name().to_string())
                .unwrap_or_default();
            match (self.view.view_type().as_str(), arch.as_str()) {
                ("ELF", "x86_64") => TargetFormatIsa::ElfX86_64,
                ("ELF", "aarch64") => TargetFormatIsa::ElfAarch64,
                ("Mach-O", "x86_64") => TargetFormatIsa::MachoX86_64,
                ("Mach-O", "aarch64") => TargetFormatIsa::MachoArm64,
                ("PE", "x86_64") => TargetFormatIsa::PeX86_64,
                _ => TargetFormatIsa::Other,
            }
        }

        fn function_at(&self, entry_va: u64) -> Option<Ref<Function>> {
            self.view
                .functions_at(entry_va)
                .iter()
                .find(|f| f.start() == entry_va)
                .map(|f| f.to_owned())
        }
    }

    fn lossy(s: &binaryninja::string::BnString) -> String {
        s.to_string_lossy().into_owned()
    }

    fn token_kind(kind: &InstructionTextTokenKind) -> RawTokenKind {
        use InstructionTextTokenKind as K;
        match kind {
            K::Text => RawTokenKind::Text,
            K::Keyword { .. } => RawTokenKind::Keyword,
            K::Operation | K::OperandSeparator => RawTokenKind::Operation,
            K::Brace { .. } | K::BeginMemoryOperand | K::EndMemoryOperand => RawTokenKind::Brace,
            K::Integer { value, size, .. } => RawTokenKind::Integer {
                value: *value,
                size: *size,
            },
            K::PossibleAddress { value, .. } => RawTokenKind::PossibleAddress { value: *value },
            K::CodeRelativeAddress { value, .. } => {
                RawTokenKind::CodeRelativeAddress { value: *value }
            }
            K::FloatingPoint { .. } => RawTokenKind::FloatingPoint,
            K::CharacterConstant { .. } => RawTokenKind::CharacterConstant,
            K::String { value } => RawTokenKind::String { value: *value },
            K::CodeSymbol { value, .. } => RawTokenKind::CodeSymbol { value: *value },
            K::DataSymbol { value, .. } => RawTokenKind::DataSymbol { value: *value },
            K::Import { target } => RawTokenKind::Import { target: *target },
            K::IndirectImport { target, .. } => RawTokenKind::IndirectImport { target: *target },
            K::ExternalSymbol { value } => RawTokenKind::ExternalSymbol { value: *value },
            K::LocalVariable { variable_id, .. } => RawTokenKind::LocalVariable {
                variable_id: *variable_id,
            },
            K::StackVariable { variable_id } => RawTokenKind::StackVariable {
                variable_id: *variable_id,
            },
            K::ArgumentName { .. } => RawTokenKind::ArgumentName,
            K::GotoLabel { target } => RawTokenKind::GotoLabel { target: *target },
            K::FieldName { offset, type_names } => RawTokenKind::FieldName {
                offset: *offset,
                type_names: type_names.clone(),
            },
            K::StructOffset { offset, type_names } => RawTokenKind::StructOffset {
                offset: *offset,
                type_names: type_names.clone(),
            },
            K::TypeName => RawTokenKind::TypeName,
            K::EnumerationMember { value, .. } => RawTokenKind::EnumerationMember { value: *value },
            K::ArrayIndex { index } => RawTokenKind::ArrayIndex { index: *index },
            K::Register => RawTokenKind::Register,
            K::Instruction => RawTokenKind::Instruction,
            K::Indentation => RawTokenKind::Indentation,
            K::NewLine { .. } => RawTokenKind::NewLine,
            _ => RawTokenKind::Dropped,
        }
    }

    fn raw_token(t: &InstructionTextToken) -> RawToken {
        RawToken::new(token_kind(&t.kind), t.text.clone())
    }

    impl Backend for BinjaBackend {
        fn facts(&mut self) -> Result<RawFacts, BackendError> {
            let view = &self.view;
            let mut facts = RawFacts::empty(self.format());

            for seg in view.segments().iter() {
                let r = seg.address_range();
                let mut perms = 0u8;
                if seg.readable() {
                    perms |= 1;
                }
                if seg.writable() {
                    perms |= 2;
                }
                if seg.executable() {
                    perms |= 4;
                }
                let backing = seg.parent_backing();
                let kind = if seg.executable() || seg.contains_code() {
                    SegKind::Code
                } else if backing.is_none() && seg.writable() {
                    SegKind::Bss
                } else if seg.writable() {
                    SegKind::Data
                } else if seg.contains_data() || seg.readable() {
                    SegKind::RoData
                } else {
                    SegKind::Other
                };
                facts.segments.push(RawSegment {
                    start: r.start,
                    end: r.end,
                    perms,
                    kind,
                    file_off: backing.as_ref().map(|b| b.start),
                    file_size: backing.map(|b| b.end.saturating_sub(b.start)).unwrap_or(0),
                });
            }

            for f in view.functions().iter() {
                let start = f.start();
                let blocks: Vec<(u64, u64)> = f
                    .basic_blocks()
                    .iter()
                    .map(|b| (b.start_index(), b.end_index()))
                    .collect();
                let end = blocks
                    .iter()
                    .map(|b| b.1)
                    .max()
                    .unwrap_or(start)
                    .max(f.highest_address().saturating_add(1));
                let len = usize::try_from(end.saturating_sub(start))
                    .unwrap_or(usize::MAX)
                    .min(MAX_FN_BYTES);
                let sym = f.symbol();
                let warp_guid = f
                    .lifted_il()
                    .ok()
                    .map(|il| *warp_ninja::function_guid(&f, &il).guid.as_bytes());
                facts.functions.push(RawFunction {
                    start,
                    end,
                    blocks,
                    is_lib: sym.sym_type() == SymbolType::LibraryFunction,
                    name: Some(lossy(&sym.raw_name())),
                    bytes: view.read_vec(start, len),
                    warp_guid,
                });

                for site in f.call_sites().iter() {
                    for to in view.code_refs_from_addr(site.address, Some(&f)) {
                        facts.xrefs.push(RawXref {
                            from: site.address,
                            to,
                            kind: XrefKind::Call,
                        });
                    }
                }
                for bb in f.basic_blocks().iter() {
                    for addr in bb.iter() {
                        for d in view.data_refs_from_addr(addr).iter() {
                            facts.xrefs.push(RawXref {
                                from: addr,
                                to: d.address,
                                kind: XrefKind::Addr,
                            });
                        }
                    }
                }
            }

            for sym in view.symbols().iter() {
                let raw = RawName {
                    va: sym.address(),
                    name: lossy(&sym.raw_name()),
                };
                if matches!(
                    sym.sym_type(),
                    SymbolType::ImportedFunction
                        | SymbolType::ImportAddress
                        | SymbolType::ImportedData
                        | SymbolType::External
                ) {
                    facts.imports.push(raw.clone());
                }
                facts.names.push(raw);
            }

            for s in view.strings().iter() {
                let len = s.length.min(MAX_STRING_BYTES);
                facts.strings.push(RawString {
                    va: s.start,
                    bytes: view.read_vec(s.start, len),
                    file_off: None,
                });
            }
            Ok(facts)
        }

        fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError> {
            let f = self.function_at(entry_va).ok_or(BackendError::NotFound)?;
            if f.analysis_skipped() {
                return Err(BackendError::EngineFailed);
            }
            let settings = DisassemblySettings::new();
            settings.set_option(DisassemblyOption::ShowAddress, false);
            settings.set_option(DisassemblyOption::WaitForIL, true);
            settings.set_option(DisassemblyOption::ShowCollapseIndicators, false);
            let obj = LinearViewObject::single_function_language_representation(
                &f, &settings, "Pseudo C",
            );
            let mut cursor = obj.create_cursor();
            cursor.seek_to_start();
            let mut lines = Vec::new();
            loop {
                for line in cursor.lines().iter() {
                    if lines.len() >= MAX_LINES {
                        break;
                    }
                    lines.push(line.contents.tokens.iter().map(raw_token).collect());
                }
                if lines.len() >= MAX_LINES || !cursor.next() {
                    break;
                }
            }
            Ok(RawPseudocode { entry_va, lines })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_backend_reports_sdk_not_built() {
        let mut b = UnavailableBackend;
        assert_eq!(b.facts(), Err(BackendError::SdkNotBuilt));
        assert_eq!(b.decompile(0x1000), Err(BackendError::SdkNotBuilt));
    }

    /// NG-3: the live backend must never call a Binary Ninja API that writes
    /// a database, the view, or analysis metadata. This scans the source of
    /// this module, feature on or off.
    #[test]
    fn backend_source_has_no_view_writes() {
        let src = include_str!("backend.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let forbidden = [
            ".save",
            "create_database",
            "save_auto_snapshot",
            ".set_name",
            ".add_user_function",
            ".add_auto_function",
            ".create_user_function",
            ".define_user_symbol",
            ".define_auto_symbol",
            ".undefine_",
            ".set_comment",
            ".set_user_",
            ".set_auto_",
            ".store_metadata",
            ".remove_metadata",
            ".apply_",
            ".remove_",
            ".write(",
            ".insert(",
            ".add_tag",
            ".add_user_",
            ".define_user_type",
            ".reanalyze",
        ];
        for f in forbidden {
            assert!(!code.contains(f), "backend calls a write API: {f}");
        }
        assert!(code.contains("self.view.file().close()"));
        assert!(code.contains("with_user_plugins(false)"));
    }
}
