//! Engine backends. A backend opens one sample read-only and hands raw,
//! untrusted engine output to [`crate::translate`].
//!
//! Everything in this module that holds text ([`RawFacts`], [`RawPseudocode`])
//! is hostile target-derived data. It never leaves the process: the only
//! consumer is the closed translator, and [`BackendError`] carries no text.
//!
//! - [`UnavailableBackend`] is the default build. It answers every call with
//!   [`BackendError::SdkNotBuilt`], so `w-ida` speaks the full protocol on any
//!   host without an IDA installation.
//! - `IdaBackend` (feature `ida-sdk`) drives the user's IDA Pro 9.5 through
//!   `idalib` 0.11.1. It is a read-only producer of facts (NG-3).

use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::wire::{SegKind, XrefKind};

/// Why a backend call failed. Closed and text-free (INV-RED-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    /// This build has no live engine (the `ida-sdk` feature is off).
    SdkNotBuilt,
    /// The engine library or its license could not be initialized.
    InitFailed,
    /// The sample or database could not be staged or opened.
    OpenFailed,
    /// The Hex-Rays decompiler is not available for this database.
    DecompilerUnavailable,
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
    /// File offset of `start`, when the engine knows it.
    pub file_off: Option<u64>,
    pub file_size: u64,
    /// Imports or externs live here.
    pub is_import: bool,
}

/// Function as reported by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFunction {
    pub start: u64,
    pub end: u64,
    /// Basic blocks as `[start, end)` ranges.
    pub blocks: Vec<(u64, u64)>,
    /// The engine marked this a library function (FLIRT or similar).
    pub is_lib: bool,
    /// Engine name. Untrusted target text.
    pub name: Option<String>,
    /// Function bytes `[start, end)`, capped by the backend.
    pub bytes: Vec<u8>,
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

/// Whole-database facts for T0+T1 and for symbol resolution in T3.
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
    /// Names of local types (structs, unions, enums, typedefs). Untrusted.
    pub type_names: Vec<String>,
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
            type_names: Vec::new(),
        }
    }
}

/// Hex-Rays output for one function. `text` is untrusted target text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPseudocode {
    pub entry_va: u64,
    pub text: String,
}

/// A read-only engine session over one sample.
pub trait Backend {
    /// Whole-database facts. Called once per session; the service caches it.
    fn facts(&mut self) -> Result<RawFacts, BackendError>;
    /// Hex-Rays pseudocode for the function that starts at `entry_va`.
    fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError>;
}

/// The default backend when the `ida-sdk` feature is off.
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

#[cfg(feature = "ida-sdk")]
pub use ida::{IdaBackend, IdaConfig};

#[cfg(feature = "ida-sdk")]
mod ida {
    //! Live IDA Pro 9.5 backend over `idalib` 0.11.1.
    //!
    //! Read-only by construction (NG-3):
    //!
    //! - The input (a raw sample or an existing `.i64`/`.idb`) is copied into a
    //!   private scratch directory, and IDA opens the copy. IDA's unpacked
    //!   database files are created next to the copy, never next to the
    //!   user's file.
    //! - The database is opened with `save = false`, so IDA discards every
    //!   in-memory change on close. The scratch directory is deleted on drop.
    //! - This module calls no `idalib` mutator (`set_cmt*`, `append_cmt*`,
    //!   `remove_cmt*`, `add_function*`, `remove_function`, `set_name`,
    //!   `make_signatures`, `save_on_close(true)`, `modify_*_config`). The unit
    //!   test `backend_source_has_no_idb_writes` enforces this.
    //! - IDA console output is disabled so target names that IDA would print
    //!   never reach stdout, which carries closed frames only (INV-RED-5).

    use std::fs;
    use std::path::{Path, PathBuf};

    use idalib::func::FunctionFlags;
    use idalib::idb::{IDB, IDBOpenOptions};
    use idalib::meta::FileType;
    use idalib::xref::{CodeRef, DataRef, XRefQuery, XRefType};
    use lyse_proto::caps::TargetFormatIsa;
    use lyse_proto::wire::{SegKind, XrefKind};

    use super::{
        Backend, BackendError, MAX_FN_BYTES, RawFacts, RawFunction, RawName, RawPseudocode,
        RawSegment, RawString, RawXref,
    };
    use crate::translate::parse_type_names;

    /// How to open the user's sample.
    #[derive(Debug, Clone)]
    pub struct IdaConfig {
        /// The raw sample.
        pub sample: PathBuf,
        /// An existing IDA database to read instead of re-analysing `sample`.
        pub idb: Option<PathBuf>,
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
        let mut nonce = [0u8; 8];
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        nonce.copy_from_slice(
            &lyse_proto::hash::sha256(format!("{t}:{}", std::process::id()).as_bytes())[..8],
        );
        let dir = root.join(format!("lyse-ida-{}", lyse_proto::hash::hex_encode(&nonce)));
        fs::create_dir(&dir).map_err(|_| BackendError::OpenFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| BackendError::OpenFailed)?;
        }
        Ok(Scratch(dir))
    }

    pub struct IdaBackend {
        // Field order matters: the database closes before the scratch
        // directory is removed.
        idb: IDB,
        _scratch: Scratch,
    }

    impl IdaBackend {
        pub fn open(cfg: &IdaConfig) -> Result<Self, BackendError> {
            idalib::force_batch_mode();
            idalib::enable_console_messages(false);
            let scratch = make_scratch(&cfg.scratch_root)?;
            let (input, is_db) = match &cfg.idb {
                Some(db) => (db.as_path(), true),
                None => (cfg.sample.as_path(), false),
            };
            let ext = if is_db {
                input
                    .extension()
                    .and_then(|e| e.to_str())
                    .filter(|e| matches!(*e, "i64" | "idb"))
                    .unwrap_or("i64")
            } else {
                "bin"
            };
            let staged = scratch.0.join(format!("input.{ext}"));
            fs::copy(input, &staged).map_err(|_| BackendError::OpenFailed)?;
            let mut opts = IDBOpenOptions::new();
            // Never persist anything (NG-3). An existing database is read as
            // is; a raw sample gets IDA's auto-analysis in memory only.
            opts.save(false).auto_analyse(!is_db);
            let mut idb = opts.open(&staged).map_err(|_| BackendError::OpenFailed)?;
            idb.save_on_close(false);
            if !is_db {
                idb.auto_wait();
            }
            Ok(Self {
                idb,
                _scratch: scratch,
            })
        }

        fn format(&self) -> TargetFormatIsa {
            let meta = self.idb.meta();
            let proc_ = self.idb.processor();
            let fam = proc_.family();
            let is64 = meta.is_64bit();
            match (meta.filetype(), fam.is_386(), fam.is_arm(), is64) {
                (FileType::ELF, true, _, true) => TargetFormatIsa::ElfX86_64,
                (FileType::ELF, _, true, true) => TargetFormatIsa::ElfAarch64,
                (FileType::MACHO, true, _, true) => TargetFormatIsa::MachoX86_64,
                (FileType::MACHO, _, true, true) => TargetFormatIsa::MachoArm64,
                (FileType::PE, true, _, true) => TargetFormatIsa::PeX86_64,
                _ => TargetFormatIsa::Other,
            }
        }
    }

    fn xref_kind(t: XRefType) -> Option<XrefKind> {
        Some(match t {
            XRefType::Code(CodeRef::NearCall | CodeRef::FarCall) => XrefKind::Call,
            XRefType::Code(CodeRef::NearJump | CodeRef::FarJump) => XrefKind::Branch,
            XRefType::Code(_) => return None,
            XRefType::Data(DataRef::Read) => XrefKind::Read,
            XRefType::Data(DataRef::Write) => XrefKind::Write,
            XRefType::Data(DataRef::Offset) => XrefKind::Addr,
            XRefType::Data(_) => return None,
        })
    }

    impl Backend for IdaBackend {
        fn facts(&mut self) -> Result<RawFacts, BackendError> {
            let idb = &self.idb;
            let mut facts = RawFacts::empty(self.format());

            for (_, seg) in idb.segments() {
                let start = seg.start_address();
                let end = seg.end_address();
                let p = seg.permissions();
                let ty = seg.r#type();
                let mut perms = 0u8;
                if p.is_readable() {
                    perms |= 1;
                }
                if p.is_writable() {
                    perms |= 2;
                }
                if p.is_executable() {
                    perms |= 4;
                }
                let kind = if ty.is_code() {
                    SegKind::Code
                } else if ty.is_bss() {
                    SegKind::Bss
                } else if ty.is_data() && !p.is_writable() {
                    SegKind::RoData
                } else if ty.is_data() {
                    SegKind::Data
                } else {
                    SegKind::Other
                };
                facts.segments.push(RawSegment {
                    start,
                    end,
                    perms,
                    kind,
                    file_off: None,
                    file_size: 0,
                    is_import: ty.is_import() || ty.is_extern(),
                });
            }

            for (_, f) in idb.functions() {
                let start = f.start_address();
                let end = f.end_address();
                let blocks = match f.cfg() {
                    Ok(cfg) => cfg
                        .blocks()
                        .map(|b| (b.start_address(), b.end_address()))
                        .collect(),
                    Err(_) => vec![(start, end)],
                };
                let len = usize::try_from(end.saturating_sub(start))
                    .unwrap_or(usize::MAX)
                    .min(MAX_FN_BYTES);
                facts.functions.push(RawFunction {
                    start,
                    end,
                    blocks,
                    is_lib: f.flags().contains(FunctionFlags::LIB),
                    name: f.name(),
                    bytes: idb.get_bytes(start, len),
                });

                // Code and data references out of every head in the function.
                let mut ea = start;
                while ea < end {
                    let mut xr = idb.first_xref_from(ea, XRefQuery::ALL);
                    while let Some(x) = xr {
                        if let Some(kind) = xref_kind(x.type_()) {
                            facts.xrefs.push(RawXref {
                                from: x.from(),
                                to: x.to(),
                                kind,
                            });
                        }
                        xr = x.next_from();
                    }
                    match idb.next_head_with(ea, end) {
                        Some(n) if n > ea => ea = n,
                        _ => break,
                    }
                }
            }

            for name in idb.names().iter() {
                let va = name.address();
                let raw = RawName {
                    va,
                    name: name.name().to_owned(),
                };
                let in_import_seg = idb.segment_at(va).is_some_and(|s| {
                    let ty = s.r#type();
                    ty.is_import() || ty.is_extern()
                });
                if in_import_seg {
                    facts.imports.push(raw.clone());
                }
                facts.names.push(raw);
            }

            for (va, s) in idb.strings().iter() {
                facts.strings.push(RawString {
                    va,
                    bytes: s.into_bytes(),
                    file_off: None,
                });
            }

            if let Ok(decls) = idb.format_decls() {
                facts.type_names = parse_type_names(&decls);
            }
            Ok(facts)
        }

        fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError> {
            if !self.idb.decompiler_available() {
                return Err(BackendError::DecompilerUnavailable);
            }
            let f = self
                .idb
                .function_at(entry_va)
                .filter(|f| f.start_address() == entry_va)
                .ok_or(BackendError::NotFound)?;
            let cf = self
                .idb
                .decompile(&f)
                .map_err(|_| BackendError::EngineFailed)?;
            Ok(RawPseudocode {
                entry_va,
                text: cf.pseudocode(),
            })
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

    /// NG-3: the live backend must never call an idalib API that writes to the
    /// database. This scans the source of this module, feature on or off.
    #[test]
    fn backend_source_has_no_idb_writes() {
        let src = include_str!("backend.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let forbidden = [
            ".set_cmt",
            ".append_cmt",
            ".remove_cmt",
            ".set_func_cmt",
            ".add_function",
            ".remove_function",
            ".set_name",
            ".make_signatures",
            ".modify_decompiler_config",
            ".modify_ida_config",
            ".save(true)",
            ".save_on_close(true)",
            ".set_screen_address",
        ];
        for f in forbidden {
            assert!(!code.contains(f), "backend calls a write API: {f}");
        }
        assert!(code.contains("opts.save(false)"));
        assert!(code.contains("idb.save_on_close(false)"));
    }
}
