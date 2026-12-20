use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::wire::{SegKind, XrefKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendError {
    SdkNotBuilt,
    InitFailed,
    OpenFailed,
    DecompilerUnavailable,
    NotFound,
    EngineFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSegment {
    pub start: u64,
    pub end: u64,
    pub perms: u8,
    pub kind: SegKind,
    pub file_off: Option<u64>,
    pub file_size: u64,
    pub is_import: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFunction {
    pub start: u64,
    pub end: u64,
    pub blocks: Vec<(u64, u64)>,
    pub is_lib: bool,
    pub name: Option<String>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawString {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub file_off: Option<u64>,
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFacts {
    pub format: TargetFormatIsa,
    pub segments: Vec<RawSegment>,
    pub functions: Vec<RawFunction>,
    pub names: Vec<RawName>,
    pub strings: Vec<RawString>,
    pub imports: Vec<RawName>,
    pub xrefs: Vec<RawXref>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPseudocode {
    pub entry_va: u64,
    pub text: String,
}

pub trait Backend {
    fn facts(&mut self) -> Result<RawFacts, BackendError>;
    fn decompile(&mut self, entry_va: u64) -> Result<RawPseudocode, BackendError>;
}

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

pub const MAX_FN_BYTES: usize = 1 << 20;

#[cfg(feature = "ida-sdk")]
pub use ida::{IdaBackend, IdaConfig};

#[cfg(feature = "ida-sdk")]
mod ida {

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

    #[derive(Debug, Clone)]
    pub struct IdaConfig {
        pub sample: PathBuf,
        pub idb: Option<PathBuf>,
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
