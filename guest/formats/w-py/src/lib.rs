#![forbid(unsafe_code)]

//! `w-py`: the lyse Wave 2 Python format worker (§9.4).
//!
//! - [`pyc`]: `.pyc` headers (CPython 3.8 to 3.13) and a bounded `marshal`
//!   code-object walker.
//! - [`pyinstaller`]: clean-room CArchive and PYZ extractor (§8.3 component
//!   4) with inflation caps and SHA-256 member hashes.
//! - [`pycdc`]: pinned `pycdc` subprocess adapter.
//!
//! Reports go through [`out::JsonOut`], which accepts only closed names,
//! numbers, digests, and canonical handles (INV-RED-2..5).

pub mod out;
pub mod pyc;
pub mod pycdc;
pub mod pyinstaller;

use lyse_proto::wire::{ErrorCode, TypedError};

use out::JsonOut;

pub const MAX_INPUT: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Pyc,
    PyInstaller,
    Pyz,
    Unknown,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pyc => "pyc",
            Self::PyInstaller => "pyinstaller",
            Self::Pyz => "pyz",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub kind: Kind,
    pub size: u64,
    pub sha256: [u8; 32],
    pub pyc: Option<Result<pyc::Module, u64>>,
    pub carchive: Option<Result<pyinstaller::CArchive, u64>>,
    pub pyz: Option<Result<pyinstaller::Pyz, u64>>,
}

/// Analyze one target file. Malformed content becomes numeric error codes.
pub fn analyze(file: &[u8], quota: u64) -> Report {
    let mut r = Report {
        kind: Kind::Unknown,
        size: file.len() as u64,
        sha256: lyse_proto::hash::sha256(file),
        pyc: None,
        carchive: None,
        pyz: None,
    };
    let mut q = pyinstaller::Quota::new(quota);
    if file.starts_with(pyinstaller::PYZ_MAGIC) {
        r.kind = Kind::Pyz;
        r.pyz = Some(pyinstaller::parse_pyz(file, Some(0), &mut q).map_err(|e| e.code()));
    } else if file.get(2..4) == Some(b"\r\n") && pyc::parse_header(file).is_ok() {
        r.kind = Kind::Pyc;
        r.pyc = Some(pyc::analyze_pyc(file, Some(0)).map_err(|e| e.code()));
    } else if file.windows(8).any(|w| w == pyinstaller::COOKIE_MAGIC) {
        r.kind = Kind::PyInstaller;
        r.carchive = Some(pyinstaller::parse_carchive(file, &mut q).map_err(|e| e.code()));
    }
    r
}

impl Report {
    pub fn to_json(&self) -> String {
        let mut j = JsonOut::new();
        j.begin_obj();
        j.field_name("worker", "w-py");
        j.field_name("kind", self.kind.as_str());
        j.field_u64("size", self.size);
        j.field_digest("sha256", &self.sha256);
        match &self.pyc {
            Some(Ok(m)) => {
                j.key("pyc");
                m.write_json(&mut j, true);
            }
            Some(Err(e)) => j.field_u64("pyc_error", *e),
            None => {}
        }
        match &self.carchive {
            Some(Ok(a)) => {
                j.key("pyinstaller");
                a.write_json(&mut j);
            }
            Some(Err(e)) => j.field_u64("pyinstaller_error", *e),
            None => {}
        }
        match &self.pyz {
            Some(Ok(p)) => {
                j.key("pyz");
                p.write_json(&mut j);
            }
            Some(Err(e)) => j.field_u64("pyz_error", *e),
            None => {}
        }
        j.end_obj();
        j.into_string()
    }
}

/// Read a target file with the [`MAX_INPUT`] cap.
pub fn read_target(path: &std::path::Path) -> Result<Vec<u8>, TypedError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| TypedError::new(ErrorCode::NotFound, 1))?;
    let mut buf = Vec::new();
    f.take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| TypedError::new(ErrorCode::NotFound, 2))?;
    if buf.len() as u64 > MAX_INPUT {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, MAX_INPUT));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyc::build::{code, pyc as pyc_file};

    #[test]
    fn detects_kinds() {
        let c = code(11, b"<module>", b"x.py", b"\x97\x00", &[], &[], None);
        assert_eq!(analyze(&pyc_file(3495, &c), 1 << 20).kind, Kind::Pyc);
        let pyz = pyinstaller::build::pyz(3495, &[(b"m", 0, &c)]);
        assert_eq!(analyze(&pyz, 1 << 20).kind, Kind::Pyz);
        let ar =
            pyinstaller::build::carchive(&[(b's', b"main", &c, true)], 311, b"libpython3.11.so");
        let r = analyze(&ar, 1 << 20);
        assert_eq!(r.kind, Kind::PyInstaller);
        assert!(matches!(r.carchive, Some(Ok(_))));
        assert_eq!(analyze(b"plain", 1).kind, Kind::Unknown);
    }
}
