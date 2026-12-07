#![forbid(unsafe_code)]

//! Pure-Rust Go `pclntab` reader (Go 1.2 through 1.20+).
//!
//! | Magic        | Go         | Layout |
//! |--------------|------------|--------|
//! | `0xfffffffb` | 1.2-1.15   | `nfunc`, functab of `(pc, funcoff)` pairs, `filetab` offset after it |
//! | `0xfffffffa` | 1.16-1.17  | header offsets to funcname, cu, file, pc, and func tables |
//! | `0xfffffff0` | 1.18-1.19  | as 1.16 plus `textStart`; functab holds `u32` offsets |
//! | `0xfffffff1` | 1.20+      | as 1.18; `_func` gains `startLine` |
//!
//! Function and file names become canonical handles at their file offsets.
//! Every table read is bounds-checked, and counts are capped.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::out::JsonOut;

pub const MAGIC_12: u32 = 0xffff_fffb;
pub const MAGIC_116: u32 = 0xffff_fffa;
pub const MAGIC_118: u32 = 0xffff_fff0;
pub const MAGIC_120: u32 = 0xffff_fff1;
pub const MAX_FUNCS: usize = 2_000_000;
pub const MAX_FILES: usize = 1_000_000;
pub const MAX_NAME: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PclnError {
    BadMagic,
    BadHeader,
    Truncated,
    TooManyFuncs,
}

impl PclnError {
    pub const fn code(self) -> u64 {
        match self {
            Self::BadMagic => 1,
            Self::BadHeader => 2,
            Self::Truncated => 3,
            Self::TooManyFuncs => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoLayout {
    Go12,
    Go116,
    Go118,
    Go120,
}

impl GoLayout {
    pub const fn from_magic(m: u32) -> Option<Self> {
        match m {
            MAGIC_12 => Some(Self::Go12),
            MAGIC_116 => Some(Self::Go116),
            MAGIC_118 => Some(Self::Go118),
            MAGIC_120 => Some(Self::Go120),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Go12 => "go1.2",
            Self::Go116 => "go1.16",
            Self::Go118 => "go1.18",
            Self::Go120 => "go1.20",
        }
    }
}

/// A raw byte span inside the table, kept for in-worker heuristics only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub off: usize,
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Func {
    pub entry: u64,
    pub name: Option<Handle>,
    pub name_span: Option<Span>,
    pub args: i32,
    pub start_line: Option<i32>,
    pub func_id: u8,
    pub flag: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pclntab {
    pub file_offset: u64,
    pub layout: GoLayout,
    pub big_endian: bool,
    pub min_lc: u8,
    pub ptr_size: u8,
    pub text_start: u64,
    pub nfunc: u64,
    pub nfiles: u64,
    pub funcs: Vec<Func>,
    pub files: Vec<Handle>,
    pub file_spans: Vec<Span>,
    pub malformed_funcs: u32,
}

struct R<'a> {
    b: &'a [u8],
    be: bool,
    ptr: usize,
}

impl R<'_> {
    fn u32(&self, off: usize) -> Option<u32> {
        let s = self.b.get(off..off.checked_add(4)?)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }

    fn u64(&self, off: usize) -> Option<u64> {
        let s = self.b.get(off..off.checked_add(8)?)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Some(if self.be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    }

    fn uptr(&self, off: usize) -> Option<u64> {
        if self.ptr == 8 {
            self.u64(off)
        } else {
            self.u32(off).map(u64::from)
        }
    }

    fn usize_ptr(&self, off: usize) -> Option<usize> {
        usize::try_from(self.uptr(off)?).ok()
    }

    /// NUL-terminated string at `off`, capped at [`MAX_NAME`].
    fn cstr(&self, off: usize) -> Option<Span> {
        let rest = self.b.get(off..)?;
        let len = rest.iter().take(MAX_NAME).position(|&c| c == 0)?;
        Some(Span { off, len })
    }
}

/// Whether `b` starts with a plausible pclntab header.
pub fn header_ok(b: &[u8]) -> bool {
    if b.len() < 16 {
        return false;
    }
    let le = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let be = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    (GoLayout::from_magic(le).is_some() || GoLayout::from_magic(be).is_some())
        && b[4] == 0
        && b[5] == 0
        && matches!(b[6], 1 | 2 | 4)
        && matches!(b[7], 4 | 8)
}

/// Scan for a pclntab header (fallback when there is no section table).
pub fn scan(file: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 16 <= file.len() {
        let p = file[i..].windows(3).position(|w| w == [0xff, 0xff, 0xff])?;
        let at = i + p;
        // The magic's 0xff bytes sit at 1..4 (little-endian) or 0..3 (big-endian).
        for start in [at.wrapping_sub(1), at] {
            if start < file.len()
                && header_ok(&file[start..])
                && parse(&file[start..], start as u64).is_ok()
            {
                return Some(start);
            }
        }
        i = at + 1;
    }
    None
}

/// Parse a pclntab that starts at `b[0]`, located at `file_offset` in the file.
pub fn parse(b: &[u8], file_offset: u64) -> Result<Pclntab, PclnError> {
    if b.len() < 16 {
        return Err(PclnError::Truncated);
    }
    let le = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let be = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let (layout, big_endian) = match (GoLayout::from_magic(le), GoLayout::from_magic(be)) {
        (Some(l), _) => (l, false),
        (None, Some(l)) => (l, true),
        _ => return Err(PclnError::BadMagic),
    };
    if b[4] != 0 || b[5] != 0 || !matches!(b[6], 1 | 2 | 4) || !matches!(b[7], 4 | 8) {
        return Err(PclnError::BadHeader);
    }
    let r = R {
        b,
        be: big_endian,
        ptr: b[7] as usize,
    };
    let mut t = Pclntab {
        file_offset,
        layout,
        big_endian,
        min_lc: b[6],
        ptr_size: b[7],
        text_start: 0,
        nfunc: 0,
        nfiles: 0,
        funcs: Vec::new(),
        files: Vec::new(),
        file_spans: Vec::new(),
        malformed_funcs: 0,
    };
    match layout {
        GoLayout::Go12 => parse_12(&r, &mut t)?,
        _ => parse_116(&r, &mut t)?,
    }
    let handle = |kind, s: Span| {
        Handle::from_raw_bytes(
            kind,
            HandleLoc::FileOff(file_offset + s.off as u64),
            &b[s.off..s.off + s.len],
        )
    };
    for f in &mut t.funcs {
        f.name = f.name_span.map(|s| handle(HandleKind::Sym, s));
    }
    t.files = t
        .file_spans
        .iter()
        .map(|s| handle(HandleKind::Str, *s))
        .collect();
    Ok(t)
}

fn parse_12(r: &R<'_>, t: &mut Pclntab) -> Result<(), PclnError> {
    let p = r.ptr;
    let nfunc = r.usize_ptr(8).ok_or(PclnError::Truncated)?;
    if nfunc > MAX_FUNCS {
        return Err(PclnError::TooManyFuncs);
    }
    t.nfunc = nfunc as u64;
    let functab = 8 + p;
    let end = functab
        .checked_add(nfunc.checked_mul(2 * p).ok_or(PclnError::Truncated)?)
        .ok_or(PclnError::Truncated)?;
    if end + p + 4 > r.b.len() {
        return Err(PclnError::Truncated);
    }
    for i in 0..nfunc {
        let e = functab + i * 2 * p;
        let entry = r.uptr(e).ok_or(PclnError::Truncated)?;
        let func = r.usize_ptr(e + p).ok_or(PclnError::Truncated)?;
        let name = r
            .u32(func + p)
            .and_then(|off| r.cstr(off as usize))
            .filter(|s| s.len > 0);
        let args = r.u32(func + p + 4).map_or(0, |v| v as i32);
        if name.is_none() {
            t.malformed_funcs += 1;
        }
        t.funcs.push(Func {
            entry,
            name: None,
            name_span: name,
            args,
            start_line: None,
            func_id: 0,
            flag: 0,
        });
    }
    let filetab = r.u32(end + p).ok_or(PclnError::Truncated)? as usize;
    let nfiles = r.u32(filetab).unwrap_or(0) as usize;
    t.nfiles = nfiles as u64;
    for i in 1..nfiles.min(MAX_FILES) {
        if let Some(s) = r.u32(filetab + 4 * i).and_then(|off| r.cstr(off as usize)) {
            t.file_spans.push(s);
        }
    }
    Ok(())
}

fn parse_116(r: &R<'_>, t: &mut Pclntab) -> Result<(), PclnError> {
    let p = r.ptr;
    let field = |i: usize| r.usize_ptr(8 + i * p).ok_or(PclnError::Truncated);
    let nfunc = field(0)?;
    t.nfiles = field(1)? as u64;
    let has_text = t.layout != GoLayout::Go116;
    let base = usize::from(has_text);
    if has_text {
        t.text_start = r.uptr(8 + 2 * p).ok_or(PclnError::Truncated)?;
    }
    let funcname = field(2 + base)?;
    let filetab = field(4 + base)?;
    let pctab = field(5 + base)?;
    let pcln = field(6 + base)?;
    if nfunc > MAX_FUNCS {
        return Err(PclnError::TooManyFuncs);
    }
    t.nfunc = nfunc as u64;
    if [funcname, filetab, pctab, pcln]
        .iter()
        .any(|&o| o > r.b.len())
    {
        return Err(PclnError::Truncated);
    }
    let (entry_size, wide) = if has_text { (4, false) } else { (p, true) };
    let pair = 2 * entry_size;
    if pcln + nfunc.checked_mul(pair).ok_or(PclnError::Truncated)? > r.b.len() {
        return Err(PclnError::Truncated);
    }
    for i in 0..nfunc {
        let e = pcln + i * pair;
        let (entry, funcoff) = if wide {
            (r.uptr(e), r.usize_ptr(e + p))
        } else {
            (
                r.u32(e).map(|v| t.text_start + u64::from(v)),
                r.u32(e + 4).map(|v| v as usize),
            )
        };
        let (Some(entry), Some(funcoff)) = (entry, funcoff) else {
            t.malformed_funcs += 1;
            continue;
        };
        let f = pcln + funcoff;
        // `_func`: entry (uintptr in 1.16, u32 after), then nameoff and args.
        let head = if wide { p } else { 4 };
        let name = r
            .u32(f + head)
            .and_then(|off| r.cstr(funcname.checked_add(off as usize)?))
            .filter(|s| s.len > 0);
        let args = r.u32(f + head + 4).map_or(0, |v| v as i32);
        // After nameoff, args, deferreturn, pcsp, pcfile, pcln, npcdata, cuOffset.
        let tail = f + head + 4 * 8;
        let (start_line, id_at) = if t.layout == GoLayout::Go120 {
            (r.u32(tail).map(|v| v as i32), tail + 4)
        } else {
            (None, tail)
        };
        if name.is_none() {
            t.malformed_funcs += 1;
        }
        t.funcs.push(Func {
            entry,
            name: None,
            name_span: name,
            args,
            start_line,
            func_id: r.b.get(id_at).copied().unwrap_or(0),
            flag: r.b.get(id_at + 1).copied().unwrap_or(0),
        });
    }
    // The file table is a run of NUL-terminated names ending at the pc table.
    let mut off = filetab;
    let end = if pctab > filetab { pctab } else { r.b.len() };
    while off < end && t.file_spans.len() < MAX_FILES {
        let Some(s) = r.cstr(off) else {
            break;
        };
        if s.len > 0 {
            t.file_spans.push(s);
        }
        off += s.len + 1;
    }
    Ok(())
}

impl Pclntab {
    pub fn write_json(&self, j: &mut JsonOut, max_funcs: usize) {
        j.begin_obj();
        j.field_u64("file_offset", self.file_offset);
        j.field_name("layout", self.layout.as_str());
        j.field_bool("big_endian", self.big_endian);
        j.field_u64("min_lc", u64::from(self.min_lc));
        j.field_u64("ptr_size", u64::from(self.ptr_size));
        j.field_u64("text_start", self.text_start);
        j.field_u64("nfunc", self.nfunc);
        j.field_u64("nfiles", self.nfiles);
        j.field_u64("malformed_funcs", u64::from(self.malformed_funcs));
        j.field_bool("funcs_truncated", self.funcs.len() > max_funcs);
        j.key("funcs");
        j.begin_arr();
        for f in self.funcs.iter().take(max_funcs) {
            j.begin_obj();
            j.field_u64("entry", f.entry);
            j.field_handle("name", f.name.as_ref());
            j.key("args");
            j.i64(i64::from(f.args));
            if let Some(l) = f.start_line {
                j.key("start_line");
                j.i64(i64::from(l));
            }
            j.field_u64("func_id", u64::from(f.func_id));
            j.field_u64("flag", u64::from(f.flag));
            j.end_obj();
        }
        j.end_arr();
        j.key("files");
        j.begin_arr();
        for h in &self.files {
            j.handle(h);
        }
        j.end_arr();
        j.end_obj();
    }
}

/// Encode a pclntab (fixture builder for tests and the leak suite).
/// `funcs`: `(entry, name)`; little-endian, 8-byte pointers.
pub fn build(
    layout: GoLayout,
    text_start: u64,
    funcs: &[(u64, &[u8])],
    files: &[&[u8]],
) -> Vec<u8> {
    let magic = match layout {
        GoLayout::Go12 => MAGIC_12,
        GoLayout::Go116 => MAGIC_116,
        GoLayout::Go118 => MAGIC_118,
        GoLayout::Go120 => MAGIC_120,
    };
    let mut b = magic.to_le_bytes().to_vec();
    b.extend_from_slice(&[0, 0, 1, 8]);
    let put64 = |b: &mut Vec<u8>, v: u64| b.extend_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut Vec<u8>, v: u32| b.extend_from_slice(&v.to_le_bytes());
    if layout == GoLayout::Go12 {
        put64(&mut b, funcs.len() as u64);
        let functab = b.len();
        b.resize(functab + funcs.len() * 16 + 8 + 4, 0);
        let mut names = Vec::new();
        for (i, (entry, name)) in funcs.iter().enumerate() {
            let func = b.len();
            put64(&mut b, *entry);
            names.push(b.len());
            put32(&mut b, 0);
            put32(&mut b, 16);
            let e = functab + i * 16;
            b[e..e + 8].copy_from_slice(&entry.to_le_bytes());
            b[e + 8..e + 16].copy_from_slice(&(func as u64).to_le_bytes());
            let _ = name;
        }
        for (i, (_, name)) in funcs.iter().enumerate() {
            let off = b.len() as u32;
            b.extend_from_slice(name);
            b.push(0);
            b[names[i]..names[i] + 4].copy_from_slice(&off.to_le_bytes());
        }
        let ft_ptr = functab + funcs.len() * 16 + 8;
        let filetab = b.len() as u32;
        b[ft_ptr..ft_ptr + 4].copy_from_slice(&filetab.to_le_bytes());
        put32(&mut b, files.len() as u32 + 1);
        let slots = b.len();
        b.resize(slots + 4 * (files.len() + 1), 0);
        for (i, f) in files.iter().enumerate() {
            let off = b.len() as u32;
            b.extend_from_slice(f);
            b.push(0);
            let s = slots + 4 * (i + 1);
            b[s..s + 4].copy_from_slice(&off.to_le_bytes());
        }
        return b;
    }
    let has_text = layout != GoLayout::Go116;
    let nfields = if has_text { 8 } else { 7 };
    let hdr = b.len();
    b.resize(hdr + nfields * 8, 0);
    let set = |b: &mut Vec<u8>, i: usize, v: u64| {
        b[hdr + i * 8..hdr + i * 8 + 8].copy_from_slice(&v.to_le_bytes())
    };
    let base = usize::from(has_text);
    set(&mut b, 0, funcs.len() as u64);
    set(&mut b, 1, files.len() as u64);
    if has_text {
        set(&mut b, 2, text_start);
    }
    let funcname = b.len();
    let mut name_offs = Vec::new();
    for (_, n) in funcs {
        name_offs.push((b.len() - funcname) as u32);
        b.extend_from_slice(n);
        b.push(0);
    }
    let filetab = b.len();
    for f in files {
        b.extend_from_slice(f);
        b.push(0);
    }
    let pctab = b.len();
    b.extend_from_slice(&[0; 8]);
    let pcln = b.len();
    let pair = if has_text { 8 } else { 16 };
    b.resize(pcln + (funcs.len() + 1) * pair, 0);
    for (i, (entry, _)) in funcs.iter().enumerate() {
        let funcoff = (b.len() - pcln) as u64;
        let e = pcln + i * pair;
        if has_text {
            b[e..e + 4].copy_from_slice(&((entry - text_start) as u32).to_le_bytes());
            b[e + 4..e + 8].copy_from_slice(&(funcoff as u32).to_le_bytes());
            put32(&mut b, (entry - text_start) as u32);
        } else {
            b[e..e + 8].copy_from_slice(&entry.to_le_bytes());
            b[e + 8..e + 16].copy_from_slice(&funcoff.to_le_bytes());
            put64(&mut b, *entry);
        }
        put32(&mut b, name_offs[i]);
        put32(&mut b, 24);
        for _ in 0..6 {
            put32(&mut b, 0);
        }
        if layout == GoLayout::Go120 {
            put32(&mut b, 10 + i as u32);
        }
        b.extend_from_slice(&[0, 0, 0, 0]);
    }
    set(&mut b, 2 + base, funcname as u64);
    set(&mut b, 3 + base, 0);
    set(&mut b, 4 + base, filetab as u64);
    set(&mut b, 5 + base, pctab as u64);
    set(&mut b, 6 + base, pcln as u64);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_layout() {
        for layout in [
            GoLayout::Go12,
            GoLayout::Go116,
            GoLayout::Go118,
            GoLayout::Go120,
        ] {
            let b = build(
                layout,
                0x40_1000,
                &[(0x40_1000, b"main.main"), (0x40_1080, b"runtime.gopanic")],
                &[b"/src/main.go", b"runtime/panic.go"],
            );
            assert!(header_ok(&b));
            let t = parse(&b, 0x100).unwrap();
            assert_eq!(t.layout, layout);
            assert_eq!(t.funcs.len(), 2, "{layout:?}");
            assert_eq!(t.funcs[1].entry, 0x40_1080);
            assert_eq!(t.malformed_funcs, 0);
            let s = t.funcs[0].name_span.unwrap();
            assert_eq!(&b[s.off..s.off + s.len], b"main.main");
            assert_eq!(t.files.len(), 2, "{layout:?}");
            assert_eq!(
                t.funcs[1].start_line,
                (layout == GoLayout::Go120).then_some(11)
            );
            let want = Handle::from_raw_bytes(
                HandleKind::Sym,
                HandleLoc::FileOff(0x100 + s.off as u64),
                b"main.main",
            );
            assert_eq!(t.funcs[0].name, Some(want));
            let mut j = JsonOut::new();
            t.write_json(&mut j, 10);
            let out = j.into_string();
            assert!(!out.contains("main.main") && !out.contains("panic.go"));
        }
    }

    #[test]
    fn scan_and_errors() {
        let mut file = vec![0xffu8; 7];
        file.extend_from_slice(b"junk..");
        let at = file.len();
        file.extend_from_slice(&build(GoLayout::Go120, 0x1000, &[(0x1000, b"main.f")], &[]));
        assert_eq!(scan(&file), Some(at));
        assert_eq!(
            parse(b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 0),
            Err(PclnError::BadMagic)
        );
        let mut bad = build(GoLayout::Go118, 0x1000, &[(0x1000, b"f")], &[]);
        bad[7] = 3;
        assert_eq!(parse(&bad, 0), Err(PclnError::BadHeader));
        let mut huge = build(GoLayout::Go118, 0x1000, &[(0x1000, b"f")], &[]);
        huge[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(&huge, 0).is_err());
        let b = build(GoLayout::Go116, 0, &[(0x1000, b"f")], &[]);
        assert_eq!(parse(&b[..40], 0).unwrap_err(), PclnError::Truncated);
    }
}
