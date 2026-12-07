#![forbid(unsafe_code)]

//! Clean-room `.pyc` header reader and bounded `marshal` walker (CPython 3.8
//! to 3.13; see `PROVENANCE.md`).
//!
//! The walker never builds Python values. It records byte spans of strings
//! and bytecode, so every code object name, file name, `co_names` entry, and
//! constant string becomes a canonical handle at its file offset. Depth,
//! object count, and sequence lengths are capped, and back-references are
//! resolved without copying containers.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};

use crate::out::JsonOut;

pub const MAX_DEPTH: usize = 200;
pub const MAX_OBJECTS: usize = 4_000_000;
pub const MAX_CODE_OBJECTS: usize = 200_000;
/// Constant-string and name handles kept per code object.
pub const MAX_HANDLES_PER_CODE: usize = 4096;
const FLAG_REF: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PycError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    BadType,
    TooDeep,
    TooManyObjects,
    BadRef,
    NotCode,
}

impl PycError {
    pub const fn code(self) -> u64 {
        match self {
            Self::Truncated => 1,
            Self::BadMagic => 2,
            Self::UnsupportedVersion => 3,
            Self::BadType => 4,
            Self::TooDeep => 5,
            Self::TooManyObjects => 6,
            Self::BadRef => 7,
            Self::NotCode => 8,
        }
    }
}

/// Python version of a `.pyc` magic number (the first two bytes, little-endian).
pub fn version_for_magic(magic: u16) -> Option<(u8, u8)> {
    Some(match magic {
        3390..=3399 => (3, 7),
        3400..=3419 => (3, 8),
        3420..=3429 => (3, 9),
        3430..=3449 => (3, 10),
        3450..=3499 => (3, 11),
        3500..=3549 => (3, 12),
        3550..=3599 => (3, 13),
        3600..=3699 => (3, 14),
        _ => return None,
    })
}

/// Versions whose code object layout this walker implements.
pub fn layout_supported(v: (u8, u8)) -> bool {
    v.0 == 3 && (8..=13).contains(&v.1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalidation {
    Timestamp { mtime: u32, source_size: u32 },
    Hash { checked: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub magic: u16,
    pub version: (u8, u8),
    pub flags: u32,
    pub invalidation: Invalidation,
}

pub const HEADER_LEN: usize = 16;

pub fn parse_header(b: &[u8]) -> Result<Header, PycError> {
    let h = b.get(..HEADER_LEN).ok_or(PycError::Truncated)?;
    if &h[2..4] != b"\r\n" {
        return Err(PycError::BadMagic);
    }
    let magic = u16::from_le_bytes([h[0], h[1]]);
    let version = version_for_magic(magic).ok_or(PycError::BadMagic)?;
    let flags = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let invalidation = if flags & 1 != 0 {
        Invalidation::Hash {
            checked: flags & 2 != 0,
        }
    } else {
        Invalidation::Timestamp {
            mtime: u32::from_le_bytes([h[8], h[9], h[10], h[11]]),
            source_size: u32::from_le_bytes([h[12], h[13], h[14], h[15]]),
        }
    };
    Ok(Header {
        magic,
        version,
        flags,
        invalidation,
    })
}

/// A byte span relative to the walker input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub off: usize,
    pub len: usize,
}

/// A marshal value, reduced to what the worker reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Obj {
    Scalar,
    Int(i64),
    Str(Span),
    Bytes(Span),
    Seq(Vec<Obj>),
    Dict(Vec<(Obj, Obj)>),
    /// Index into [`Walk::codes`].
    Code(usize),
    /// A back-reference to a container that is not copied.
    Shared,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Code {
    pub parent: Option<usize>,
    pub depth: u32,
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub stacksize: u32,
    pub flags: u32,
    pub firstlineno: u32,
    pub bytecode: Option<Span>,
    pub name: Option<Span>,
    pub qualname: Option<Span>,
    pub filename: Option<Span>,
    pub names: Vec<Span>,
    pub locals: u32,
    pub const_strings: Vec<Span>,
    pub const_count: u32,
    pub children: u32,
    pub handles_truncated: bool,
}

#[derive(Debug, Default)]
pub struct Walk {
    pub codes: Vec<Code>,
    pub objects: usize,
    pub strings: usize,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    version: (u8, u8),
    refs: Vec<Option<Obj>>,
    walk: Walk,
    /// Stack of enclosing code object indexes.
    code_stack: Vec<usize>,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PycError> {
        let end = self.pos.checked_add(n).ok_or(PycError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(PycError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, PycError> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32, PycError> {
        let s = self.take(4)?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u32(&mut self) -> Result<u32, PycError> {
        Ok(self.i32()? as u32)
    }

    fn len(&mut self) -> Result<usize, PycError> {
        let n = self.u32()? as usize;
        // Every element needs at least one byte, so a longer sequence is bogus.
        if n > self.b.len() - self.pos {
            return Err(PycError::Truncated);
        }
        Ok(n)
    }

    fn span(&mut self, n: usize) -> Result<Span, PycError> {
        let off = self.pos;
        self.take(n)?;
        Ok(Span { off, len: n })
    }

    fn obj(&mut self, depth: usize) -> Result<Obj, PycError> {
        if depth > MAX_DEPTH {
            return Err(PycError::TooDeep);
        }
        self.walk.objects += 1;
        if self.walk.objects > MAX_OBJECTS {
            return Err(PycError::TooManyObjects);
        }
        let code = self.u8()?;
        let flag = code & FLAG_REF != 0;
        let ty = code & !FLAG_REF;
        let slot = if flag {
            self.refs.push(None);
            Some(self.refs.len() - 1)
        } else {
            None
        };
        let v = match ty {
            b'0' | b'N' | b'F' | b'T' | b'S' | b'.' => Obj::Scalar,
            b'i' => Obj::Int(i64::from(self.i32()?)),
            b'I' => {
                let s = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(s);
                Obj::Int(i64::from_le_bytes(a))
            }
            b'l' => {
                let n = self.i32()?.unsigned_abs() as usize;
                self.take(n.checked_mul(2).ok_or(PycError::Truncated)?)?;
                Obj::Scalar
            }
            b'g' => {
                self.take(8)?;
                Obj::Scalar
            }
            b'y' => {
                self.take(16)?;
                Obj::Scalar
            }
            b'f' => {
                let n = self.u8()? as usize;
                self.take(n)?;
                Obj::Scalar
            }
            b'x' => {
                let n = self.u8()? as usize;
                self.take(n)?;
                let n = self.u8()? as usize;
                self.take(n)?;
                Obj::Scalar
            }
            b's' => {
                let n = self.len()?;
                Obj::Bytes(self.span(n)?)
            }
            b't' | b'u' | b'a' | b'A' => {
                let n = self.len()?;
                self.walk.strings += 1;
                Obj::Str(self.span(n)?)
            }
            b'z' | b'Z' => {
                let n = self.u8()? as usize;
                self.walk.strings += 1;
                Obj::Str(self.span(n)?)
            }
            b'(' | b'[' | b'<' | b'>' => {
                let n = self.len()?;
                self.seq(n, depth)?
            }
            b')' => {
                let n = self.u8()? as usize;
                self.seq(n, depth)?
            }
            b'{' => {
                let mut pairs = Vec::new();
                loop {
                    if self.b.get(self.pos) == Some(&b'0') {
                        self.pos += 1;
                        break;
                    }
                    let k = self.obj(depth + 1)?;
                    let v = self.obj(depth + 1)?;
                    pairs.push((k, v));
                }
                Obj::Dict(pairs)
            }
            b'r' => {
                let idx = self.u32()? as usize;
                match self.refs.get(idx) {
                    Some(Some(o)) => o.clone(),
                    Some(None) => Obj::Shared,
                    None => return Err(PycError::BadRef),
                }
            }
            b'c' => self.code(depth)?,
            _ => return Err(PycError::BadType),
        };
        if let Some(s) = slot {
            self.refs[s] = Some(match &v {
                Obj::Seq(_) | Obj::Dict(_) => Obj::Shared,
                other => other.clone(),
            });
        }
        Ok(v)
    }

    fn seq(&mut self, n: usize, depth: usize) -> Result<Obj, PycError> {
        let mut items = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            items.push(self.obj(depth + 1)?);
        }
        Ok(Obj::Seq(items))
    }

    fn str_of(o: &Obj) -> Option<Span> {
        match o {
            Obj::Str(s) | Obj::Bytes(s) => Some(*s),
            _ => None,
        }
    }

    fn code(&mut self, depth: usize) -> Result<Obj, PycError> {
        if self.walk.codes.len() >= MAX_CODE_OBJECTS {
            return Err(PycError::TooManyObjects);
        }
        let idx = self.walk.codes.len();
        let parent = self.code_stack.last().copied();
        if let Some(p) = parent {
            self.walk.codes[p].children += 1;
        }
        self.walk.codes.push(Code {
            parent,
            depth: self.code_stack.len() as u32,
            ..Code::default()
        });
        self.code_stack.push(idx);
        let r = self.code_body(idx, depth);
        self.code_stack.pop();
        r?;
        Ok(Obj::Code(idx))
    }

    fn code_body(&mut self, idx: usize, depth: usize) -> Result<(), PycError> {
        let minor = self.version.1;
        let mut c = Code {
            parent: self.walk.codes[idx].parent,
            depth: self.walk.codes[idx].depth,
            ..Code::default()
        };
        c.argcount = self.u32()?;
        c.posonlyargcount = self.u32()?;
        c.kwonlyargcount = self.u32()?;
        if minor <= 10 {
            c.locals = self.u32()?;
        }
        c.stacksize = self.u32()?;
        c.flags = self.u32()?;
        c.bytecode = Self::str_of(&self.obj(depth + 1)?);
        let consts = self.obj(depth + 1)?;
        let names = self.obj(depth + 1)?;
        let locals = self.obj(depth + 1)?;
        if minor <= 10 {
            self.obj(depth + 1)?; // freevars
            self.obj(depth + 1)?; // cellvars
        } else {
            self.obj(depth + 1)?; // localspluskinds
        }
        c.filename = Self::str_of(&self.obj(depth + 1)?);
        c.name = Self::str_of(&self.obj(depth + 1)?);
        if minor >= 11 {
            c.qualname = Self::str_of(&self.obj(depth + 1)?);
        }
        c.firstlineno = self.u32()?;
        self.obj(depth + 1)?; // lnotab or linetable
        if minor >= 11 {
            self.obj(depth + 1)?; // exceptiontable
        }
        if let Obj::Seq(items) = &locals
            && minor >= 11
        {
            c.locals = items.len() as u32;
        }
        if let Obj::Seq(items) = names {
            for s in items.iter().filter_map(Self::str_of) {
                if c.names.len() >= MAX_HANDLES_PER_CODE {
                    c.handles_truncated = true;
                    break;
                }
                c.names.push(s);
            }
        }
        if let Obj::Seq(items) = consts {
            c.const_count = items.len() as u32;
            for s in items.iter().filter_map(Self::str_of) {
                if c.const_strings.len() >= MAX_HANDLES_PER_CODE {
                    c.handles_truncated = true;
                    break;
                }
                c.const_strings.push(s);
            }
        }
        c.children = self.walk.codes[idx].children;
        self.walk.codes[idx] = c;
        Ok(())
    }
}

/// Walk one marshalled object (usually a module code object).
pub fn walk(b: &[u8], version: (u8, u8)) -> Result<Walk, PycError> {
    if !layout_supported(version) {
        return Err(PycError::UnsupportedVersion);
    }
    let mut r = Reader {
        b,
        pos: 0,
        version,
        refs: Vec::new(),
        walk: Walk::default(),
        code_stack: Vec::new(),
    };
    let top = r.obj(0)?;
    if !matches!(top, Obj::Code(_)) {
        return Err(PycError::NotCode);
    }
    Ok(r.walk)
}

/// Walk an arbitrary marshalled value and return it (used for PYZ tables of
/// contents).
pub fn read_value(b: &[u8]) -> Result<Obj, PycError> {
    let mut r = Reader {
        b,
        pos: 0,
        version: (3, 12),
        refs: Vec::new(),
        walk: Walk::default(),
        code_stack: Vec::new(),
    };
    r.obj(0)
}

/// Bytecode statistics. CPython 3.6+ uses 2-byte wordcode: `(opcode, arg)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpStats {
    pub instructions: u64,
    /// `(opcode, count)` sorted by opcode.
    pub histogram: Vec<(u8, u32)>,
}

pub fn op_stats(bytecode: &[u8]) -> OpStats {
    let mut counts = [0u32; 256];
    for pair in bytecode.as_chunks::<2>().0 {
        counts[pair[0] as usize] += 1;
    }
    OpStats {
        instructions: (bytecode.len() / 2) as u64,
        histogram: counts
            .iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(op, n)| (op as u8, *n))
            .collect(),
    }
}

/// Analysis of one marshalled module. Handles are emitted only when the
/// marshal bytes sit at a known file offset (`base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub header: Option<Header>,
    pub version: (u8, u8),
    pub result: Result<ModuleFacts, PycError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFacts {
    pub parent: Option<usize>,
    pub depth: u32,
    pub name: Option<Handle>,
    pub qualname: Option<Handle>,
    pub filename: Option<Handle>,
    pub firstlineno: u32,
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub locals: u32,
    pub stacksize: u32,
    pub flags: u32,
    pub bytecode_len: u64,
    pub ops: OpStats,
    pub const_count: u32,
    pub const_strings: Vec<Handle>,
    pub names: Vec<Handle>,
    pub children: u32,
    pub handles_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleFacts {
    pub objects: u64,
    pub strings: u64,
    pub codes: Vec<CodeFacts>,
}

/// Turn a walk into reportable facts. With `base = None`, handle lists stay
/// empty and only counts are kept.
pub fn facts(b: &[u8], w: &Walk, base: Option<u64>) -> ModuleFacts {
    let h = |kind, s: Option<Span>| {
        let (base, s) = (base?, s?);
        Some(Handle::from_raw_bytes(
            kind,
            HandleLoc::FileOff(base + s.off as u64),
            &b[s.off..s.off + s.len],
        ))
    };
    let codes = w
        .codes
        .iter()
        .map(|c| {
            let bc = c.bytecode.map_or(&b[..0], |s| &b[s.off..s.off + s.len]);
            CodeFacts {
                parent: c.parent,
                depth: c.depth,
                name: h(HandleKind::Sym, c.name),
                qualname: h(HandleKind::Sym, c.qualname),
                filename: h(HandleKind::Str, c.filename),
                firstlineno: c.firstlineno,
                argcount: c.argcount,
                posonlyargcount: c.posonlyargcount,
                kwonlyargcount: c.kwonlyargcount,
                locals: c.locals,
                stacksize: c.stacksize,
                flags: c.flags,
                bytecode_len: bc.len() as u64,
                ops: op_stats(bc),
                const_count: c.const_count,
                const_strings: c
                    .const_strings
                    .iter()
                    .filter_map(|s| h(HandleKind::Str, Some(*s)))
                    .collect(),
                names: c
                    .names
                    .iter()
                    .filter_map(|s| h(HandleKind::Sym, Some(*s)))
                    .collect(),
                children: c.children,
                handles_truncated: c.handles_truncated,
            }
        })
        .collect();
    ModuleFacts {
        objects: w.objects as u64,
        strings: w.strings as u64,
        codes,
    }
}

/// Analyze a complete `.pyc` file at file offset `base`.
pub fn analyze_pyc(b: &[u8], base: Option<u64>) -> Result<Module, PycError> {
    let header = parse_header(b)?;
    let body = &b[HEADER_LEN..];
    let result =
        walk(body, header.version).map(|w| facts(body, &w, base.map(|o| o + HEADER_LEN as u64)));
    Ok(Module {
        header: Some(header),
        version: header.version,
        result,
    })
}

/// Analyze headerless marshalled code (PyInstaller and PYZ members).
pub fn analyze_code(b: &[u8], version: (u8, u8), base: Option<u64>) -> Module {
    Module {
        header: None,
        version,
        result: walk(b, version).map(|w| facts(b, &w, base)),
    }
}

impl Module {
    pub fn write_json(&self, j: &mut JsonOut, with_codes: bool) {
        j.begin_obj();
        j.key("python");
        j.begin_arr();
        j.u64(u64::from(self.version.0));
        j.u64(u64::from(self.version.1));
        j.end_arr();
        if let Some(h) = &self.header {
            j.field_u64("magic", u64::from(h.magic));
            j.field_u64("flags", u64::from(h.flags));
            match h.invalidation {
                Invalidation::Timestamp { mtime, source_size } => {
                    j.field_name("invalidation", "timestamp");
                    j.field_u64("mtime", u64::from(mtime));
                    j.field_u64("source_size", u64::from(source_size));
                }
                Invalidation::Hash { checked } => {
                    j.field_name(
                        "invalidation",
                        if checked {
                            "checked_hash"
                        } else {
                            "unchecked_hash"
                        },
                    );
                }
            }
        }
        match &self.result {
            Err(e) => j.field_u64("error", e.code()),
            Ok(m) => {
                j.field_u64("objects", m.objects);
                j.field_u64("strings", m.strings);
                j.field_u64("code_objects", m.codes.len() as u64);
                j.field_u64(
                    "bytecode_bytes",
                    m.codes.iter().map(|c| c.bytecode_len).sum(),
                );
                if with_codes {
                    j.key("codes");
                    j.begin_arr();
                    for c in &m.codes {
                        write_code(j, c);
                    }
                    j.end_arr();
                }
            }
        }
        j.end_obj();
    }
}

fn write_code(j: &mut JsonOut, c: &CodeFacts) {
    j.begin_obj();
    j.key("parent");
    match c.parent {
        Some(p) => j.u64(p as u64),
        None => j.null(),
    }
    j.field_u64("depth", u64::from(c.depth));
    j.field_handle("name", c.name.as_ref());
    j.field_handle("qualname", c.qualname.as_ref());
    j.field_handle("filename", c.filename.as_ref());
    for (k, v) in [
        ("firstlineno", c.firstlineno),
        ("argcount", c.argcount),
        ("posonlyargcount", c.posonlyargcount),
        ("kwonlyargcount", c.kwonlyargcount),
        ("locals", c.locals),
        ("stacksize", c.stacksize),
        ("flags", c.flags),
        ("const_count", c.const_count),
        ("children", c.children),
    ] {
        j.field_u64(k, u64::from(v));
    }
    j.field_u64("bytecode_len", c.bytecode_len);
    j.field_u64("instructions", c.ops.instructions);
    j.key("opcodes");
    j.begin_arr();
    for (op, n) in &c.ops.histogram {
        j.begin_arr();
        j.u64(u64::from(*op));
        j.u64(u64::from(*n));
        j.end_arr();
    }
    j.end_arr();
    j.key("const_strings");
    j.begin_arr();
    for h in &c.const_strings {
        j.handle(h);
    }
    j.end_arr();
    j.key("names");
    j.begin_arr();
    for h in &c.names {
        j.handle(h);
    }
    j.end_arr();
    j.field_bool("handles_truncated", c.handles_truncated);
    j.end_obj();
}

/// Minimal marshal writer for fixtures (tests in this crate and the leak suite).
pub mod build {
    pub fn short_str(out: &mut Vec<u8>, s: &[u8]) {
        out.push(b'z');
        out.push(s.len() as u8);
        out.extend_from_slice(s);
    }

    pub fn unicode(out: &mut Vec<u8>, s: &[u8]) {
        out.push(b'u');
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s);
    }

    pub fn bytes(out: &mut Vec<u8>, s: &[u8]) {
        out.push(b's');
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s);
    }

    pub fn tuple(out: &mut Vec<u8>, items: &[Vec<u8>]) {
        out.push(b'(');
        out.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for i in items {
            out.extend_from_slice(i);
        }
    }

    pub fn int(out: &mut Vec<u8>, v: i32) {
        out.push(b'i');
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn one(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = Vec::new();
        f(&mut v);
        v
    }

    /// Encode a code object for CPython 3.`minor`. The code object and its
    /// name are stored with `FLAG_REF`; on 3.11+ `qualname` is the
    /// back-reference `qual_ref` when given (the caller knows the global ref
    /// index of the name), else a copy of the name.
    #[allow(clippy::too_many_arguments)]
    pub fn code(
        minor: u8,
        name: &[u8],
        filename: &[u8],
        bytecode: &[u8],
        consts: &[Vec<u8>],
        names: &[&[u8]],
        qual_ref: Option<u32>,
    ) -> Vec<u8> {
        let mut o = vec![b'c' | 0x80];
        for v in [1u32, 0, 0] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        if minor <= 10 {
            o.extend_from_slice(&2u32.to_le_bytes());
        }
        o.extend_from_slice(&4u32.to_le_bytes());
        o.extend_from_slice(&0x40u32.to_le_bytes());
        bytes(&mut o, bytecode);
        tuple(&mut o, consts);
        let n: Vec<Vec<u8>> = names.iter().map(|s| one(|v| short_str(v, s))).collect();
        tuple(&mut o, &n);
        tuple(&mut o, &[one(|v| short_str(v, b"a"))]);
        if minor <= 10 {
            tuple(&mut o, &[]);
            tuple(&mut o, &[]);
        } else {
            bytes(&mut o, b"\x00");
        }
        unicode(&mut o, filename);
        // Refer back to `name` for qualname with a FLAG_REF string.
        o.push(b'z' | 0x80);
        o.push(name.len() as u8);
        o.extend_from_slice(name);
        if minor >= 11 {
            match qual_ref {
                Some(r) => {
                    o.push(b'r');
                    o.extend_from_slice(&r.to_le_bytes());
                }
                None => short_str(&mut o, name),
            }
        }
        o.extend_from_slice(&7u32.to_le_bytes());
        bytes(&mut o, b"");
        if minor >= 11 {
            bytes(&mut o, b"");
        }
        o
    }

    pub fn pyc(magic: u16, code: &[u8]) -> Vec<u8> {
        let mut o = magic.to_le_bytes().to_vec();
        o.extend_from_slice(b"\r\n");
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&0x6000_0000u32.to_le_bytes());
        o.extend_from_slice(&123u32.to_le_bytes());
        o.extend_from_slice(code);
        o
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn version_table() {
        assert_eq!(version_for_magic(3413), Some((3, 8)));
        assert_eq!(version_for_magic(3425), Some((3, 9)));
        assert_eq!(version_for_magic(3439), Some((3, 10)));
        assert_eq!(version_for_magic(3495), Some((3, 11)));
        assert_eq!(version_for_magic(3531), Some((3, 12)));
        assert_eq!(version_for_magic(3571), Some((3, 13)));
        assert_eq!(version_for_magic(62211), None);
        assert!(!layout_supported((3, 7)));
    }

    #[test]
    fn walks_nested_code_for_each_layout() {
        for (magic, minor) in [
            (3413u16, 8u8),
            (3439, 10),
            (3495, 11),
            (3531, 12),
            (3571, 13),
        ] {
            // Refs: outer code 0, inner code 1, inner name 2, outer name 3.
            let inner = code(
                minor,
                b"inner_fn",
                b"mod.py",
                b"\x64\x00\x53\x00",
                &[],
                &[],
                Some(2),
            );
            let mut s = Vec::new();
            short_str(&mut s, b"secret const");
            let mut i = Vec::new();
            int(&mut i, 5);
            let outer = code(
                minor,
                b"<module>",
                b"mod.py",
                b"\x64\x00\x64\x01\x84\x00\x53\x00",
                &[s, i, inner],
                &[b"print"],
                Some(3),
            );
            let pyc_bytes = pyc(magic, &outer);
            let m = analyze_pyc(&pyc_bytes, Some(0)).unwrap();
            assert_eq!(m.version, (3, minor));
            let f = m.result.as_ref().unwrap();
            assert_eq!(f.codes.len(), 2, "3.{minor}");
            assert_eq!(f.codes[0].children, 1);
            assert_eq!(f.codes[1].parent, Some(0));
            assert_eq!(f.codes[0].const_strings.len(), 1);
            assert_eq!(f.codes[0].names.len(), 1);
            assert_eq!(f.codes[0].ops.instructions, 4);
            assert_eq!(
                f.codes[0].ops.histogram,
                vec![(0x53, 1), (0x64, 2), (0x84, 1)]
            );
            let want = Handle::from_raw_bytes(HandleKind::Sym, HandleLoc::FileOff(0), b"inner_fn");
            assert_eq!(f.codes[1].name.map(|h| h.hash6), Some(want.hash6));
            if minor >= 11 {
                assert_eq!(f.codes[1].qualname.map(|h| h.hash6), Some(want.hash6));
            }
            let mut j = JsonOut::new();
            m.write_json(&mut j, true);
            let out = j.into_string();
            assert!(
                !out.contains("inner_fn") && !out.contains("secret") && !out.contains("mod.py")
            );
        }
    }

    #[test]
    fn malformed_marshal_is_typed() {
        assert_eq!(
            parse_header(b"\x00\x00\r\n").unwrap_err(),
            PycError::Truncated
        );
        assert_eq!(parse_header(&[0u8; 16]).unwrap_err(), PycError::BadMagic);
        let mut p = pyc(3531, &code(12, b"m", b"f", b"", &[], &[], None));
        p.truncate(p.len() - 3);
        assert_eq!(
            analyze_pyc(&p, None).unwrap().result.unwrap_err(),
            PycError::Truncated
        );
        assert_eq!(walk(b"\xff", (3, 12)).unwrap_err(), PycError::BadType);
        assert_eq!(walk(b"r\x05\0\0\0", (3, 12)).unwrap_err(), PycError::BadRef);
        assert_eq!(walk(b"N", (3, 12)).unwrap_err(), PycError::NotCode);
        assert_eq!(
            walk(b"(\xff\xff\xff\x7f", (3, 12)).unwrap_err(),
            PycError::Truncated
        );
        let deep = [b')', 1].repeat(MAX_DEPTH + 2);
        assert_eq!(walk(&deep, (3, 12)).unwrap_err(), PycError::TooDeep);
        assert_eq!(
            walk(b"c", (3, 7)).unwrap_err(),
            PycError::UnsupportedVersion
        );
    }
}
