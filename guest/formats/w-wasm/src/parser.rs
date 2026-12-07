#![forbid(unsafe_code)]

//! Static WebAssembly module reader built on `wasmparser` (no execution).
//!
//! Every module, field, export, custom-section, and debug name becomes a
//! `sym@ro:<off>#<hash>` handle, and every data segment and printable string
//! inside it becomes a `str@ro:<off>#<hash>` handle, where `<off>` is the byte
//! offset in the module. Instructions are summarized as closed categories and
//! numeric `(opcode, sub-opcode)` histograms. Parser and validator errors are
//! reported only by byte offset, because their messages can quote names from
//! the module (INV-RED-5).

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;
use wasmparser::{
    CompositeInnerType, DataKind, ElementKind, Encoding, ExternalKind, KnownCustom, Name, Parser,
    Payload, TypeRef, ValType, Validator, WasmFeatures,
};

use crate::out::JsonOut;

/// Listing caps; counts stay exact past them.
pub const MAX_LISTED: usize = 100_000;
pub const MAX_DATA_STRINGS: usize = 4096;
pub const MIN_STRING: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Func => "func",
            Self::Table => "table",
            Self::Memory => "memory",
            Self::Global => "global",
            Self::Tag => "tag",
        }
    }

    fn of_export(k: ExternalKind) -> Self {
        match k {
            ExternalKind::Func | ExternalKind::FuncExact => Self::Func,
            ExternalKind::Table => Self::Table,
            ExternalKind::Memory => Self::Memory,
            ExternalKind::Global => Self::Global,
            ExternalKind::Tag => Self::Tag,
        }
    }
}

/// Closed value-type classes.
pub const VALTYPES: [&str; 6] = ["i32", "i64", "f32", "f64", "v128", "ref"];

fn valtype_index(v: ValType) -> usize {
    match v {
        ValType::I32 => 0,
        ValType::I64 => 1,
        ValType::F32 => 2,
        ValType::F64 => 3,
        ValType::V128 => 4,
        ValType::Ref(_) => 5,
    }
}

/// Closed instruction categories, by leading opcode byte.
pub const CATEGORIES: [&str; 15] = [
    "control",
    "call",
    "parametric",
    "variable",
    "table",
    "memory",
    "const",
    "numeric",
    "reference",
    "gc",
    "misc",
    "simd",
    "atomic",
    "exception",
    "unknown",
];

pub fn category(op: u8) -> usize {
    match op {
        0x06..=0x0a | 0x18 | 0x19 | 0x1f => 13,
        0x10..=0x15 => 1,
        0x00..=0x0f => 0,
        0x1a..=0x1c => 2,
        0x20..=0x24 => 3,
        0x25 | 0x26 => 4,
        0x28..=0x40 => 5,
        0x41..=0x44 => 6,
        0x45..=0xc4 => 7,
        0xd0..=0xd6 => 8,
        0xfb => 9,
        0xfc => 10,
        0xfd => 11,
        0xfe => 12,
        _ => 14,
    }
}

/// Closed classes of well-known custom sections.
pub fn custom_class(name: &str) -> &'static str {
    match name {
        "name" => "name",
        "producers" => "producers",
        "target_features" => "target_features",
        "sourceMappingURL" => "source_mapping_url",
        "external_debug_info" => "external_debug_info",
        "dylink.0" => "dylink",
        "linking" => "linking",
        "build_id" => "build_id",
        n if n.starts_with("reloc.") => "reloc",
        n if n.starts_with(".debug_") => "dwarf",
        _ => "other",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub initial: u64,
    pub maximum: Option<u64>,
    pub wide: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub module: Handle,
    pub name: Handle,
    pub kind: Kind,
    pub type_index: Option<u32>,
    pub limits: Option<Limits>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub name: Handle,
    pub kind: Kind,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Global {
    pub valtype: usize,
    pub mutable: bool,
    pub init_const: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSeg {
    pub active: bool,
    pub memory: u32,
    pub offset_const: Option<i64>,
    pub data: Handle,
    pub len: u64,
    pub sha256: [u8; 32],
    pub strings: Vec<Handle>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FuncBody {
    pub type_index: Option<u32>,
    pub offset: u64,
    pub len: u64,
    pub locals: u64,
    pub ops: u64,
    pub calls: u64,
    pub indirect_calls: u64,
    pub categories: [u64; CATEGORIES.len()],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custom {
    pub name: Handle,
    pub class: &'static str,
    pub offset: u64,
    pub len: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    pub module: Option<Handle>,
    pub functions: Vec<(u32, Handle)>,
    pub locals: u64,
    pub others: u64,
    pub malformed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    pub version: u16,
    pub component: bool,
    pub valid: bool,
    pub validation_error_offset: Option<u64>,
    pub parse_error_offset: Option<u64>,
    /// `(section id, offset, size)`.
    pub sections: Vec<(u8, u64, u64)>,
    pub rec_groups: u64,
    pub func_types: u64,
    pub struct_types: u64,
    pub array_types: u64,
    pub cont_types: u64,
    pub max_params: u64,
    pub max_results: u64,
    pub valtypes: [u64; VALTYPES.len()],
    pub imports: Vec<Import>,
    pub imports_total: u64,
    pub func_type_indices: Vec<u32>,
    pub tables: Vec<Limits>,
    pub memories: Vec<Limits>,
    pub globals: Vec<Global>,
    pub tags: u64,
    pub exports: Vec<Export>,
    pub exports_total: u64,
    pub start: Option<u32>,
    pub elements: [u64; 3],
    pub element_items: u64,
    pub data_count: Option<u32>,
    pub data: Vec<DataSeg>,
    pub data_strings: u64,
    pub data_strings_truncated: bool,
    pub bodies: Vec<FuncBody>,
    pub bodies_total: u64,
    pub categories: [u64; CATEGORIES.len()],
    /// `(opcode, sub-opcode or 0, count)`, sorted.
    pub opcodes: Vec<(u8, u32, u64)>,
    pub customs: Vec<Custom>,
    pub names: Option<Names>,
}

/// Offset of `s` inside `data`, when `s` borrows from it.
fn offset_in(data: &[u8], s: &[u8]) -> Option<u64> {
    let base = data.as_ptr() as usize;
    let p = s.as_ptr() as usize;
    (p >= base && p + s.len() <= base + data.len()).then(|| (p - base) as u64)
}

fn uleb(b: &[u8], mut pos: usize) -> Option<u32> {
    let mut v = 0u32;
    for shift in (0..35).step_by(7) {
        let c = *b.get(pos)?;
        pos += 1;
        v |= u32::from(c & 0x7f).checked_shl(shift)?;
        if c & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn const_value(expr: &wasmparser::ConstExpr<'_>) -> Option<i64> {
    let mut r = expr.get_operators_reader();
    match r.read().ok()? {
        wasmparser::Operator::I32Const { value } => Some(i64::from(value)),
        wasmparser::Operator::I64Const { value } => Some(value),
        _ => None,
    }
}

/// Printable ASCII runs of at least [`MIN_STRING`] bytes.
pub fn printable_runs(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &c) in b.iter().chain(std::iter::once(&0)).enumerate() {
        let printable = (0x20..0x7f).contains(&c) || c == b'\t' || c == b'\n';
        match (printable, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= MIN_STRING {
                    out.push((s, i - s));
                }
                start = None;
            }
            _ => {}
        }
    }
    out
}

struct Ctx<'a> {
    data: &'a [u8],
    m: Module,
    opcode_counts: std::collections::BTreeMap<(u8, u32), u64>,
}

impl<'a> Ctx<'a> {
    fn handle(&self, kind: HandleKind, s: &[u8], fallback: u64) -> Handle {
        let off = offset_in(self.data, s).unwrap_or(fallback);
        Handle::from_raw_bytes(kind, HandleLoc::RoData(off), s)
    }

    fn payload(&mut self, p: Payload<'a>) -> wasmparser::Result<()> {
        match p {
            Payload::Version { num, encoding, .. } => {
                self.m.version = num;
                self.m.component = encoding == Encoding::Component;
            }
            Payload::TypeSection(r) => {
                self.section(1, r.range());
                for g in r {
                    let g = g?;
                    self.m.rec_groups += 1;
                    for st in g.types() {
                        match &st.composite_type.inner {
                            CompositeInnerType::Func(f) => {
                                self.m.func_types += 1;
                                self.m.max_params = self.m.max_params.max(f.params().len() as u64);
                                self.m.max_results =
                                    self.m.max_results.max(f.results().len() as u64);
                                for v in f.params().iter().chain(f.results()) {
                                    self.m.valtypes[valtype_index(*v)] += 1;
                                }
                            }
                            CompositeInnerType::Struct(_) => self.m.struct_types += 1,
                            CompositeInnerType::Array(_) => self.m.array_types += 1,
                            CompositeInnerType::Cont(_) => self.m.cont_types += 1,
                        }
                    }
                }
            }
            Payload::ImportSection(r) => {
                let base = r.range().start;
                self.section(2, r.range());
                for group in r {
                    match group? {
                        wasmparser::Imports::Single(_, imp) => {
                            self.import(imp.module, imp.name, imp.ty, base)
                        }
                        wasmparser::Imports::Compact1 { module, items } => {
                            for it in items {
                                let it = it?;
                                self.import(module, it.name, it.ty, base);
                            }
                        }
                        wasmparser::Imports::Compact2 { module, ty, names } => {
                            for n in names {
                                self.import(module, n?, ty, base);
                            }
                        }
                    }
                }
            }
            Payload::FunctionSection(r) => {
                self.section(3, r.range());
                for t in r {
                    self.m.func_type_indices.push(t?);
                }
            }
            Payload::TableSection(r) => {
                self.section(4, r.range());
                for t in r {
                    let t = t?.ty;
                    self.m.tables.push(Limits {
                        initial: t.initial,
                        maximum: t.maximum,
                        wide: t.table64,
                        shared: t.shared,
                    });
                }
            }
            Payload::MemorySection(r) => {
                self.section(5, r.range());
                for t in r {
                    let t = t?;
                    self.m.memories.push(Limits {
                        initial: t.initial,
                        maximum: t.maximum,
                        wide: t.memory64,
                        shared: t.shared,
                    });
                }
            }
            Payload::TagSection(r) => {
                self.section(13, r.range());
                self.m.tags += u64::from(r.count());
            }
            Payload::GlobalSection(r) => {
                self.section(6, r.range());
                for g in r {
                    let g = g?;
                    self.m.globals.push(Global {
                        valtype: valtype_index(g.ty.content_type),
                        mutable: g.ty.mutable,
                        init_const: const_value(&g.init_expr),
                    });
                }
            }
            Payload::ExportSection(r) => {
                let base = r.range().start;
                self.section(7, r.range());
                for e in r {
                    let e = e?;
                    self.m.exports_total += 1;
                    if self.m.exports.len() < MAX_LISTED {
                        let name = self.handle(HandleKind::Sym, e.name.as_bytes(), base);
                        self.m.exports.push(Export {
                            name,
                            kind: Kind::of_export(e.kind),
                            index: e.index,
                        });
                    }
                }
            }
            Payload::StartSection { func, range } => {
                self.section(8, range);
                self.m.start = Some(func);
            }
            Payload::ElementSection(r) => {
                self.section(9, r.range());
                for e in r {
                    let e = e?;
                    let k = match e.kind {
                        ElementKind::Active { .. } => 0,
                        ElementKind::Passive => 1,
                        ElementKind::Declared => 2,
                    };
                    self.m.elements[k] += 1;
                    self.m.element_items += u64::from(match &e.items {
                        wasmparser::ElementItems::Functions(f) => f.count(),
                        wasmparser::ElementItems::Expressions(_, x) => x.count(),
                    });
                }
            }
            Payload::DataCountSection { count, range } => {
                self.section(12, range);
                self.m.data_count = Some(count);
            }
            Payload::DataSection(r) => {
                self.section(11, r.range());
                for d in r {
                    let d = d?;
                    self.data_segment(d);
                }
            }
            Payload::CodeSectionStart {
                unchecked_range, ..
            } => self.section(10, unchecked_range),
            Payload::CodeSectionEntry(body) => self.body(body)?,
            Payload::CustomSection(c) => {
                self.section(0, c.range());
                let name = self.handle(HandleKind::Sym, c.name().as_bytes(), c.range().start);
                self.m.customs.push(Custom {
                    name,
                    class: custom_class(c.name()),
                    offset: c.data_offset(),
                    len: c.data().len() as u64,
                    sha256: sha256(c.data()),
                });
                if let KnownCustom::Name(n) = c.as_known() {
                    self.names(n, c.data_offset());
                }
            }
            Payload::UnknownSection { id, range, .. } => self.section(id, range),
            _ => {}
        }
        Ok(())
    }

    fn section(&mut self, id: u8, r: std::ops::Range<u64>) {
        self.m
            .sections
            .push((id, r.start, r.end.saturating_sub(r.start)));
    }

    fn import(&mut self, module: &str, name: &str, ty: TypeRef, base: u64) {
        self.m.imports_total += 1;
        if self.m.imports.len() >= MAX_LISTED {
            return;
        }
        let (kind, type_index, limits) = match ty {
            TypeRef::Func(i) | TypeRef::FuncExact(i) => (Kind::Func, Some(i), None),
            TypeRef::Table(t) => (
                Kind::Table,
                None,
                Some(Limits {
                    initial: t.initial,
                    maximum: t.maximum,
                    wide: t.table64,
                    shared: t.shared,
                }),
            ),
            TypeRef::Memory(m) => (
                Kind::Memory,
                None,
                Some(Limits {
                    initial: m.initial,
                    maximum: m.maximum,
                    wide: m.memory64,
                    shared: m.shared,
                }),
            ),
            TypeRef::Global(_) => (Kind::Global, None, None),
            TypeRef::Tag(t) => (Kind::Tag, Some(t.func_type_idx), None),
        };
        let module = self.handle(HandleKind::Sym, module.as_bytes(), base);
        let name = self.handle(HandleKind::Sym, name.as_bytes(), base);
        self.m.imports.push(Import {
            module,
            name,
            kind,
            type_index,
            limits,
        });
    }

    fn data_segment(&mut self, d: wasmparser::Data<'a>) {
        let (active, memory, offset_const) = match &d.kind {
            DataKind::Passive => (false, 0, None),
            DataKind::Active {
                memory_index,
                offset_expr,
            } => (true, *memory_index, const_value(offset_expr)),
        };
        let base = offset_in(self.data, d.data).unwrap_or(d.range.start);
        let mut strings = Vec::new();
        for (s, n) in printable_runs(d.data) {
            self.m.data_strings += 1;
            if self.m.data_strings as usize > MAX_DATA_STRINGS {
                self.m.data_strings_truncated = true;
                continue;
            }
            strings.push(Handle::from_raw_bytes(
                HandleKind::Str,
                HandleLoc::RoData(base + s as u64),
                &d.data[s..s + n],
            ));
        }
        if self.m.data.len() < MAX_LISTED {
            self.m.data.push(DataSeg {
                active,
                memory,
                offset_const,
                data: Handle::from_raw_bytes(HandleKind::Str, HandleLoc::RoData(base), d.data),
                len: d.data.len() as u64,
                sha256: sha256(d.data),
                strings,
            });
        }
    }

    fn body(&mut self, body: wasmparser::FunctionBody<'a>) -> wasmparser::Result<()> {
        let idx = self.m.bodies_total as usize;
        self.m.bodies_total += 1;
        let range = body.range();
        let mut f = FuncBody {
            type_index: self.m.func_type_indices.get(idx).copied(),
            offset: range.start,
            len: range.end - range.start,
            ..FuncBody::default()
        };
        for l in body.get_locals_reader()? {
            f.locals += u64::from(l?.0);
        }
        let mut ops = body.get_operators_reader()?;
        while !ops.eof() {
            let (_, off) = ops.read_with_offset()?;
            let off = off as usize;
            let op = self.data.get(off).copied().unwrap_or(0xff);
            let sub = if matches!(op, 0xfb..=0xfe) {
                uleb(self.data, off + 1).unwrap_or(u32::MAX)
            } else {
                0
            };
            let cat = category(op);
            f.ops += 1;
            f.categories[cat] += 1;
            match op {
                0x10 | 0x12 | 0x14 | 0x15 => f.calls += 1,
                0x11 | 0x13 => f.indirect_calls += 1,
                _ => {}
            }
            *self.opcode_counts.entry((op, sub)).or_default() += 1;
        }
        for (i, n) in f.categories.iter().enumerate() {
            self.m.categories[i] += n;
        }
        if self.m.bodies.len() < MAX_LISTED {
            self.m.bodies.push(f);
        }
        Ok(())
    }

    fn names(&mut self, r: wasmparser::NameSectionReader<'a>, base: u64) {
        let mut n = Names::default();
        for sub in r {
            let Ok(sub) = sub else {
                n.malformed = true;
                break;
            };
            match sub {
                Name::Module { name, .. } => {
                    n.module = Some(self.handle(HandleKind::Sym, name.as_bytes(), base))
                }
                Name::Function(map) => {
                    for nm in map {
                        match nm {
                            Ok(nm) if n.functions.len() < MAX_LISTED => {
                                let h = self.handle(HandleKind::Sym, nm.name.as_bytes(), base);
                                n.functions.push((nm.index, h));
                            }
                            Ok(_) => {}
                            Err(_) => {
                                n.malformed = true;
                                break;
                            }
                        }
                    }
                }
                Name::Local(map) => {
                    for inner in map.into_iter().flatten() {
                        n.locals += inner.names.count() as u64;
                    }
                }
                _ => n.others += 1,
            }
        }
        self.m.names = Some(n);
    }
}

/// Parse and validate one module. Never fails: errors become offsets.
pub fn analyze(data: &[u8]) -> Module {
    let mut ctx = Ctx {
        data,
        m: Module::default(),
        opcode_counts: Default::default(),
    };
    for p in Parser::new(0).parse_all(data) {
        match p.and_then(|p| ctx.payload(p)) {
            Ok(()) => {}
            Err(e) => {
                ctx.m.parse_error_offset = Some(e.offset());
                break;
            }
        }
    }
    ctx.m.opcodes = ctx
        .opcode_counts
        .into_iter()
        .map(|((o, s), n)| (o, s, n))
        .collect();
    match Validator::new_with_features(WasmFeatures::default()).validate_all(data) {
        Ok(_) => ctx.m.valid = true,
        Err(e) => ctx.m.validation_error_offset = Some(e.offset()),
    }
    ctx.m
}

fn limits(j: &mut JsonOut, l: &Limits) {
    j.begin_obj();
    j.field_u64("initial", l.initial);
    j.key("maximum");
    match l.maximum {
        Some(m) => j.u64(m),
        None => j.null(),
    }
    j.field_bool("wide", l.wide);
    j.field_bool("shared", l.shared);
    j.end_obj();
}

fn opt_u64(j: &mut JsonOut, k: &'static str, v: Option<u64>) {
    j.key(k);
    match v {
        Some(v) => j.u64(v),
        None => j.null(),
    }
}

impl Module {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("version", u64::from(self.version));
        j.field_bool("component", self.component);
        j.field_bool("valid", self.valid);
        opt_u64(j, "validation_error_offset", self.validation_error_offset);
        opt_u64(j, "parse_error_offset", self.parse_error_offset);
        j.key("sections");
        j.begin_arr();
        for (id, off, size) in &self.sections {
            j.begin_arr();
            j.u64(u64::from(*id));
            j.u64(*off);
            j.u64(*size);
            j.end_arr();
        }
        j.end_arr();
        j.key("types");
        j.begin_obj();
        for (k, v) in [
            ("rec_groups", self.rec_groups),
            ("func", self.func_types),
            ("struct", self.struct_types),
            ("array", self.array_types),
            ("cont", self.cont_types),
            ("max_params", self.max_params),
            ("max_results", self.max_results),
        ] {
            j.field_u64(k, v);
        }
        j.key("valtypes");
        j.begin_obj();
        for (i, n) in self.valtypes.iter().enumerate() {
            j.field_u64(VALTYPES[i], *n);
        }
        j.end_obj();
        j.end_obj();
        j.field_u64("imports_total", self.imports_total);
        j.key("imports");
        j.begin_arr();
        for i in &self.imports {
            j.begin_obj();
            j.field_handle("module", Some(&i.module));
            j.field_handle("name", Some(&i.name));
            j.field_name("kind", i.kind.as_str());
            opt_u64(j, "type_index", i.type_index.map(u64::from));
            if let Some(l) = &i.limits {
                j.key("limits");
                limits(j, l);
            }
            j.end_obj();
        }
        j.end_arr();
        j.field_u64("functions", self.func_type_indices.len() as u64);
        j.key("tables");
        j.begin_arr();
        for t in &self.tables {
            limits(j, t);
        }
        j.end_arr();
        j.key("memories");
        j.begin_arr();
        for m in &self.memories {
            limits(j, m);
        }
        j.end_arr();
        j.key("globals");
        j.begin_arr();
        for g in &self.globals {
            j.begin_obj();
            j.field_name("type", VALTYPES[g.valtype]);
            j.field_bool("mutable", g.mutable);
            j.key("init_const");
            match g.init_const {
                Some(v) => j.i64(v),
                None => j.null(),
            }
            j.end_obj();
        }
        j.end_arr();
        j.field_u64("tags", self.tags);
        j.field_u64("exports_total", self.exports_total);
        j.key("exports");
        j.begin_arr();
        for e in &self.exports {
            j.begin_obj();
            j.field_handle("name", Some(&e.name));
            j.field_name("kind", e.kind.as_str());
            j.field_u64("index", u64::from(e.index));
            j.end_obj();
        }
        j.end_arr();
        opt_u64(j, "start", self.start.map(u64::from));
        j.key("elements");
        j.begin_obj();
        j.field_u64("active", self.elements[0]);
        j.field_u64("passive", self.elements[1]);
        j.field_u64("declared", self.elements[2]);
        j.field_u64("items", self.element_items);
        j.end_obj();
        opt_u64(j, "data_count", self.data_count.map(u64::from));
        j.field_u64("data_strings", self.data_strings);
        j.field_bool("data_strings_truncated", self.data_strings_truncated);
        j.key("data");
        j.begin_arr();
        for d in &self.data {
            j.begin_obj();
            j.field_bool("active", d.active);
            j.field_u64("memory", u64::from(d.memory));
            j.key("offset_const");
            match d.offset_const {
                Some(v) => j.i64(v),
                None => j.null(),
            }
            j.field_handle("bytes", Some(&d.data));
            j.field_u64("len", d.len);
            j.field_digest("sha256", &d.sha256);
            j.key("strings");
            j.begin_arr();
            for s in &d.strings {
                j.handle(s);
            }
            j.end_arr();
            j.end_obj();
        }
        j.end_arr();
        j.key("code");
        j.begin_obj();
        j.field_u64("bodies", self.bodies_total);
        j.key("categories");
        j.begin_obj();
        for (i, n) in self.categories.iter().enumerate() {
            j.field_u64(CATEGORIES[i], *n);
        }
        j.end_obj();
        j.key("opcodes");
        j.begin_arr();
        for (op, sub, n) in &self.opcodes {
            j.begin_arr();
            j.u64(u64::from(*op));
            j.u64(u64::from(*sub));
            j.u64(*n);
            j.end_arr();
        }
        j.end_arr();
        j.key("functions");
        j.begin_arr();
        for f in &self.bodies {
            j.begin_obj();
            opt_u64(j, "type_index", f.type_index.map(u64::from));
            j.field_u64("offset", f.offset);
            j.field_u64("len", f.len);
            j.field_u64("locals", f.locals);
            j.field_u64("ops", f.ops);
            j.field_u64("calls", f.calls);
            j.field_u64("indirect_calls", f.indirect_calls);
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
        j.key("customs");
        j.begin_arr();
        for c in &self.customs {
            j.begin_obj();
            j.field_handle("name", Some(&c.name));
            j.field_name("class", c.class);
            j.field_u64("offset", c.offset);
            j.field_u64("len", c.len);
            j.field_digest("sha256", &c.sha256);
            j.end_obj();
        }
        j.end_arr();
        j.key("names");
        match &self.names {
            None => j.null(),
            Some(n) => {
                j.begin_obj();
                j.field_handle("module", n.module.as_ref());
                j.key("functions");
                j.begin_arr();
                for (i, h) in &n.functions {
                    j.begin_arr();
                    j.u64(u64::from(*i));
                    j.handle(h);
                    j.end_arr();
                }
                j.end_arr();
                j.field_u64("locals", n.locals);
                j.field_u64("other_subsections", n.others);
                j.field_bool("malformed", n.malformed);
                j.end_obj();
            }
        }
        j.end_obj();
    }
}
