//! Display-only view of winning claims (§4.4, INV-CLM-1, INV-CLM-3).
//!
//! The overlay stores claim *values* only. It has no field for a tier, a
//! revision, or a check result, so nothing it holds can print a tier label.
//! Every value is re-validated against its INV-CLM-1 grammar on insertion.

use core::fmt;
use std::collections::BTreeMap;

use lyse_proto::claim::{
    ClaimCandidate, ClaimValidationError, ClaimValue, NoteClaimValue, select_winning_claim,
    validate_name, validate_note, validate_sig, validate_type,
};

use crate::contains_tier_word;

/// Subject of a claim as seen by the renderer (selected by `(slice_sha256, va)`, §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimSubject {
    /// A function, by `entry_va`.
    Function(u64),
    /// A data item, by virtual address.
    Data(u64),
    /// A type in the `facts.db` `type` table, by type ID.
    Type(u32),
}

/// C data model used to lay out `type` claims for `FieldRef` lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DataModel {
    /// ELF and Mach-O on x86-64 and ARM64: `long` is 8 bytes.
    #[default]
    Lp64,
    /// PE on x86-64: `long` is 4 bytes.
    Llp64,
    /// 32-bit targets (i386 ELF and PE, Arm32, RV32, MIPS o32): `int`, `long`, and
    /// pointers are 4 bytes.
    Ilp32,
}

impl DataModel {
    /// Data model recorded in an attestation's `target_arch_abi` (§7.1), so both
    /// enums stay variant-for-variant in sync.
    pub const fn from_attest(m: lyse_proto::attest::DataModel) -> Self {
        match m {
            lyse_proto::attest::DataModel::Lp64 => Self::Lp64,
            lyse_proto::attest::DataModel::Llp64 => Self::Llp64,
            lyse_proto::attest::DataModel::Ilp32 => Self::Ilp32,
        }
    }

    /// Data model of a workspace target format. 32-bit rows (`elf-x86`, `pe-x86`,
    /// `elf-arm32`, `elf-riscv32`, `elf-mips`) are ILP32, `pe-x86_64` is LLP64, and
    /// every other row is LP64. `elf-mips` covers both widths; it maps to the o32
    /// ABI, so MIPS64 n64 layouts are laid out as ILP32.
    pub const fn for_target(f: lyse_proto::caps::TargetFormatIsa) -> Self {
        use lyse_proto::caps::TargetFormatIsa as F;
        match f {
            F::PeX86_64 => Self::Llp64,
            F::ElfX86 | F::PeX86 | F::ElfArm32 | F::ElfRiscv32 | F::ElfMips => Self::Ilp32,
            F::ElfX86_64
            | F::ElfAarch64
            | F::MachoX86_64
            | F::MachoArm64
            | F::MachoArm64e
            | F::ElfRiscv64
            | F::Other
            | F::AndroidApk
            | F::IosIpa => Self::Lp64,
        }
    }

    /// Size of `long` in bytes.
    pub const fn long_bytes(self) -> u64 {
        match self {
            Self::Lp64 => 8,
            Self::Llp64 | Self::Ilp32 => 4,
        }
    }

    /// Size of a data pointer, `size_t`, and `intptr_t` in bytes.
    pub const fn pointer_bytes(self) -> u64 {
        match self {
            Self::Lp64 | Self::Llp64 => 8,
            Self::Ilp32 => 4,
        }
    }
}

/// Errors when inserting into a [`ClaimsOverlay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayError {
    /// The value failed its INV-CLM-1 grammar.
    Invalid(ClaimValidationError),
    /// Candidates passed to [`ClaimsOverlay::apply_candidates`] mixed claim kinds.
    MixedKinds,
}

impl fmt::Display for OverlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "claim value rejected: {e}"),
            Self::MixedKinds => f.write_str("claim candidates mix kinds"),
        }
    }
}

impl std::error::Error for OverlayError {}

impl From<ClaimValidationError> for OverlayError {
    fn from(e: ClaimValidationError) -> Self {
        Self::Invalid(e)
    }
}

/// Result of applying a winning claim to the overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The value is now displayed in rendered files.
    Applied,
    /// The kind is not shown in `fn/` or `idx/` for this subject (for example
    /// `const` and `impl`, which the CLI shows through `lyse view claim@<id>`).
    NotRendered,
    /// The value spells a tier word, so the host default stays in place (INV-CLM-3).
    MaskedTierWord,
    /// No non-retracted candidate exists.
    NoWinner,
}

/// Field layout of a `type` claim: type name plus `offset -> field name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypeLayout {
    pub(crate) name: String,
    pub(crate) fields: BTreeMap<u32, String>,
}

/// Winning, grammar-validated claim values keyed by subject.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimsOverlay {
    data_model: DataModel,
    fn_names: BTreeMap<u64, String>,
    fn_sigs: BTreeMap<u64, String>,
    fn_notes: BTreeMap<u64, NoteClaimValue>,
    data_names: BTreeMap<u64, String>,
    types: BTreeMap<u32, TypeLayout>,
}

impl ClaimsOverlay {
    pub fn new(data_model: DataModel) -> Self {
        Self {
            data_model,
            ..Self::default()
        }
    }

    pub fn data_model(&self) -> DataModel {
        self.data_model
    }

    /// Resolve precedence over all revisions of one subject (§4.4, INV-CLM-2)
    /// and apply the winner. The tier is used for ranking only and is dropped.
    pub fn apply_candidates(
        &mut self,
        subject: ClaimSubject,
        candidates: &[(ClaimCandidate, ClaimValue)],
    ) -> Result<ApplyOutcome, OverlayError> {
        if let Some((_, first)) = candidates.first()
            && candidates.iter().any(|(_, v)| v.kind() != first.kind())
        {
            return Err(OverlayError::MixedKinds);
        }
        let ranks: Vec<ClaimCandidate> = candidates.iter().map(|(c, _)| *c).collect();
        match select_winning_claim(&ranks).winner {
            Some(i) => self.set_winner(subject, &candidates[i].1),
            None => Ok(ApplyOutcome::NoWinner),
        }
    }

    /// Apply an already-selected winning value for `subject`.
    pub fn set_winner(
        &mut self,
        subject: ClaimSubject,
        value: &ClaimValue,
    ) -> Result<ApplyOutcome, OverlayError> {
        match (subject, value) {
            (ClaimSubject::Function(va), ClaimValue::Name(name)) => {
                validate_name(name)?;
                Ok(insert_masked(&mut self.fn_names, va, name))
            }
            (ClaimSubject::Function(va), ClaimValue::Sig(sig)) => {
                validate_sig(sig)?;
                Ok(insert_masked(&mut self.fn_sigs, va, sig))
            }
            (ClaimSubject::Function(va), ClaimValue::Note(note)) => {
                validate_note(note.tag, &note.text)?;
                if contains_tier_word(&note.text) {
                    return Ok(ApplyOutcome::MaskedTierWord);
                }
                self.fn_notes.insert(va, note.clone());
                Ok(ApplyOutcome::Applied)
            }
            (ClaimSubject::Data(va), ClaimValue::Name(name)) => {
                validate_name(name)?;
                Ok(insert_masked(&mut self.data_names, va, name))
            }
            (ClaimSubject::Type(id), ClaimValue::Type(decl)) => {
                validate_type(decl)?;
                let Some(layout) = layout_type(decl, self.data_model) else {
                    return Ok(ApplyOutcome::NotRendered);
                };
                if contains_tier_word(&layout.name)
                    || layout.fields.values().any(|f| contains_tier_word(f))
                {
                    return Ok(ApplyOutcome::MaskedTierWord);
                }
                self.types.insert(id, layout);
                Ok(ApplyOutcome::Applied)
            }
            (_, v) => {
                // Still enforce the grammar so callers cannot smuggle invalid values.
                v.validate()?;
                Ok(ApplyOutcome::NotRendered)
            }
        }
    }

    /// Remove every displayed value for `subject` (for example after a retraction).
    pub fn clear(&mut self, subject: ClaimSubject) {
        match subject {
            ClaimSubject::Function(va) => {
                self.fn_names.remove(&va);
                self.fn_sigs.remove(&va);
                self.fn_notes.remove(&va);
            }
            ClaimSubject::Data(va) => {
                self.data_names.remove(&va);
            }
            ClaimSubject::Type(id) => {
                self.types.remove(&id);
            }
        }
    }

    pub fn fn_name(&self, va: u64) -> Option<&str> {
        self.fn_names.get(&va).map(String::as_str)
    }

    pub fn fn_sig(&self, va: u64) -> Option<&str> {
        self.fn_sigs.get(&va).map(String::as_str)
    }

    pub fn fn_note(&self, va: u64) -> Option<&NoteClaimValue> {
        self.fn_notes.get(&va)
    }

    pub fn data_name(&self, va: u64) -> Option<&str> {
        self.data_names.get(&va).map(String::as_str)
    }

    pub fn type_name(&self, type_id: u32) -> Option<&str> {
        self.types.get(&type_id).map(|t| t.name.as_str())
    }

    pub fn field_name(&self, type_id: u32, offset: u32) -> Option<&str> {
        self.types
            .get(&type_id)
            .and_then(|t| t.fields.get(&offset))
            .map(String::as_str)
    }

    /// Display name of a function: winning `name` claim, else `sub_<va_hex>`.
    pub fn display_fn_name(&self, va: u64) -> String {
        match self.fn_name(va) {
            Some(n) => n.to_string(),
            None => format!("sub_{va:x}"),
        }
    }

    /// Display name of a data item: winning `name` claim, else `dat_<va_hex>`.
    pub fn display_data_name(&self, va: u64) -> String {
        match self.data_name(va) {
            Some(n) => n.to_string(),
            None => format!("dat_{va:x}"),
        }
    }

    /// Prototype for the function header: the winning `sig` with the winning
    /// `name` substituted into its name slot, so the header agrees with call sites.
    pub(crate) fn display_sig(&self, va: u64) -> Option<String> {
        let sig = self.fn_sig(va)?;
        Some(match self.fn_name(va) {
            Some(name) => substitute_sig_name(sig, name),
            None => sig.to_string(),
        })
    }
}

fn insert_masked<K: Ord>(map: &mut BTreeMap<K, String>, key: K, value: &str) -> ApplyOutcome {
    if contains_tier_word(value) {
        return ApplyOutcome::MaskedTierWord;
    }
    map.insert(key, value.to_string());
    ApplyOutcome::Applied
}

/// Replace the function name of a validated `sig` (the identifier right before
/// the first `(`) with `name`. The sig grammar has no function-pointer
/// declarators, so that identifier is always the function name.
fn substitute_sig_name(sig: &str, name: &str) -> String {
    let Some(paren) = sig.find('(') else {
        return sig.to_string();
    };
    let head = sig[..paren].trim_end_matches(' ');
    let ident_start = head
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    format!("{}{}{}", &head[..ident_start], name, &sig[paren..])
}

// ---------------------------------------------------------------------------
// Layout of validated `type` declarations for FieldRef lookup.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok<'a> {
    Ident(&'a str),
    Int(u64),
    Punct(u8),
}

/// Lex a string that already passed `validate_type`. Returns `None` on any
/// surprise, which leaves the type unrendered rather than guessing.
fn lex(decl: &str) -> Option<Vec<Tok<'_>>> {
    let b = decl.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Ident(&decl[s..i]));
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let lit = &decl[s..i];
            let v = match lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => lit.parse::<u64>().ok()?,
            };
            out.push(Tok::Int(v));
        } else if c == b'.' {
            // `...` cannot occur in a type declaration.
            return None;
        } else {
            out.push(Tok::Punct(c));
            i += 1;
        }
    }
    Some(out)
}

/// Size and alignment of a non-pointer base type, or `None` when unknown.
fn base_size(words: &[&str], model: DataModel) -> Option<u64> {
    let words: Vec<&str> = words
        .iter()
        .copied()
        .filter(|w| !matches!(*w, "const" | "volatile"))
        .collect();
    let longs = words.iter().filter(|w| **w == "long").count();
    let has = |w: &str| words.contains(&w);
    if has("struct") || has("union") || has("void") {
        return None;
    }
    if has("enum") {
        return Some(4);
    }
    if has("double") {
        return if longs == 0 { Some(8) } else { None };
    }
    if longs >= 2 {
        return Some(8);
    }
    if longs == 1 {
        return Some(model.long_bytes());
    }
    let rest: Vec<&str> = words
        .iter()
        .copied()
        .filter(|w| !matches!(*w, "signed" | "unsigned" | "int"))
        .collect();
    match rest.as_slice() {
        [] => {
            if words.is_empty() {
                None
            } else {
                Some(4)
            }
        }
        ["short"] => Some(2),
        [w] => match *w {
            "char" | "bool" | "_Bool" | "int8_t" | "uint8_t" => Some(1),
            "int16_t" | "uint16_t" => Some(2),
            "int32_t" | "uint32_t" | "float" => Some(4),
            "int64_t" | "uint64_t" => Some(8),
            "size_t" | "ssize_t" | "intptr_t" | "uintptr_t" => Some(model.pointer_bytes()),
            _ => None,
        },
        _ => None,
    }
}

/// Lay out one member. Returns `(name, size, align)`; size is `None` when unknown.
fn member<'a>(toks: &[Tok<'a>], model: DataModel) -> Option<(&'a str, Option<(u64, u64)>)> {
    // Name: last identifier before the first `[` or `:`.
    let end = toks
        .iter()
        .position(|t| matches!(t, Tok::Punct(b'[' | b':')))
        .unwrap_or(toks.len());
    let (name_pos, name) = toks[..end]
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, t)| match t {
            Tok::Ident(n) => Some((i, *n)),
            _ => None,
        })?;
    let ty = &toks[..name_pos];
    let tail = &toks[name_pos + 1..];
    if tail.iter().any(|t| matches!(t, Tok::Punct(b':'))) {
        // Bitfields depend on ABI packing rules; stop the layout here.
        return Some((name, None));
    }
    let pointers = ty.iter().filter(|t| matches!(t, Tok::Punct(b'*'))).count();
    let words: Vec<&str> = ty
        .iter()
        .filter_map(|t| match t {
            Tok::Ident(w) => Some(*w),
            _ => None,
        })
        .collect();
    let elem = if pointers > 0 {
        Some(model.pointer_bytes())
    } else {
        base_size(&words, model)
    };
    let Some(elem) = elem else {
        return Some((name, None));
    };
    let mut count: u64 = 1;
    for t in tail {
        match t {
            Tok::Int(n) => match count.checked_mul(*n) {
                Some(c) => count = c,
                None => return Some((name, None)),
            },
            Tok::Punct(b'[' | b']') => {}
            _ => return Some((name, None)),
        }
    }
    match elem.checked_mul(count) {
        Some(size) => Some((name, Some((size, elem)))),
        None => Some((name, None)),
    }
}

/// Compute the type name and the start offset of each member, in declaration
/// order, for a validated `struct`, `union`, or `enum` declaration. Members
/// after the first one with an unknown size get no offset.
pub(crate) fn layout_type(decl: &str, model: DataModel) -> Option<TypeLayout> {
    let toks = lex(decl)?;
    let (kw, name) = match (toks.first()?, toks.get(1)?) {
        (Tok::Ident(kw), Tok::Ident(name)) => (*kw, *name),
        _ => return None,
    };
    let mut layout = TypeLayout {
        name: name.to_string(),
        fields: BTreeMap::new(),
    };
    if kw == "enum" {
        return Some(layout);
    }
    let is_union = match kw {
        "struct" => false,
        "union" => true,
        _ => return None,
    };
    let open = toks.iter().position(|t| *t == Tok::Punct(b'{'))?;
    let close = toks.iter().rposition(|t| *t == Tok::Punct(b'}'))?;
    let body = toks.get(open + 1..close)?;
    let mut cursor: u64 = 0;
    for m in body.split(|t| *t == Tok::Punct(b';')) {
        if m.is_empty() {
            continue;
        }
        let (field, sized) = member(m, model)?;
        let Some((size, align)) = sized else {
            break;
        };
        // ILP32 ABIs disagree on the alignment of 8-byte scalars inside a struct
        // (i386 System V uses 4; MSVC x86, Arm EABI, RV32, and MIPS o32 use 8). Stop
        // the layout where that choice would move the member rather than guess.
        if !is_union && model == DataModel::Ilp32 && align > 4 && !cursor.is_multiple_of(align) {
            break;
        }
        let off = if is_union {
            0
        } else {
            match cursor.checked_next_multiple_of(align) {
                Some(o) => o,
                None => break,
            }
        };
        let Ok(off32) = u32::try_from(off) else {
            break;
        };
        layout
            .fields
            .entry(off32)
            .or_insert_with(|| field.to_string());
        if !is_union {
            match off.checked_add(size) {
                Some(c) => cursor = c,
                None => break,
            }
        }
    }
    Some(layout)
}
