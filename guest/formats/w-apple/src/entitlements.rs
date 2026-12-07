#![forbid(unsafe_code)]

//! Clean-room code-signature reader: `CS_SuperBlob`, CodeDirectory facts,
//! XML entitlements (slot 5) and DER entitlements (slot 7).
//!
//! All structures are big-endian and bounds-checked against the enclosing
//! blob. Known entitlement and `Info.plist` keys map to closed snake_case
//! names; every other key, and every string value, becomes a `str@fo:`
//! handle. Identifier and team ID strings in the CodeDirectory are handles
//! too.

use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::sha256;

use crate::out::JsonOut;
use crate::plist_parse::{self, Enc, PlistError, Span, Value};

pub const SUPERBLOB_MAGIC: u32 = 0xfade_0cc0;
pub const CODEDIRECTORY_MAGIC: u32 = 0xfade_0c02;
pub const REQUIREMENTS_MAGIC: u32 = 0xfade_0c01;
pub const ENTITLEMENTS_MAGIC: u32 = 0xfade_7171;
pub const DER_ENTITLEMENTS_MAGIC: u32 = 0xfade_7172;
pub const BLOBWRAPPER_MAGIC: u32 = 0xfade_0b01;

pub const MAX_BLOBS: u32 = 256;
pub const MAX_LISTED_ENTRIES: usize = 4096;
pub const MAX_LISTED_STRINGS: usize = 256;
pub const MAX_IDENT: usize = 4096;
pub const MAX_DER_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigError {
    BadMagic,
    Truncated,
    TooManyBlobs,
    BadIndex,
}

impl SigError {
    pub const fn code(self) -> u64 {
        match self {
            Self::BadMagic => 1,
            Self::Truncated => 2,
            Self::TooManyBlobs => 3,
            Self::BadIndex => 4,
        }
    }
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn str_handle(file_off: u64, raw: &[u8]) -> Handle {
    Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(file_off), raw)
}

// ------------------------------------------------------------ closed tables

/// Exact key → closed name. Covers common sandbox, hardened-runtime,
/// developer, private, and `Info.plist` keys.
const KNOWN_KEYS: &[(&str, &str)] = &[
    ("com.apple.security.app-sandbox", "app_sandbox"),
    (
        "com.apple.security.get-task-allow",
        "security_get_task_allow",
    ),
    ("get-task-allow", "get_task_allow"),
    ("com.apple.security.cs.allow-jit", "cs_allow_jit"),
    (
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "cs_allow_unsigned_executable_memory",
    ),
    (
        "com.apple.security.cs.disable-library-validation",
        "cs_disable_library_validation",
    ),
    (
        "com.apple.security.cs.disable-executable-page-protection",
        "cs_disable_executable_page_protection",
    ),
    (
        "com.apple.security.cs.allow-dyld-environment-variables",
        "cs_allow_dyld_environment_variables",
    ),
    ("com.apple.security.cs.debugger", "cs_debugger"),
    ("com.apple.security.network.client", "network_client"),
    ("com.apple.security.network.server", "network_server"),
    (
        "com.apple.security.files.user-selected.read-only",
        "files_user_selected_read_only",
    ),
    (
        "com.apple.security.files.user-selected.read-write",
        "files_user_selected_read_write",
    ),
    (
        "com.apple.security.files.downloads.read-write",
        "files_downloads_read_write",
    ),
    ("com.apple.security.files.all", "files_all"),
    ("com.apple.security.device.camera", "device_camera"),
    (
        "com.apple.security.device.audio-input",
        "device_audio_input",
    ),
    ("com.apple.security.device.microphone", "device_microphone"),
    ("com.apple.security.device.usb", "device_usb"),
    ("com.apple.security.device.bluetooth", "device_bluetooth"),
    (
        "com.apple.security.personal-information.location",
        "personal_information_location",
    ),
    (
        "com.apple.security.personal-information.addressbook",
        "personal_information_addressbook",
    ),
    (
        "com.apple.security.personal-information.calendars",
        "personal_information_calendars",
    ),
    (
        "com.apple.security.personal-information.photos-library",
        "personal_information_photos_library",
    ),
    (
        "com.apple.security.automation.apple-events",
        "automation_apple_events",
    ),
    (
        "com.apple.security.application-groups",
        "application_groups",
    ),
    ("com.apple.security.virtualization", "virtualization"),
    ("com.apple.security.hypervisor", "hypervisor"),
    ("com.apple.security.inherit", "inherit"),
    ("application-identifier", "application_identifier"),
    (
        "com.apple.application-identifier",
        "com_apple_application_identifier",
    ),
    (
        "com.apple.developer.team-identifier",
        "developer_team_identifier",
    ),
    ("keychain-access-groups", "keychain_access_groups"),
    ("aps-environment", "aps_environment"),
    (
        "com.apple.developer.aps-environment",
        "developer_aps_environment",
    ),
    (
        "com.apple.developer.associated-domains",
        "developer_associated_domains",
    ),
    (
        "com.apple.developer.icloud-container-identifiers",
        "developer_icloud_container_identifiers",
    ),
    (
        "com.apple.developer.icloud-services",
        "developer_icloud_services",
    ),
    (
        "com.apple.developer.ubiquity-kvstore-identifier",
        "developer_ubiquity_kvstore_identifier",
    ),
    (
        "com.apple.developer.networking.networkextension",
        "developer_networking_networkextension",
    ),
    (
        "com.apple.developer.networking.vpn.api",
        "developer_networking_vpn_api",
    ),
    ("com.apple.developer.healthkit", "developer_healthkit"),
    ("com.apple.developer.homekit", "developer_homekit"),
    (
        "com.apple.developer.in-app-payments",
        "developer_in_app_payments",
    ),
    ("com.apple.developer.applesignin", "developer_applesignin"),
    (
        "com.apple.developer.default-data-protection",
        "developer_default_data_protection",
    ),
    (
        "com.apple.developer.kernel.increased-memory-limit",
        "developer_kernel_increased_memory_limit",
    ),
    (
        "com.apple.developer.endpoint-security.client",
        "developer_endpoint_security_client",
    ),
    (
        "com.apple.developer.system-extension.install",
        "developer_system_extension_install",
    ),
    ("com.apple.developer.driverkit", "developer_driverkit"),
    ("beta-reports-active", "beta_reports_active"),
    (
        "com.apple.private.security.no-sandbox",
        "private_security_no_sandbox",
    ),
    (
        "com.apple.private.skip-library-validation",
        "private_skip_library_validation",
    ),
    (
        "com.apple.private.security.container-required",
        "private_security_container_required",
    ),
    ("com.apple.rootless.install", "rootless_install"),
    (
        "com.apple.rootless.install.heritable",
        "rootless_install_heritable",
    ),
    ("com.apple.system-task-ports", "system_task_ports"),
    ("task_for_pid-allow", "task_for_pid_allow"),
    ("platform-application", "platform_application"),
    ("run-unsigned-code", "run_unsigned_code"),
    ("dynamic-codesigning", "dynamic_codesigning"),
    ("CFBundleIdentifier", "bundle_identifier"),
    ("CFBundleExecutable", "bundle_executable"),
    ("CFBundleName", "bundle_name"),
    ("CFBundleDisplayName", "bundle_display_name"),
    ("CFBundleShortVersionString", "bundle_short_version_string"),
    ("CFBundleVersion", "bundle_version"),
    ("CFBundlePackageType", "bundle_package_type"),
    (
        "CFBundleInfoDictionaryVersion",
        "bundle_info_dictionary_version",
    ),
    ("CFBundleDevelopmentRegion", "bundle_development_region"),
    ("CFBundleSupportedPlatforms", "bundle_supported_platforms"),
    ("CFBundleURLTypes", "bundle_url_types"),
    ("MinimumOSVersion", "minimum_os_version"),
    ("LSMinimumSystemVersion", "ls_minimum_system_version"),
    (
        "LSApplicationQueriesSchemes",
        "ls_application_queries_schemes",
    ),
    ("NSPrincipalClass", "ns_principal_class"),
    ("NSAppTransportSecurity", "ns_app_transport_security"),
    ("UIBackgroundModes", "ui_background_modes"),
    (
        "UIRequiredDeviceCapabilities",
        "ui_required_device_capabilities",
    ),
    ("UIDeviceFamily", "ui_device_family"),
    ("DTPlatformName", "dt_platform_name"),
    ("DTSDKName", "dt_sdk_name"),
];

/// Closed name for an exactly matching key.
pub fn known_key(k: &[u8]) -> Option<&'static str> {
    KNOWN_KEYS
        .iter()
        .find(|(raw, _)| raw.as_bytes() == k)
        .map(|(_, n)| *n)
}

const CD_FLAGS: &[(u32, &str)] = &[
    (0x1, "valid"),
    (0x2, "adhoc"),
    (0x4, "get_task_allow"),
    (0x100, "hard"),
    (0x200, "kill"),
    (0x400, "check_expiration"),
    (0x800, "restrict"),
    (0x1000, "enforcement"),
    (0x2000, "require_lv"),
    (0x10000, "runtime"),
    (0x20000, "linker_signed"),
];

const fn hash_type_name(t: u8) -> &'static str {
    match t {
        0 => "none",
        1 => "sha1",
        2 => "sha256",
        3 => "sha256_truncated",
        4 => "sha384",
        _ => "unknown",
    }
}

const fn slot_name(slot: u32) -> &'static str {
    match slot {
        0 => "code_directory",
        1 => "info",
        2 => "requirements",
        3 => "resource_dir",
        4 => "application",
        5 => "entitlements",
        6 => "rep_specific",
        7 => "der_entitlements",
        8 => "launch_constraint_self",
        9 => "launch_constraint_parent",
        10 => "launch_constraint_responsible",
        11 => "library_constraint",
        0x1000..=0x1004 => "alternate_code_directory",
        0x10000 => "signature",
        _ => "unknown",
    }
}

const fn magic_name(m: u32) -> &'static str {
    match m {
        CODEDIRECTORY_MAGIC => "code_directory",
        REQUIREMENTS_MAGIC => "requirements",
        ENTITLEMENTS_MAGIC => "entitlements",
        DER_ENTITLEMENTS_MAGIC => "der_entitlements",
        BLOBWRAPPER_MAGIC => "blob_wrapper",
        0xfade_8181 => "launch_constraint",
        _ => "unknown",
    }
}

// ------------------------------------------------------------ CodeDirectory

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeDirectory {
    pub slot: u32,
    pub version: u32,
    pub flags: u32,
    pub hash_type: u8,
    pub hash_size: u8,
    pub page_size_log2: u8,
    pub platform: u8,
    pub n_special_slots: u32,
    pub n_code_slots: u32,
    pub code_limit: u64,
    pub ident: Option<Handle>,
    pub team: Option<Handle>,
    pub exec_seg_flags: Option<u64>,
    /// SHA-256 of the whole CodeDirectory blob.
    pub sha256: [u8; 32],
}

fn cstr_handle(blob: &[u8], off: u32, file_off: u64) -> Option<Handle> {
    let off = off as usize;
    if off == 0 || off >= blob.len() {
        return None;
    }
    let rest = &blob[off..blob.len().min(off + MAX_IDENT)];
    let len = rest.iter().position(|&c| c == 0)?;
    Some(str_handle(file_off + off as u64, &rest[..len]))
}

fn code_directory(slot: u32, blob: &[u8], file_off: u64) -> Option<CodeDirectory> {
    let version = be32(blob, 8)?;
    let ident_off = be32(blob, 20)?;
    let team = if version >= 0x20200 {
        be32(blob, 48).and_then(|o| cstr_handle(blob, o, file_off))
    } else {
        None
    };
    let code_limit64 = if version >= 0x20300 {
        be64(blob, 56).filter(|&v| v != 0)
    } else {
        None
    };
    Some(CodeDirectory {
        slot,
        version,
        flags: be32(blob, 12)?,
        hash_type: *blob.get(37)?,
        hash_size: *blob.get(36)?,
        page_size_log2: *blob.get(39)?,
        platform: *blob.get(38)?,
        n_special_slots: be32(blob, 24)?,
        n_code_slots: be32(blob, 28)?,
        code_limit: code_limit64.unwrap_or(u64::from(be32(blob, 32)?)),
        ident: cstr_handle(blob, ident_off, file_off),
        team,
        exec_seg_flags: if version >= 0x20400 {
            be64(blob, 80)
        } else {
            None
        },
        sha256: sha256(blob),
    })
}

impl CodeDirectory {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("slot", slot_name(self.slot));
        j.field_u64("version", u64::from(self.version));
        j.field_u64("flags", u64::from(self.flags));
        j.key("flag_names");
        j.begin_arr();
        for (bit, name) in CD_FLAGS {
            if self.flags & bit != 0 {
                j.name(name);
            }
        }
        j.end_arr();
        j.field_name("hash_type", hash_type_name(self.hash_type));
        j.field_u64("hash_size", u64::from(self.hash_size));
        j.field_u64("page_size_log2", u64::from(self.page_size_log2));
        j.field_u64("platform", u64::from(self.platform));
        j.field_u64("special_slots", u64::from(self.n_special_slots));
        j.field_u64("code_slots", u64::from(self.n_code_slots));
        j.field_u64("code_limit", self.code_limit);
        j.field_handle("identifier", self.ident.as_ref());
        j.field_handle("team_id", self.team.as_ref());
        j.key("exec_seg_flags");
        match self.exec_seg_flags {
            Some(f) => j.u64(f),
            None => j.null(),
        }
        j.field_digest("sha256", &self.sha256);
        j.end_obj();
    }
}

// ------------------------------------------------------------ DER entitlements

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerError {
    Truncated,
    BadLength,
    TooDeep,
    Unexpected,
}

impl DerError {
    pub const fn code(self) -> u64 {
        match self {
            Self::Truncated => 11,
            Self::BadLength => 12,
            Self::TooDeep => 13,
            Self::Unexpected => 14,
        }
    }
}

/// One TLV: (tag, content start, content end).
fn tlv(b: &[u8], pos: usize, end: usize) -> Result<(u8, usize, usize), DerError> {
    if pos >= end {
        return Err(DerError::Truncated);
    }
    let tag = b[pos];
    if tag & 0x1f == 0x1f {
        return Err(DerError::Unexpected);
    }
    let l0 = *b
        .get(pos + 1)
        .filter(|_| pos + 1 < end)
        .ok_or(DerError::Truncated)?;
    let (len, hdr) = if l0 < 0x80 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err(DerError::BadLength);
        }
        let s = b
            .get(pos + 2..pos + 2 + n)
            .filter(|_| pos + 2 + n <= end)
            .ok_or(DerError::Truncated)?;
        (s.iter().fold(0usize, |a, &c| (a << 8) | c as usize), 2 + n)
    };
    let start = pos + hdr;
    let stop = start.checked_add(len).ok_or(DerError::BadLength)?;
    if stop > end {
        return Err(DerError::BadLength);
    }
    Ok((tag, start, stop))
}

fn der_value(
    b: &[u8],
    tag: u8,
    start: usize,
    stop: usize,
    depth: usize,
) -> Result<Value, DerError> {
    if depth > MAX_DER_DEPTH {
        return Err(DerError::TooDeep);
    }
    Ok(match tag {
        0x01 => Value::Bool(b[start..stop].iter().any(|&c| c != 0)),
        0x02 => {
            if stop - start > 16 {
                return Err(DerError::BadLength);
            }
            let neg = b.get(start).is_some_and(|c| c & 0x80 != 0);
            let init: i128 = if neg { -1 } else { 0 };
            Value::Int(
                b[start..stop]
                    .iter()
                    .fold(init, |a, &c| (a << 8) | i128::from(c)),
            )
        }
        0x0c | 0x13 | 0x16 => Value::Str(Span {
            off: start,
            len: stop - start,
            enc: Enc::Utf8,
        }),
        0x04 => Value::Data(Span {
            off: start,
            len: stop - start,
            enc: Enc::Utf8,
        }),
        0x30 => {
            let mut items = Vec::new();
            let mut p = start;
            while p < stop {
                let (t, s, e) = tlv(b, p, stop)?;
                items.push(der_value(b, t, s, e, depth + 1)?);
                p = e;
            }
            Value::Array(items)
        }
        // Dictionaries: [CONTEXT 16] (or a SET) of SEQUENCE { key, value }.
        0xb0 | 0x31 => {
            let mut items = Vec::new();
            let mut p = start;
            while p < stop {
                let (t, s, e) = tlv(b, p, stop)?;
                if t != 0x30 {
                    return Err(DerError::Unexpected);
                }
                let (kt, ks, ke) = tlv(b, s, e)?;
                if kt != 0x0c {
                    return Err(DerError::Unexpected);
                }
                let (vt, vs, ve) = tlv(b, ke, e)?;
                let key = Span {
                    off: ks,
                    len: ke - ks,
                    enc: Enc::Utf8,
                };
                items.push((key, der_value(b, vt, vs, ve, depth + 1)?));
                p = e;
            }
            Value::Dict(items)
        }
        _ => return Err(DerError::Unexpected),
    })
}

/// Parse a DER entitlements payload:
/// `[APPLICATION 16] { INTEGER version, [CONTEXT 16] dict }`.
pub fn parse_der(b: &[u8]) -> Result<Value, DerError> {
    let (t, s, e) = tlv(b, 0, b.len())?;
    if t != 0x70 {
        return Err(DerError::Unexpected);
    }
    let (vt, _, ve) = tlv(b, s, e)?;
    if vt != 0x02 {
        return Err(DerError::Unexpected);
    }
    let (dt, ds, de) = tlv(b, ve, e)?;
    if dt != 0xb0 {
        return Err(DerError::Unexpected);
    }
    der_value(b, dt, ds, de, 0)
}

// ------------------------------------------------------------ entries

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    Known(&'static str),
    Other(Handle),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntValue {
    Bool(bool),
    Int(i128),
    Str(Handle),
    Array { count: u64, strings: Vec<Handle> },
    Dict { count: u64 },
    Data { len: u64, sha256: [u8; 32] },
    Other(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: Key,
    pub value: EntValue,
}

/// Facts from a property list (XML, binary, or DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlistFacts {
    pub format: &'static str,
    pub sha256: [u8; 32],
    pub summary: plist_parse::Summary,
    pub top_level: &'static str,
    pub entries: Vec<Entry>,
    pub entry_count: u64,
    pub known_keys: u64,
}

fn span_handle(doc: &[u8], base: u64, s: Span) -> Handle {
    str_handle(base + s.off as u64, &plist_parse::decode(doc, s))
}

/// Describe a parsed plist. `base` is the file offset of `doc`.
pub fn facts(doc: &[u8], base: u64, format: &'static str, v: &Value) -> PlistFacts {
    let mut f = PlistFacts {
        format,
        sha256: sha256(doc),
        summary: plist_parse::summarize(v),
        top_level: v.kind(),
        entries: Vec::new(),
        entry_count: 0,
        known_keys: 0,
    };
    let Value::Dict(items) = v else { return f };
    f.entry_count = items.len() as u64;
    for (k, val) in items {
        let raw = plist_parse::decode(doc, *k);
        let key = match known_key(&raw) {
            Some(n) => {
                f.known_keys += 1;
                Key::Known(n)
            }
            None => Key::Other(str_handle(base + k.off as u64, &raw)),
        };
        if f.entries.len() >= MAX_LISTED_ENTRIES {
            continue;
        }
        let value = match val {
            Value::Bool(b) => EntValue::Bool(*b),
            Value::Int(i) => EntValue::Int(*i),
            Value::Str(s) => EntValue::Str(span_handle(doc, base, *s)),
            Value::Array(a) => EntValue::Array {
                count: a.len() as u64,
                strings: a
                    .iter()
                    .filter_map(|x| match x {
                        Value::Str(s) => Some(span_handle(doc, base, *s)),
                        _ => None,
                    })
                    .take(MAX_LISTED_STRINGS)
                    .collect(),
            },
            Value::Dict(d) => EntValue::Dict {
                count: d.len() as u64,
            },
            Value::Data(s) => EntValue::Data {
                len: s.len as u64,
                sha256: sha256(&doc[s.off..s.off + s.len]),
            },
            other => EntValue::Other(other.kind()),
        };
        f.entries.push(Entry { key, value });
    }
    f
}

/// Parse an XML or binary plist document into facts.
pub fn plist_facts(doc: &[u8], base: u64) -> Result<PlistFacts, PlistError> {
    let (fmt, v) = plist_parse::parse(doc)?;
    Ok(facts(doc, base, fmt.as_str(), &v))
}

impl PlistFacts {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("format", self.format);
        j.field_digest("sha256", &self.sha256);
        j.field_name("top_level", self.top_level);
        j.key("summary");
        self.summary.write_json(j);
        j.field_u64("entry_count", self.entry_count);
        j.field_u64("known_keys", self.known_keys);
        j.key("entries");
        j.begin_arr();
        for e in &self.entries {
            j.begin_obj();
            match &e.key {
                Key::Known(n) => j.field_name("key", n),
                Key::Other(h) => j.field_handle("key_handle", Some(h)),
            }
            match &e.value {
                EntValue::Bool(b) => {
                    j.field_name("type", "bool");
                    j.field_bool("value", *b);
                }
                EntValue::Int(i) => {
                    j.field_name("type", "integer");
                    j.key("value");
                    match i64::try_from(*i) {
                        Ok(v) => j.i64(v),
                        Err(_) => j.null(),
                    }
                }
                EntValue::Str(h) => {
                    j.field_name("type", "string");
                    j.field_handle("value", Some(h));
                }
                EntValue::Array { count, strings } => {
                    j.field_name("type", "array");
                    j.field_u64("count", *count);
                    j.key("strings");
                    j.begin_arr();
                    for h in strings {
                        j.handle(h);
                    }
                    j.end_arr();
                }
                EntValue::Dict { count } => {
                    j.field_name("type", "dict");
                    j.field_u64("count", *count);
                }
                EntValue::Data { len, sha256 } => {
                    j.field_name("type", "data");
                    j.field_u64("len", *len);
                    j.field_digest("sha256", sha256);
                }
                EntValue::Other(k) => j.field_name("type", k),
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
    }
}

// ------------------------------------------------------------ SuperBlob

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    pub slot: u32,
    pub magic: u32,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub len: u32,
    pub blobs: Vec<BlobRef>,
    pub code_directories: Vec<CodeDirectory>,
    pub entitlements: Option<Result<PlistFacts, u64>>,
    pub der_entitlements: Option<Result<PlistFacts, u64>>,
    pub cms_bytes: Option<u64>,
}

/// One standalone blob (magic + length), bounded by `b`.
fn blob_at(b: &[u8], off: usize) -> Result<(u32, &[u8]), SigError> {
    let magic = be32(b, off).ok_or(SigError::Truncated)?;
    let len = be32(b, off + 4).ok_or(SigError::Truncated)? as usize;
    if len < 8 {
        return Err(SigError::Truncated);
    }
    let blob = b
        .get(off..off.checked_add(len).ok_or(SigError::Truncated)?)
        .ok_or(SigError::Truncated)?;
    Ok((magic, blob))
}

/// XML entitlements blob (magic `0xfade7171`). `base` is its file offset.
pub fn xml_entitlements(blob: &[u8], base: u64) -> Result<PlistFacts, u64> {
    plist_facts(&blob[8..], base + 8).map_err(PlistError::code)
}

/// DER entitlements blob (magic `0xfade7172`). `base` is its file offset.
pub fn der_entitlements(blob: &[u8], base: u64) -> Result<PlistFacts, u64> {
    let doc = &blob[8..];
    let v = parse_der(doc).map_err(DerError::code)?;
    Ok(facts(doc, base + 8, "der", &v))
}

/// Parse a `CS_SuperBlob`. `base` is the file offset of `b`.
pub fn parse_superblob(b: &[u8], base: u64) -> Result<Signature, SigError> {
    if be32(b, 0) != Some(SUPERBLOB_MAGIC) {
        return Err(SigError::BadMagic);
    }
    let len = be32(b, 4).ok_or(SigError::Truncated)?;
    let count = be32(b, 8).ok_or(SigError::Truncated)?;
    if count > MAX_BLOBS {
        return Err(SigError::TooManyBlobs);
    }
    let sb = b.get(..len as usize).ok_or(SigError::Truncated)?;
    if 12 + count as usize * 8 > sb.len() {
        return Err(SigError::Truncated);
    }
    let mut sig = Signature {
        len,
        blobs: Vec::new(),
        code_directories: Vec::new(),
        entitlements: None,
        der_entitlements: None,
        cms_bytes: None,
    };
    for i in 0..count as usize {
        let slot = be32(sb, 12 + i * 8).ok_or(SigError::Truncated)?;
        let off = be32(sb, 16 + i * 8).ok_or(SigError::Truncated)? as usize;
        let (magic, blob) = blob_at(sb, off).map_err(|_| SigError::BadIndex)?;
        let at = base + off as u64;
        sig.blobs.push(BlobRef {
            slot,
            magic,
            len: blob.len() as u32,
        });
        match magic {
            CODEDIRECTORY_MAGIC => {
                if let Some(cd) = code_directory(slot, blob, at) {
                    sig.code_directories.push(cd);
                }
            }
            ENTITLEMENTS_MAGIC if sig.entitlements.is_none() => {
                sig.entitlements = Some(xml_entitlements(blob, at));
            }
            DER_ENTITLEMENTS_MAGIC if sig.der_entitlements.is_none() => {
                sig.der_entitlements = Some(der_entitlements(blob, at));
            }
            BLOBWRAPPER_MAGIC => sig.cms_bytes = Some(blob.len() as u64 - 8),
            _ => {}
        }
    }
    Ok(sig)
}

fn write_facts(
    j: &mut JsonOut,
    key: &'static str,
    err_key: &'static str,
    f: &Option<Result<PlistFacts, u64>>,
) {
    match f {
        Some(Ok(p)) => {
            j.key(key);
            p.write_json(j);
        }
        Some(Err(e)) => j.field_u64(err_key, *e),
        None => {}
    }
}

impl Signature {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("len", u64::from(self.len));
        j.key("blobs");
        j.begin_arr();
        for b in &self.blobs {
            j.begin_obj();
            j.field_name("slot", slot_name(b.slot));
            j.field_u64("slot_id", u64::from(b.slot));
            j.field_name("magic", magic_name(b.magic));
            j.field_u64("magic_id", u64::from(b.magic));
            j.field_u64("len", u64::from(b.len));
            j.end_obj();
        }
        j.end_arr();
        j.key("code_directories");
        j.begin_arr();
        for cd in &self.code_directories {
            cd.write_json(j);
        }
        j.end_arr();
        write_facts(j, "entitlements", "entitlements_error", &self.entitlements);
        write_facts(
            j,
            "der_entitlements",
            "der_entitlements_error",
            &self.der_entitlements,
        );
        j.key("cms_bytes");
        match self.cms_bytes {
            Some(n) => j.u64(n),
            None => j.null(),
        }
        j.end_obj();
    }
}

/// Fixture: a DER entitlements payload (after magic and length).
pub fn der_fixture(entries: &[(&[u8], &[u8])], bools: &[(&[u8], bool)]) -> Vec<u8> {
    fn tlv_enc(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if body.len() < 0x80 {
            o.push(body.len() as u8);
        } else {
            o.push(0x82);
            o.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        o.extend_from_slice(body);
        o
    }
    let mut dict = Vec::new();
    for (k, v) in entries {
        let mut pair = tlv_enc(0x0c, k);
        pair.extend(tlv_enc(0x0c, v));
        dict.extend(tlv_enc(0x30, &pair));
    }
    for (k, v) in bools {
        let mut pair = tlv_enc(0x0c, k);
        pair.extend(tlv_enc(0x01, &[if *v { 0xff } else { 0 }]));
        dict.extend(tlv_enc(0x30, &pair));
    }
    let mut body = tlv_enc(0x02, &[1]);
    body.extend(tlv_enc(0xb0, &dict));
    tlv_enc(0x70, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{code_directory as cd_fixture, superblob};

    const ENT_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.example.custom</key><string>secret-value</string>
<key>keychain-access-groups</key><array><string>TEAM.group</string></array>
</dict></plist>"#;

    #[test]
    fn parses_superblob_with_all_slots() {
        let cd = cd_fixture(b"com.example.ident", b"TEAMID1234");
        let der = der_fixture(
            &[(b"application-identifier", b"TEAM.app")],
            &[(b"get-task-allow", true)],
        );
        let sb = superblob(&[
            (0, CODEDIRECTORY_MAGIC, &cd),
            (2, REQUIREMENTS_MAGIC, &[0, 0, 0, 0]),
            (5, ENTITLEMENTS_MAGIC, ENT_XML),
            (7, DER_ENTITLEMENTS_MAGIC, &der),
            (0x10000, BLOBWRAPPER_MAGIC, &[1, 2, 3]),
        ]);
        let sig = parse_superblob(&sb, 0x4000).unwrap();
        assert_eq!(sig.blobs.len(), 5);
        let c = &sig.code_directories[0];
        assert_eq!(
            (c.version, c.flags, c.hash_type, c.page_size_log2),
            (0x20200, 0x20000, 2, 12)
        );
        let ident = c.ident.as_ref().unwrap();
        assert_eq!(*ident, str_handle(ident_loc(ident), b"com.example.ident"));
        assert!(c.team.is_some());
        let ent = sig.entitlements.as_ref().unwrap().as_ref().unwrap();
        assert_eq!((ent.entry_count, ent.known_keys), (3, 2));
        assert_eq!(ent.entries[0].key, Key::Known("app_sandbox"));
        assert_eq!(ent.entries[0].value, EntValue::Bool(true));
        assert!(matches!(ent.entries[1].key, Key::Other(_)));
        assert!(
            matches!(&ent.entries[2].value, EntValue::Array { count: 1, strings } if strings.len() == 1)
        );
        let der = sig.der_entitlements.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(der.format, "der");
        assert_eq!(der.entries[0].key, Key::Known("application_identifier"));
        assert_eq!(der.entries[1].value, EntValue::Bool(true));
        assert_eq!(sig.cms_bytes, Some(3));
        let mut j = JsonOut::new();
        sig.write_json(&mut j);
        let s = j.into_string();
        for raw in [
            "com.example",
            "TEAMID",
            "secret-value",
            "TEAM.group",
            "TEAM.app",
        ] {
            assert!(!s.contains(raw));
        }
        assert!(s.contains("\"app_sandbox\"") && s.contains("\"get_task_allow\""));
    }

    fn ident_loc(h: &Handle) -> u64 {
        match h.loc {
            HandleLoc::FileOff(o) => o,
            _ => panic!(),
        }
    }

    #[test]
    fn xml_and_der_handles_agree() {
        // The same string hashes to the same handle digest in both encodings.
        let xml = br#"<plist><dict><key>k</key><string>a&amp;b</string></dict></plist>"#;
        let f = plist_facts(xml, 0).unwrap();
        let der = der_fixture(&[(b"k", b"a&b")], &[]);
        let v = parse_der(&der).unwrap();
        let g = facts(&der, 0, "der", &v);
        let (EntValue::Str(a), EntValue::Str(b)) = (&f.entries[0].value, &g.entries[0].value)
        else {
            panic!()
        };
        assert_eq!(a.hash6, b.hash6);
    }

    #[test]
    fn rejects_malformed_signatures() {
        assert_eq!(
            parse_superblob(b"\0\0\0\0", 0).unwrap_err(),
            SigError::BadMagic
        );
        let mut sb = superblob(&[(0, CODEDIRECTORY_MAGIC, &cd_fixture(b"i", b"t"))]);
        sb[16..20].copy_from_slice(&0xffffu32.to_be_bytes());
        assert_eq!(parse_superblob(&sb, 0).unwrap_err(), SigError::BadIndex);
        let mut sb = superblob(&[]);
        sb[8..12].copy_from_slice(&100_000u32.to_be_bytes());
        assert_eq!(parse_superblob(&sb, 0).unwrap_err(), SigError::TooManyBlobs);
        let bad_ent = superblob(&[(5, ENTITLEMENTS_MAGIC, b"<plist><dict>")]);
        let sig = parse_superblob(&bad_ent, 0).unwrap();
        assert!(matches!(sig.entitlements, Some(Err(_))));
        assert_eq!(
            parse_der(&[0x70, 0x85, 0, 0, 0, 0, 0]).unwrap_err(),
            DerError::BadLength
        );
        assert_eq!(parse_der(&[0x70, 0x10]).unwrap_err(), DerError::BadLength);
        let mut deep = Vec::new();
        for _ in 0..100 {
            deep = [vec![0x30, deep.len() as u8], deep].concat();
            if deep.len() > 120 {
                break;
            }
        }
        assert!(der_value(&deep, 0x30, 2, deep.len(), MAX_DER_DEPTH).is_err());
    }
}
