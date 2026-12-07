#![forbid(unsafe_code)]

//! Clean-room Electron fuse wire reader (§8.3 component 4; see `PROVENANCE.md`).
//!
//! Electron embeds the 32-byte sentinel below, then a version byte, a fuse
//! count, and one state byte per fuse (`'0'` disabled, `'1'` enabled, `'r'`
//! removed). Only closed enum values leave this module.

use crate::out::JsonOut;

pub const SENTINEL: &[u8; 32] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
/// Upper bound on the fuse count accepted from the binary.
pub const MAX_FUSES: usize = 64;

/// Known fuse positions of wire version 1, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseId {
    RunAsNode,
    EnableCookieEncryption,
    EnableNodeOptionsEnvironmentVariable,
    EnableNodeCliInspectArguments,
    EnableEmbeddedAsarIntegrityValidation,
    OnlyLoadAppFromAsar,
    LoadBrowserProcessSpecificV8Snapshot,
    GrantFileProtocolExtraPrivileges,
    WasmTrapHandlers,
    Unknown,
}

impl FuseId {
    pub const fn from_index(i: usize) -> Self {
        match i {
            0 => Self::RunAsNode,
            1 => Self::EnableCookieEncryption,
            2 => Self::EnableNodeOptionsEnvironmentVariable,
            3 => Self::EnableNodeCliInspectArguments,
            4 => Self::EnableEmbeddedAsarIntegrityValidation,
            5 => Self::OnlyLoadAppFromAsar,
            6 => Self::LoadBrowserProcessSpecificV8Snapshot,
            7 => Self::GrantFileProtocolExtraPrivileges,
            8 => Self::WasmTrapHandlers,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunAsNode => "run_as_node",
            Self::EnableCookieEncryption => "enable_cookie_encryption",
            Self::EnableNodeOptionsEnvironmentVariable => "enable_node_options_env",
            Self::EnableNodeCliInspectArguments => "enable_node_cli_inspect",
            Self::EnableEmbeddedAsarIntegrityValidation => "enable_asar_integrity_validation",
            Self::OnlyLoadAppFromAsar => "only_load_app_from_asar",
            Self::LoadBrowserProcessSpecificV8Snapshot => "browser_process_v8_snapshot",
            Self::GrantFileProtocolExtraPrivileges => "grant_file_protocol_privileges",
            Self::WasmTrapHandlers => "wasm_trap_handlers",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuseState {
    Disabled,
    Enabled,
    Removed,
    Invalid,
}

impl FuseState {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            b'0' => Self::Disabled,
            b'1' => Self::Enabled,
            b'r' => Self::Removed,
            _ => Self::Invalid,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
            Self::Removed => "removed",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseWire {
    pub offset: u64,
    pub version: u8,
    pub fuses: Vec<(FuseId, FuseState)>,
    /// The declared count ran past the end of the file or above [`MAX_FUSES`].
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fuses {
    /// Every sentinel occurrence; the first decodable one is in `wire`.
    pub sentinels: u32,
    pub wire: Option<FuseWire>,
}

/// Find all non-overlapping occurrences of `needle` (bounded by `limit`).
pub fn find_all(hay: &[u8], needle: &[u8], limit: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() && out.len() < limit {
        match hay[i..=hay.len() - needle.len()]
            .iter()
            .position(|&b| b == first)
        {
            Some(p) => {
                let at = i + p;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                    i = at + needle.len();
                } else {
                    i = at + 1;
                }
            }
            None => break,
        }
    }
    out
}

pub fn scan(file: &[u8]) -> Fuses {
    let hits = find_all(file, SENTINEL, 16);
    let mut f = Fuses {
        sentinels: hits.len() as u32,
        wire: None,
    };
    for at in hits {
        let base = at + SENTINEL.len();
        let (Some(&version), Some(&count)) = (file.get(base), file.get(base + 1)) else {
            continue;
        };
        let avail = file.len().saturating_sub(base + 2);
        let n = (count as usize).min(MAX_FUSES).min(avail);
        let fuses = file[base + 2..base + 2 + n]
            .iter()
            .enumerate()
            .map(|(i, &b)| (FuseId::from_index(i), FuseState::from_byte(b)))
            .collect();
        f.wire = Some(FuseWire {
            offset: at as u64,
            version,
            fuses,
            truncated: n < count as usize,
        });
        break;
    }
    f
}

impl Fuses {
    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_u64("sentinels", u64::from(self.sentinels));
        if let Some(w) = &self.wire {
            j.field_u64("offset", w.offset);
            j.field_u64("version", u64::from(w.version));
            j.field_bool("truncated", w.truncated);
            j.key("fuses");
            j.begin_arr();
            for (i, (id, st)) in w.fuses.iter().enumerate() {
                j.begin_obj();
                j.field_u64("index", i as u64);
                j.field_name("fuse", id.as_str());
                j.field_name("state", st.as_str());
                j.end_obj();
            }
            j.end_arr();
        }
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_fuse_wire() {
        let mut f = b"\x7fELF padding ".to_vec();
        f.extend_from_slice(SENTINEL);
        f.extend_from_slice(&[1, 9]);
        f.extend_from_slice(b"10r1011x0");
        f.extend_from_slice(b"tail");
        let s = scan(&f);
        assert_eq!(s.sentinels, 1);
        let w = s.wire.unwrap();
        assert_eq!(w.version, 1);
        assert_eq!(w.fuses.len(), 9);
        assert_eq!(w.fuses[0], (FuseId::RunAsNode, FuseState::Enabled));
        assert_eq!(w.fuses[1].1, FuseState::Disabled);
        assert_eq!(w.fuses[2].1, FuseState::Removed);
        assert_eq!(w.fuses[7].1, FuseState::Invalid);
        assert_eq!(w.fuses[8].0, FuseId::WasmTrapHandlers);
        assert!(!w.truncated);
    }

    #[test]
    fn truncated_wire_is_bounded() {
        let mut f = SENTINEL.to_vec();
        f.extend_from_slice(&[1, 200, b'1']);
        let w = scan(&f).wire.unwrap();
        assert_eq!(w.fuses.len(), 1);
        assert!(w.truncated);
        assert_eq!(scan(b"no sentinel").sentinels, 0);
    }
}
