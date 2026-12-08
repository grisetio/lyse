#![forbid(unsafe_code)]

//! Mobile Zone 3 dynamic tracing backends (`docs/ARCHITECTURE.md` §5.4, §5.7, INV-3-1).
//!
//! | Target | Backends |
//! |---|---|
//! | iOS IPA / Mach-O (`aarch64`) | [`VphoneZone3`] (Apple Silicon VM via `vphone-cli` + `vphoned` + APFS snapshot revert + `pf` isolation), [`IosDeviceZone3`] (operator-provisioned physical device over `iproxy`) |
//! | Android APK / ELF | [`AndroidEmulatorZone3`] (`Cuttlefish` or `Avd` with `-no-snapshot-save` and DNS pinned to `127.0.0.1`), [`AndroidDeviceZone3`] (operator-provisioned physical device over `adb`) |
//!
//! **Security invariants:**
//! - **INV-3-1:** Every backend mints [`Zone3Evidence::new()`] (`evidence_zone = 3`,
//!   `max_tier = Evidenced` only).
//! - **INV-RED-5:** Closed errors only; backend tool stdout/stderr/paths are never returned.
//! - **No DRM circumvention:** [`IosDeviceZone3`] is strictly an operator-provisioned
//!   `lldb-dap` port-forwarding adapter over `iproxy` for unencrypted or developer-signed
//!   iOS apps. It never implements FairPlay decryption or DRM stripping.
//! - **No shell execution:** Every tool is invoked directly via [`Command::new`] with
//!   strictly allow-listed identifiers and closed stdio.

use core::fmt;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(test)]
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use lyse_proto::id::Sha256;
use lyse_proto::wire::TraceBackendKind;

use crate::zone3::{
    DapEndpoint, DetonationSpec, DetonationVm, GuestArch, LumeConfig, RevertStep, TOOL_TIMEOUT,
    Zone3Backend, Zone3Error, Zone3Evidence, Zone3Proof, Zone3Refusal, Zone3Target, create_run_dir,
    find_tool, run_tool, run_tool_stdout, spawn_retry, stage_sample, validate_config_path,
    verify_pf_anchor_post_launch, verify_pf_anchor_pre_launch,
};

/// Default timeout for a `vphoned` JSON-RPC request over Unix socket.
pub const DEFAULT_VPHONED_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Default deadline waiting for `vphoned` Unix socket to accept connections after VM start.
pub const DEFAULT_VPHONED_READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default deadline waiting for an Android app process PID after `am start -D`.
pub const DEFAULT_ANDROID_PIDOF_TIMEOUT: Duration = Duration::from_secs(15);
/// Deadline for connecting to a forwarded JDWP socket and completing JDWP resume.
const JDWP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum response bytes read from `vphoned` JSON-RPC before failing closed.
const MAX_VPHONED_RPC_RESPONSE_BYTES: u64 = 64 * 1024;
/// Maximum allowed size of a macOS Seatbelt profile file (64 KiB).
const MAX_SEATBELT_PROFILE_BYTES: u64 = 64 * 1024;
/// Default macOS Seatbelt launcher binary.
const DEFAULT_SANDBOX_EXEC_BINARY: &str = "/usr/bin/sandbox-exec";

// ===========================================================================
// Strict identifier validation (command injection / argument smuggling guards)
// ===========================================================================

/// Validate an APFS snapshot name (`[A-Za-z0-9._:-]`, 1..=128, no leading `-`, no `..`).
pub fn valid_apfs_snapshot(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Validate an iOS device UDID (`[0-9A-Fa-f-]`, len 24..=45, no leading/trailing `-`).
pub fn valid_ios_udid(s: &str) -> bool {
    (24..=45).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && s.bytes().any(|b| b.is_ascii_hexdigit())
}

/// Validate an Android AVD name (`[A-Za-z0-9._-]`, 1..=64, no leading `-`, no `..`).
pub fn valid_avd_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate an Android emulator snapshot name (`[A-Za-z0-9._-]`, 1..=64, no leading `-`, no `..`).
pub fn valid_snapshot_name(s: &str) -> bool {
    valid_avd_name(s)
}

/// Validate an `adb` device serial (`[A-Za-z0-9._:-]`, 1..=64, no leading `-`, no `..`).
pub fn valid_adb_serial(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Validate an Android package name (`[A-Za-z][A-Za-z0-9_.]*`, 1..=128, no `..`, no trailing `.`).
pub fn valid_android_package_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && !s.contains("..")
        && !s.ends_with('.')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}

/// Validate a Linux network namespace name (`[A-Za-z0-9._-]`, 1..=64, no leading `-` or `.`, no `..`).
pub fn valid_netns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate an installed iOS guest Mach-O executable path returned by `vphone-cli install`
/// or `deploy_binary --install`.
///
/// Requires an absolute path of length `2..=512`, not ending with `'/'`, with no `'\0'`,
/// whitespace, control characters, quotes/backslashes, or `".."` path segments.
pub fn valid_ios_guest_executable_path(s: &str) -> bool {
    (2..=512).contains(&s.len())
        && s.starts_with('/')
        && !s.ends_with('/')
        && !s
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
        && !s.split('/').any(|seg| seg == "..")
}

/// Parse and validate the first non-empty trimmed stdout line as an installed iOS guest executable path.
fn parse_installed_ios_executable(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    valid_ios_guest_executable_path(line).then(|| line.to_string())
}

/// Release an Android process waiting for a JDWP debugger (`am start -D`) by completing
/// the JDWP handshake, sending `VirtualMachine.Resume`, and sending `VirtualMachine.Dispose`.
pub fn jdwp_resume_stream<S: Read + Write>(stream: &mut S) -> io::Result<()> {
    const HANDSHAKE: &[u8; 14] = b"JDWP-Handshake";
    const CMD_VM_RESUME: [u8; 11] = [0, 0, 0, 11, 0, 0, 0, 1, 0x00, 1, 9];
    const CMD_VM_DISPOSE: [u8; 11] = [0, 0, 0, 11, 0, 0, 0, 2, 0x00, 1, 6];
    const MAX_JDWP_REPLY_LEN: u32 = 4096;
    const MAX_JDWP_SKIP_PACKETS: usize = 64;

    stream.write_all(HANDSHAKE)?;
    stream.flush()?;
    let mut reply_hs = [0u8; 14];
    stream.read_exact(&mut reply_hs)?;
    if &reply_hs != HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid JDWP handshake",
        ));
    }

    for (cmd, expected_id) in [(CMD_VM_RESUME, 1u32), (CMD_VM_DISPOSE, 2u32)] {
        stream.write_all(&cmd)?;
        stream.flush()?;
        let mut matched = false;
        // S31: Skip VM-initiated command/event packets (flags == 0x00, e.g. VMStart or
        // DDM chunks) in a bounded loop until the matching reply packet arrives.
        for _ in 0..=MAX_JDWP_SKIP_PACKETS {
            let mut hdr = [0u8; 11];
            stream.read_exact(&mut hdr)?;
            let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let flags = hdr[8];
            let error_code = u16::from_be_bytes([hdr[9], hdr[10]]);
            if !(11..=MAX_JDWP_REPLY_LEN).contains(&len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid JDWP packet length",
                ));
            }
            let body_len = (len - 11) as usize;
            if body_len > 0 {
                let mut body = vec![0u8; body_len];
                stream.read_exact(&mut body)?;
            }
            if flags == 0x00 {
                continue;
            }
            if flags != 0x80 || id != expected_id || error_code != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid JDWP reply header",
                ));
            }
            matched = true;
            break;
        }
        if !matched {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many unsolicited JDWP packets before reply",
            ));
        }
    }
    Ok(())
}

/// Parse an Android AVD console port from an `adb` serial (`"emulator-<N>"`).
///
/// Requires `N` to be an even port in `5554..=5682` (the standard Android AVD console
/// port range; ADB uses `N + 1`).
pub fn parse_avd_console_port(serial: &str) -> Option<u16> {
    let num_str = serial.strip_prefix("emulator-")?;
    if num_str.len() != 4 || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = num_str.parse::<u16>().ok()?;
    ((5554..=5682).contains(&port) && port.is_multiple_of(2)).then_some(port)
}

/// Parse `adb shell pm list packages` output into a set of package names.
pub fn parse_pm_list_packages(stdout: &str) -> BTreeSet<String> {
    let mut pkgs = BTreeSet::new();
    for raw in stdout.lines() {
        if let Some(rest) = raw.trim().strip_prefix("package:") {
            let pkg = rest.trim();
            if !pkg.is_empty() {
                pkgs.insert(pkg.to_string());
            }
        }
    }
    pkgs
}

/// Parse and strictly validate the main activity component printed by
/// `adb shell cmd package resolve-activity --brief <pkg>`.
///
/// Takes the last non-empty line and requires `<pkg>/<activity>` using only
/// `[A-Za-z0-9_./$]` (no leading `-`, no `..`, len <= 256).
pub fn parse_resolved_activity(stdout: &str, pkg: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    let prefix = format!("{pkg}/");
    let valid = line.starts_with(&prefix)
        && line.len() > prefix.len()
        && line.len() <= 256
        && !line.starts_with('-')
        && !line.contains("..")
        && line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'$'));
    valid.then(|| line.to_string())
}

/// Parse a non-zero PID from `adb shell pidof -s <pkg>`.
fn parse_pidof_output(stdout: &str) -> Option<u32> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u32>().ok().filter(|&p| p > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SeatbeltSexp {
    Atom(String),
    Str(String),
    List(Vec<SeatbeltSexp>),
}

/// Parse a Seatbelt Scheme-like profile into top-level S-expressions, stripping
/// `;...` line comments outside double-quoted strings. Fails closed on syntax errors,
/// unbalanced parentheses, or excessive nesting.
fn parse_seatbelt_sexps(profile: &str) -> Option<Vec<SeatbeltSexp>> {
    const MAX_DEPTH: usize = 32;
    let bytes = profile.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Vec<SeatbeltSexp>> = vec![Vec::new()];

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b';' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            if stack.len() > MAX_DEPTH {
                return None;
            }
            stack.push(Vec::new());
            i += 1;
            continue;
        }
        if b == b')' {
            if stack.len() <= 1 {
                return None;
            }
            let list = stack.pop()?;
            stack.last_mut()?.push(SeatbeltSexp::List(list));
            i += 1;
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return None;
                    }
                    s.push(bytes[i] as char);
                    i += 1;
                } else if c == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = profile[i..].chars().next()?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return None;
            }
            stack.last_mut()?.push(SeatbeltSexp::Str(s));
            continue;
        }
        // Atom token
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'(' | b')' | b'"' | b';')
        {
            i += 1;
        }
        let atom = &profile[start..i];
        stack.last_mut()?.push(SeatbeltSexp::Atom(atom.to_string()));
    }

    if stack.len() != 1 {
        return None;
    }
    let forms = stack.pop()?;
    (!forms.is_empty()).then_some(forms)
}

fn is_seatbelt_with_modifier(sexp: &SeatbeltSexp) -> bool {
    matches!(
        sexp,
        SeatbeltSexp::List(items) if matches!(items.first(), Some(SeatbeltSexp::Atom(k)) if k == "with")
    )
}

fn seatbelt_nested_has_forbidden_form(sexp: &SeatbeltSexp) -> bool {
    let SeatbeltSexp::List(items) = sexp else {
        return false;
    };
    if let Some(SeatbeltSexp::Atom(head)) = items.first()
        && matches!(
            head.as_str(),
            "allow"
                | "deny"
                | "define"
                | "define-macro"
                | "import"
                | "load"
                | "let"
                | "let*"
                | "letrec"
                | "lambda"
                | "eval"
                | "apply"
                | "begin"
                | "if"
                | "when"
                | "unless"
                | "cond"
                | "set!"
        )
    {
        return true;
    }
    items[1..].iter().any(seatbelt_nested_has_forbidden_form)
}

/// Pure validator verifying a macOS Seatbelt profile blocks all outbound network egress.
///
/// Strips `;...` line comments, parses S-expressions, and requires:
/// - Every top-level form is an S-expression list starting with `version`, `deny`,
///   `allow`, or `debug` (rejecting `define`, `define-macro`, `import`, `load`, `let`,
///   `lambda`, or any other Scheme form).
/// - An unconditional top-level `(deny default)`, `(deny network*)`, or `(deny network-outbound)`.
/// - Zero `(allow ...)` rules whose operation is `default`, `*`, `network`, `network*`, or
///   `network-outbound` (even with `(local ...)` filters, so SLIRP cannot hit host loopback
///   `10.0.2.2` or host ADB port `5037`). Only `(allow network-bind ...)` and
///   `(allow network-inbound ...)` are permitted for network.
pub fn seatbelt_profile_denies_remote_egress(profile: &str) -> bool {
    let Some(forms) = parse_seatbelt_sexps(profile) else {
        return false;
    };
    let mut has_egress_deny = false;
    for form in &forms {
        let SeatbeltSexp::List(items) = form else {
            return false;
        };
        let Some(SeatbeltSexp::Atom(head)) = items.first() else {
            return false;
        };
        if !matches!(head.as_str(), "version" | "deny" | "allow" | "debug") {
            return false;
        }
        if items[1..].iter().any(seatbelt_nested_has_forbidden_form) {
            return false;
        }
        match head.as_str() {
            "allow" => {
                for item in &items[1..] {
                    if is_seatbelt_with_modifier(item) {
                        continue;
                    }
                    if let SeatbeltSexp::Atom(op) = item
                        && (matches!(
                            op.as_str(),
                            "default" | "*" | "network" | "network*" | "network-outbound"
                        ) || (op.starts_with("network")
                            && !matches!(op.as_str(), "network-bind" | "network-inbound")))
                    {
                        return false;
                    }
                }
            }
            "deny" => {
                let mut has_filter = false;
                let mut denies_egress = false;
                for item in &items[1..] {
                    if is_seatbelt_with_modifier(item) {
                        continue;
                    }
                    match item {
                        SeatbeltSexp::Atom(op)
                            if matches!(
                                op.as_str(),
                                "default" | "network*" | "network-outbound"
                            ) =>
                        {
                            denies_egress = true;
                        }
                        SeatbeltSexp::Atom(_) => {}
                        SeatbeltSexp::List(_) | SeatbeltSexp::Str(_) => {
                            has_filter = true;
                        }
                    }
                }
                if denies_egress && !has_filter {
                    has_egress_deny = true;
                }
            }
            _ => {}
        }
    }
    has_egress_deny
}

/// Returns `true` ONLY when `ip -o link show` lists at least one loopback interface (`lo`)
/// and ZERO non-loopback interfaces.
pub fn linux_netns_links_loopback_only(link_stdout: &str) -> bool {
    let mut saw_lo = false;
    for raw in link_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let _idx = tokens.next();
        let Some(iface) = tokens.next() else {
            return false;
        };
        if iface == "lo:" || iface.starts_with("lo@") {
            saw_lo = true;
        } else {
            return false;
        }
    }
    saw_lo
}

/// Returns `true` ONLY when every non-empty route line from `ip -o route show` /
/// `ip -6 -o route show` is strictly loopback (`dev lo`) — zero `default` routes,
/// zero `via` gateway routes, and zero non-loopback interfaces.
pub fn linux_netns_routes_isolated(route_stdout: &str) -> bool {
    for raw in route_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens
            .iter()
            .any(|t| matches!(*t, "default" | "0.0.0.0/0" | "::/0" | "via"))
        {
            return false;
        }
        let mut saw_dev = false;
        for (i, tok) in tokens.iter().enumerate() {
            if *tok == "dev" {
                saw_dev = true;
                if tokens.get(i + 1).copied() != Some("lo") {
                    return false;
                }
            }
        }
        if !saw_dev {
            return false;
        }
    }
    true
}

fn find_ip_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if !validate_safe_config_path(p) {
            return None;
        }
        return find_executable_tool(Some(p), "");
    }
    find_executable_tool(None, "ip")
        .or_else(|| find_executable_tool(Some(Path::new("/usr/sbin/ip")), "ip"))
        .or_else(|| find_executable_tool(Some(Path::new("/sbin/ip")), "ip"))
}

/// Verify that Linux network namespace `netns` exists, has ONLY the loopback interface
/// (`ip -o link show`), and has strictly loopback-only IPv4 and IPv6 routing tables
/// (`ip -o route show` and `ip -6 -o route show`).
pub(crate) fn verify_linux_netns_isolated(ip_bin: &Path, netns: &str) -> bool {
    if !valid_netns_name(netns) {
        return false;
    }
    let mut link_cmd = Command::new(ip_bin);
    link_cmd
        .arg("netns")
        .arg("exec")
        .arg(netns)
        .arg(ip_bin)
        .args(["-o", "link", "show"]);
    match run_tool_stdout(link_cmd, TOOL_TIMEOUT) {
        Ok(Some(out)) if linux_netns_links_loopback_only(&out) => {}
        _ => return false,
    }
    for route_args in [
        &["-o", "route", "show"][..],
        &["-6", "-o", "route", "show"][..],
    ] {
        let mut cmd = Command::new(ip_bin);
        cmd.arg("netns")
            .arg("exec")
            .arg(netns)
            .arg(ip_bin)
            .args(route_args);
        match run_tool_stdout(cmd, TOOL_TIMEOUT) {
            Ok(Some(out)) if linux_netns_routes_isolated(&out) => {}
            _ => return false,
        }
    }
    true
}

/// Reject relative paths, quotes/backslashes/control chars, and `..` traversal components.
fn validate_safe_config_path(p: &Path) -> bool {
    validate_config_path(p) && !p.components().any(|c| matches!(c, Component::ParentDir))
}

/// Locate an executable tool binary (file exists and has at least one execute bit set).
fn find_executable_tool(explicit: Option<&Path>, name: &str) -> Option<PathBuf> {
    let p = find_tool(explicit, name)?;
    let meta = fs::metadata(&p).ok()?;
    let mode = meta.permissions().mode();
    (meta.is_file() && (mode & 0o111) != 0).then_some(p)
}

fn run_checked_tool(cmd: Command, fail_code: u16) -> Result<(), Zone3Error> {
    match run_tool(cmd, TOOL_TIMEOUT)? {
        true => Ok(()),
        false => Err(Zone3Error::ToolFailed(fail_code)),
    }
}

fn loopback_tcp(port: u16) -> DapEndpoint {
    DapEndpoint::Tcp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
}

// ===========================================================================
// VphoneZone3 (Apple Silicon iOS VM via vphone-cli + vphoned + APFS revert)
// ===========================================================================

/// Configuration for [`VphoneZone3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VphoneConfig {
    /// Explicit path to `vphone-cli` (falls back to `PATH`).
    pub binary: Option<PathBuf>,
    /// Absolute path to the provisioned VM bundle directory.
    pub vm_dir: PathBuf,
    /// Optional absolute path to the `vphoned` Unix socket. When configured, `launch()`
    /// waits with a bounded deadline for the socket to accept connections and fails closed
    /// on timeout instead of skipping.
    pub vphoned_sock: Option<PathBuf>,
    /// Clean APFS snapshot name reverted after every run.
    pub apfs_snapshot: String,
    /// Address where the guest `lldb-dap` is reachable.
    pub dap_addr: SocketAddr,
    /// Required macOS `pf` anchor name verified pre- and post-launch (same rules as [`LumeConfig`]).
    pub pf_anchor: Option<String>,
    /// Per-run staging directory root.
    pub run_root: PathBuf,
    /// Timeout for bounded `vphoned` JSON-RPC calls.
    pub rpc_timeout: Duration,
    /// Bounded deadline waiting for `vphoned_sock` to become connectable after VM start.
    pub vphoned_ready_timeout: Duration,
}

impl VphoneConfig {
    pub fn new(
        vm_dir: PathBuf,
        apfs_snapshot: impl Into<String>,
        dap_addr: SocketAddr,
        run_root: PathBuf,
    ) -> Self {
        Self {
            binary: None,
            vm_dir,
            vphoned_sock: None,
            apfs_snapshot: apfs_snapshot.into(),
            dap_addr,
            pf_anchor: None,
            run_root,
            rpc_timeout: DEFAULT_VPHONED_RPC_TIMEOUT,
            vphoned_ready_timeout: DEFAULT_VPHONED_READY_TIMEOUT,
        }
    }

    pub fn with_pf_anchor(mut self, anchor: impl Into<String>) -> Self {
        self.pf_anchor = Some(anchor.into());
        self
    }

    pub fn with_vphoned_sock(mut self, sock: PathBuf) -> Self {
        self.vphoned_sock = Some(sock);
        self
    }

    pub fn with_vphoned_ready_timeout(mut self, timeout: Duration) -> Self {
        self.vphoned_ready_timeout = timeout;
        self
    }

    pub fn with_binary(mut self, binary: PathBuf) -> Self {
        self.binary = Some(binary);
        self
    }
}

fn send_vphoned_install_rpc_on_stream(
    mut stream: UnixStream,
    sample_path: &Path,
    run_id: &str,
    timeout: Duration,
) -> Result<(), Zone3Error> {
    if !validate_safe_config_path(sample_path)
        || !(8..=32).contains(&run_id.len())
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Zone3Error::InvalidSpec);
    }
    let sample_str = sample_path.to_str().ok_or(Zone3Error::InvalidSpec)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"app.install\",\"params\":{{\"path\":\"{sample_str}\",\"run_id\":\"{run_id}\"}}}}\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut resp = Vec::new();
    let mut limited = stream.take(MAX_VPHONED_RPC_RESPONSE_BYTES);
    let mut byte = [0u8; 1];
    while limited.read(&mut byte)? == 1 {
        if byte[0] == b'\n' {
            break;
        }
        resp.push(byte[0]);
    }
    let text = core::str::from_utf8(&resp).map_err(|_| Zone3Error::ToolFailed(10))?;
    let ok_true = text.contains("\"ok\":true") || text.contains("\"ok\": true");
    if text.contains("\"result\"") && ok_true && !text.contains("\"error\"") {
        Ok(())
    } else {
        Err(Zone3Error::ToolFailed(11))
    }
}

/// Send a bounded newline-delimited JSON-RPC 2.0 `app.install` request to `vphoned`.
///
/// Fails closed on I/O error, oversized/non-UTF-8 reply, or JSON-RPC error without
/// leaking response content (INV-RED-5).
pub fn send_vphoned_install_rpc(
    sock: &Path,
    sample_path: &Path,
    run_id: &str,
    timeout: Duration,
) -> Result<(), Zone3Error> {
    let stream = UnixStream::connect(sock)?;
    send_vphoned_install_rpc_on_stream(stream, sample_path, run_id, timeout)
}

fn wait_for_vphoned_socket(
    sock: &Path,
    timeout: Duration,
    vm: &mut DetonationVm,
) -> Result<UnixStream, Zone3Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(stream) = UnixStream::connect(sock) {
            return Ok(stream);
        }
        if vm.child_exited() || Instant::now() >= deadline {
            return Err(Zone3Error::ToolFailed(12));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
type PfCheckHook = Arc<dyn Fn(&str, SocketAddr) -> bool + Send + Sync>;

/// Apple Silicon iOS VM Zone 3 backend (`vphone-cli` + `vphoned` + APFS snapshot revert).
#[derive(Clone)]
pub struct VphoneZone3 {
    cfg: VphoneConfig,
    #[cfg(test)]
    platform_override: Option<bool>,
    #[cfg(test)]
    pf_pre_override: Option<PfCheckHook>,
    #[cfg(test)]
    pf_post_override: Option<PfCheckHook>,
}

impl fmt::Debug for VphoneZone3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VphoneZone3")
            .field("cfg", &self.cfg)
            .finish()
    }
}

impl VphoneZone3 {
    pub fn new(cfg: VphoneConfig) -> Self {
        Self {
            cfg,
            #[cfg(test)]
            platform_override: None,
            #[cfg(test)]
            pf_pre_override: None,
            #[cfg(test)]
            pf_post_override: None,
        }
    }

    pub fn config(&self) -> &VphoneConfig {
        &self.cfg
    }

    #[cfg(test)]
    pub(crate) fn with_platform_override(mut self, supported: bool) -> Self {
        self.platform_override = Some(supported);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_pf_pre_verifier<F>(mut self, f: F) -> Self
    where
        F: Fn(&str, SocketAddr) -> bool + Send + Sync + 'static,
    {
        self.pf_pre_override = Some(Arc::new(f));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_pf_post_verifier<F>(mut self, f: F) -> Self
    where
        F: Fn(&str, SocketAddr) -> bool + Send + Sync + 'static,
    {
        self.pf_post_override = Some(Arc::new(f));
        self
    }

    fn platform_supported(&self) -> bool {
        #[cfg(test)]
        if let Some(ok) = self.platform_override {
            return ok;
        }
        cfg!(all(target_os = "macos", target_arch = "aarch64"))
    }

    fn check_pf_pre(&self, anchor: &str) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.pf_pre_override {
            return f(anchor, self.cfg.dap_addr);
        }
        verify_pf_anchor_pre_launch(anchor, self.cfg.dap_addr)
    }

    fn check_pf_post(&self, anchor: &str) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.pf_post_override {
            return f(anchor, self.cfg.dap_addr);
        }
        verify_pf_anchor_post_launch(anchor, self.cfg.dap_addr)
    }

    /// Build the `vphone-cli start` command with closed stdio and no shell.
    pub fn start_command(&self, bin: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.arg("start")
            .arg("--vm")
            .arg(&self.cfg.vm_dir)
            .arg("--snapshot")
            .arg(&self.cfg.apfs_snapshot)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Build `vphone-cli install --vm <vm_dir> --ipa <staged_ipa>` with closed stdin/stderr.
    pub fn install_command(&self, bin: &Path, staged_ipa: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.arg("install")
            .arg("--vm")
            .arg(&self.cfg.vm_dir)
            .arg("--ipa")
            .arg(staged_ipa)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Revert steps for a Vphone run: stop VM, then revert the APFS snapshot.
    pub fn revert_steps(&self, bin: &Path) -> Vec<RevertStep> {
        vec![
            RevertStep::Command {
                program: bin.to_path_buf(),
                args: vec![
                    "stop".into(),
                    "--vm".into(),
                    self.cfg.vm_dir.as_os_str().to_os_string(),
                ],
                envs: Vec::new(),
            },
            RevertStep::Command {
                program: bin.to_path_buf(),
                args: vec![
                    "snapshot".into(),
                    "revert".into(),
                    "--vm".into(),
                    self.cfg.vm_dir.as_os_str().to_os_string(),
                    "--name".into(),
                    OsString::from(&self.cfg.apfs_snapshot),
                ],
                envs: Vec::new(),
            },
        ]
    }
}

impl Zone3Backend for VphoneZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::Vphone
    }

    fn supports(&self, target: Zone3Target) -> bool {
        matches!(target, Zone3Target::IosApp(GuestArch::Aarch64))
    }

    fn max_concurrency(&self) -> usize {
        // Fixed `dap_addr` and single APFS VM bundle cannot be shared concurrently.
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        let anchor = LumeConfig::valid_pf_anchor(self.cfg.pf_anchor.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        if !self.platform_supported() {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        if !self.check_pf_pre(anchor) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        if !valid_apfs_snapshot(&self.cfg.apfs_snapshot)
            || !validate_safe_config_path(&self.cfg.vm_dir)
            || !self.cfg.vm_dir.is_dir()
            || self
                .cfg
                .vphoned_sock
                .as_deref()
                .is_some_and(|s| !validate_safe_config_path(s))
            || !validate_safe_config_path(&self.cfg.run_root)
        {
            return Err(Zone3Refusal::ImageUnavailable);
        }
        let tool = find_executable_tool(self.cfg.binary.as_deref(), "vphone-cli")
            .ok_or(Zone3Refusal::ToolUnavailable)?;
        Ok(Zone3Proof {
            backend: TraceBackendKind::Vphone,
            tool,
            evidence: Zone3Evidence::new(),
        })
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let anchor = LumeConfig::valid_pf_anchor(self.cfg.pf_anchor.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let mut vm = DetonationVm::new(
            TraceBackendKind::Vphone,
            DapEndpoint::Tcp(self.cfg.dap_addr),
            String::new(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));

        let staged = run_dir.join("target.ipa");
        stage_sample(spec, &staged, 0o444)?;

        let mut start_cmd = self.start_command(&proof.tool);
        let child = spawn_retry(&mut start_cmd)?;
        vm = vm.with_child(child);
        vm.prepend_revert(self.revert_steps(&proof.tool));

        // S19: When `vphoned_sock` is configured, wait with a bounded deadline for the
        // VM's `vphoned` daemon to accept connections before installing, failing closed
        // on timeout instead of skipping.
        if let Some(sock_path) = self.cfg.vphoned_sock.as_deref() {
            let _stream =
                match wait_for_vphoned_socket(sock_path, self.cfg.vphoned_ready_timeout, &mut vm) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = vm.revert();
                        return Err(err);
                    }
                };
        }

        // S25 & S32: Single authoritative install step: install the full `.ipa` bundle and
        // parse the installed guest Mach-O executable path from stdout.
        let install_out =
            match run_tool_stdout(self.install_command(&proof.tool, &staged), TOOL_TIMEOUT) {
                Ok(Some(out)) => out,
                Ok(None) => {
                    let _ = vm.revert();
                    return Err(Zone3Error::ToolFailed(1));
                }
                Err(e) => {
                    let _ = vm.revert();
                    return Err(e.into());
                }
            };
        let Some(guest_program) = parse_installed_ios_executable(&install_out) else {
            let _ = vm.revert();
            return Err(Zone3Error::ToolFailed(2));
        };
        vm.set_guest_program(guest_program);

        // Re-verify post-launch `pf` isolation before returning the handle; kill VM
        // and run every revert step immediately if isolation fails.
        if !self.check_pf_post(anchor) {
            let _ = vm.revert();
            return Err(Zone3Refusal::NetworkNotIsolated.into());
        }

        Ok(vm)
    }

    fn verify_post_launch_isolation(&self) -> Result<(), Zone3Refusal> {
        let anchor = LumeConfig::valid_pf_anchor(self.cfg.pf_anchor.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        if !self.platform_supported() {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        if !self.check_pf_post(anchor) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        Ok(())
    }
}

// ===========================================================================
// IosDeviceZone3 (Operator-provisioned physical iOS device via iproxy)
// ===========================================================================

/// Configuration for [`IosDeviceZone3`].
///
/// Strictly an operator-provisioned `lldb-dap` port-forwarding adapter over `iproxy`
/// for unencrypted or developer-signed iOS apps. No FairPlay decryption or DRM stripping
/// is supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosDeviceConfig {
    /// Explicit path to `iproxy` (falls back to `PATH`).
    pub iproxy_binary: Option<PathBuf>,
    /// Required absolute path to operator-provisioned iOS sample deployment tool.
    pub deploy_binary: Option<PathBuf>,
    /// Strictly validated iOS device UDID (`[0-9A-Fa-f-]`, len 24..=45).
    pub udid: String,
    /// Local loopback TCP port forwarded by `iproxy` (`> 0`).
    pub local_dap_port: u16,
    /// Remote device TCP port where `lldb-dap` listens (`> 0`).
    pub remote_dap_port: u16,
    /// Explicit operator opt-in (must be `true` because a physical device is not ephemeral).
    pub operator_opt_in: bool,
    /// Per-run staging directory root.
    pub run_root: PathBuf,
}

impl IosDeviceConfig {
    pub fn new(
        udid: impl Into<String>,
        local_dap_port: u16,
        remote_dap_port: u16,
        run_root: PathBuf,
    ) -> Self {
        Self {
            iproxy_binary: None,
            deploy_binary: None,
            udid: udid.into(),
            local_dap_port,
            remote_dap_port,
            operator_opt_in: false,
            run_root,
        }
    }

    pub fn with_operator_opt_in(mut self, opt_in: bool) -> Self {
        self.operator_opt_in = opt_in;
        self
    }

    pub fn with_iproxy_binary(mut self, binary: PathBuf) -> Self {
        self.iproxy_binary = Some(binary);
        self
    }

    pub fn with_deploy_binary(mut self, binary: PathBuf) -> Self {
        self.deploy_binary = Some(binary);
        self
    }
}

/// Physical iOS device Zone 3 backend (`iproxy` TCP forward to `lldb-dap`).
#[derive(Debug, Clone)]
pub struct IosDeviceZone3 {
    cfg: IosDeviceConfig,
}

impl IosDeviceZone3 {
    pub fn new(cfg: IosDeviceConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &IosDeviceConfig {
        &self.cfg
    }

    /// Build `iproxy <local_dap_port>:<remote_dap_port> --udid <udid>` with closed stdio.
    pub fn iproxy_command(&self, bin: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.arg(format!(
            "{}:{}",
            self.cfg.local_dap_port, self.cfg.remote_dap_port
        ))
        .arg("--udid")
        .arg(&self.cfg.udid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        cmd
    }

    /// Build `<deploy_binary> --udid <udid> --install <staged_ipa> --run-id <run_id>`.
    pub fn deploy_install_command(
        &self,
        deploy_bin: &Path,
        staged_ipa: &Path,
        run_id: &str,
    ) -> Command {
        let mut cmd = Command::new(deploy_bin);
        cmd.arg("--udid")
            .arg(&self.cfg.udid)
            .arg("--install")
            .arg(staged_ipa)
            .arg("--run-id")
            .arg(run_id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Revert step uninstalling the per-run `.app` bundle from the physical iOS device.
    pub fn deploy_uninstall_revert_step(&self, deploy_bin: &Path, run_id: &str) -> RevertStep {
        RevertStep::Command {
            program: deploy_bin.to_path_buf(),
            args: vec![
                "--udid".into(),
                OsString::from(&self.cfg.udid),
                "--uninstall-run".into(),
                OsString::from(run_id),
            ],
            envs: Vec::new(),
        }
    }
}

impl Zone3Backend for IosDeviceZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::IosDevice
    }

    fn supports(&self, target: Zone3Target) -> bool {
        matches!(target, Zone3Target::IosApp(GuestArch::Aarch64))
    }

    fn max_concurrency(&self) -> usize {
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        if !self.cfg.operator_opt_in
            || !valid_ios_udid(&self.cfg.udid)
            || self.cfg.local_dap_port == 0
            || self.cfg.remote_dap_port == 0
            || !validate_safe_config_path(&self.cfg.run_root)
        {
            return Err(Zone3Refusal::NotProvisioned);
        }
        let deploy_path = self
            .cfg
            .deploy_binary
            .as_deref()
            .filter(|p| validate_safe_config_path(p))
            .ok_or(Zone3Refusal::ToolUnavailable)?;
        let _deploy =
            find_executable_tool(Some(deploy_path), "").ok_or(Zone3Refusal::ToolUnavailable)?;
        let tool = find_executable_tool(self.cfg.iproxy_binary.as_deref(), "iproxy")
            .ok_or(Zone3Refusal::ToolUnavailable)?;
        Ok(Zone3Proof {
            backend: TraceBackendKind::IosDevice,
            tool,
            evidence: Zone3Evidence::new(),
        })
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let deploy_bin = self
            .cfg
            .deploy_binary
            .as_deref()
            .and_then(|p| find_executable_tool(Some(p), ""))
            .ok_or(Zone3Refusal::ToolUnavailable)?;

        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let mut vm = DetonationVm::new(
            TraceBackendKind::IosDevice,
            loopback_tcp(self.cfg.local_dap_port),
            String::new(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));

        let staged = run_dir.join("target.ipa");
        stage_sample(spec, &staged, 0o444)?;

        // S27: Register `--uninstall-run <run_id>` BEFORE calling `--install` so a
        // timeout or error mid-install still runs cleanup on drop.
        vm.prepend_revert(vec![
            self.deploy_uninstall_revert_step(&deploy_bin, &spec.run_id),
        ]);

        // S25: Install the full `.ipa` bundle and capture the installed guest Mach-O executable path.
        let install_out = match run_tool_stdout(
            self.deploy_install_command(&deploy_bin, &staged, &spec.run_id),
            TOOL_TIMEOUT,
        ) {
            Ok(Some(out)) => out,
            Ok(None) => {
                let _ = vm.revert();
                return Err(Zone3Error::ToolFailed(1));
            }
            Err(e) => {
                let _ = vm.revert();
                return Err(e.into());
            }
        };
        let Some(guest_program) = parse_installed_ios_executable(&install_out) else {
            let _ = vm.revert();
            return Err(Zone3Error::ToolFailed(2));
        };
        vm.set_guest_program(guest_program);

        let mut cmd = self.iproxy_command(&proof.tool);
        let child = spawn_retry(&mut cmd)?;
        Ok(vm.with_child(child))
    }
}

// ===========================================================================
// AndroidEmulatorZone3 (Cuttlefish or AVD)
// ===========================================================================

/// Underlying Android emulator runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AndroidEmuEngine {
    /// Android Cuttlefish (`cvd start --daemon --resume=false ...` / `cvd stop ...`).
    Cuttlefish {
        cvd_binary: Option<PathBuf>,
        adb_binary: Option<PathBuf>,
        home_dir: PathBuf,
        instance_num: u32,
        adb_serial: String,
        dap_port: u16,
    },
    /// Android SDK AVD emulator (`emulator -avd ... -no-snapshot-save -read-only -dns-server 127.0.0.1`).
    Avd {
        emulator_binary: Option<PathBuf>,
        adb_binary: Option<PathBuf>,
        avd_name: String,
        snapshot_name: Option<String>,
        adb_serial: String,
        dap_port: u16,
    },
}

/// Configuration for [`AndroidEmulatorZone3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidEmulatorConfig {
    pub engine: AndroidEmuEngine,
    pub arch: GuestArch,
    /// Required on macOS: absolute path to a validated Seatbelt profile denying outbound
    /// network egress (enforced via `sandbox-exec -p <profile_text> -- <emulator>`).
    pub seatbelt_profile: Option<PathBuf>,
    /// Optional override for `/usr/bin/sandbox-exec` (primarily for tests).
    pub sandbox_exec_binary: Option<PathBuf>,
    /// Required on Linux: validated loopback-only network namespace (verified pre- and post-launch).
    pub netns: Option<String>,
    /// Optional override for `ip` binary on Linux (defaults to `PATH` / `/usr/sbin/ip` / `/sbin/ip`).
    pub ip_binary: Option<PathBuf>,
    pub run_root: PathBuf,
    /// Deadline waiting for `sys.boot_completed == 1` after `adb wait-for-device`.
    pub boot_timeout: Duration,
    /// Deadline waiting for `pidof -s <pkg>` after `am start -D`.
    pub pidof_timeout: Duration,
}

impl AndroidEmulatorConfig {
    pub fn new(engine: AndroidEmuEngine, run_root: PathBuf) -> Self {
        Self {
            engine,
            arch: GuestArch::host().unwrap_or(GuestArch::Aarch64),
            seatbelt_profile: None,
            sandbox_exec_binary: None,
            netns: None,
            ip_binary: None,
            run_root,
            boot_timeout: TOOL_TIMEOUT,
            pidof_timeout: DEFAULT_ANDROID_PIDOF_TIMEOUT,
        }
    }

    pub fn with_arch(mut self, arch: GuestArch) -> Self {
        self.arch = arch;
        self
    }

    pub fn with_seatbelt_profile(mut self, profile: PathBuf) -> Self {
        self.seatbelt_profile = Some(profile);
        self
    }

    pub fn with_sandbox_exec_binary(mut self, binary: PathBuf) -> Self {
        self.sandbox_exec_binary = Some(binary);
        self
    }

    pub fn with_netns(mut self, netns: impl Into<String>) -> Self {
        self.netns = Some(netns.into());
        self
    }

    pub fn with_ip_binary(mut self, binary: PathBuf) -> Self {
        self.ip_binary = Some(binary);
        self
    }

    pub fn with_boot_timeout(mut self, timeout: Duration) -> Self {
        self.boot_timeout = timeout;
        self
    }

    pub fn with_pidof_timeout(mut self, timeout: Duration) -> Self {
        self.pidof_timeout = timeout;
        self
    }
}

fn wrap_netns_command(netns: Option<(&Path, &str)>, program: &Path) -> Command {
    let mut cmd = if let Some((ip_bin, ns)) = netns {
        let mut c = Command::new(ip_bin);
        c.arg("netns").arg("exec").arg(ns).arg(program);
        c
    } else {
        Command::new(program)
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn wrap_netns_revert_step(
    netns: Option<(&Path, &str)>,
    program: &Path,
    args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
) -> RevertStep {
    if let Some((ip_bin, ns)) = netns {
        let mut full_args: Vec<OsString> = vec![
            "netns".into(),
            "exec".into(),
            OsString::from(ns),
            program.as_os_str().to_os_string(),
        ];
        full_args.extend(args);
        RevertStep::Command {
            program: ip_bin.to_path_buf(),
            args: full_args,
            envs,
        }
    } else {
        RevertStep::Command {
            program: program.to_path_buf(),
            args,
            envs,
        }
    }
}

fn adb_command_wrapped(
    netns: Option<(&Path, &str)>,
    adb: &Path,
    serial: &str,
    args: &[OsString],
) -> Command {
    let mut cmd = wrap_netns_command(netns, adb);
    cmd.arg("-s").arg(serial).args(args);
    cmd
}

fn adb_revert_step_wrapped(
    netns: Option<(&Path, &str)>,
    adb: &Path,
    serial: &str,
    args: Vec<OsString>,
) -> RevertStep {
    let mut full_args: Vec<OsString> = vec!["-s".into(), serial.into()];
    full_args.extend(args);
    wrap_netns_revert_step(netns, adb, full_args, Vec::new())
}

fn adb_list_packages(
    netns: Option<(&Path, &str)>,
    adb: &Path,
    serial: &str,
    fail_code: u16,
) -> Result<BTreeSet<String>, Zone3Error> {
    let cmd = adb_command_wrapped(
        netns,
        adb,
        serial,
        &[
            "shell".into(),
            "pm".into(),
            "list".into(),
            "packages".into(),
        ],
    );
    match run_tool_stdout(cmd, TOOL_TIMEOUT)? {
        Some(out) => Ok(parse_pm_list_packages(&out)),
        None => Err(Zone3Error::ToolFailed(fail_code)),
    }
}

fn adb_resolve_main_activity(
    netns: Option<(&Path, &str)>,
    adb: &Path,
    serial: &str,
    pkg: &str,
    fail_code: u16,
) -> Result<String, Zone3Error> {
    let cmd = adb_command_wrapped(
        netns,
        adb,
        serial,
        &[
            "shell".into(),
            "cmd".into(),
            "package".into(),
            "resolve-activity".into(),
            "--brief".into(),
            OsString::from(pkg),
        ],
    );
    match run_tool_stdout(cmd, TOOL_TIMEOUT)? {
        Some(out) => parse_resolved_activity(&out, pkg).ok_or(Zone3Error::ToolFailed(fail_code)),
        None => Err(Zone3Error::ToolFailed(fail_code)),
    }
}

fn adb_poll_pidof(
    netns: Option<(&Path, &str)>,
    adb: &Path,
    serial: &str,
    pkg: &str,
    timeout: Duration,
    vm: &mut DetonationVm,
    fail_code: u16,
) -> Result<u32, Zone3Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if vm.child_exited() {
            return Err(Zone3Error::ToolFailed(fail_code));
        }
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50))
            .min(TOOL_TIMEOUT);
        let cmd = adb_command_wrapped(
            netns,
            adb,
            serial,
            &[
                "shell".into(),
                "pidof".into(),
                "-s".into(),
                OsString::from(pkg),
            ],
        );
        if let Ok(Some(out)) = run_tool_stdout(cmd, remaining)
            && let Some(pid) = parse_pidof_output(&out)
        {
            return Ok(pid);
        }
        if Instant::now() >= deadline {
            return Err(Zone3Error::ToolFailed(fail_code));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Forward `jdwp:<pid>` over `adb`, complete JDWP handshake + `VirtualMachine.Resume` +
/// `VirtualMachine.Dispose`, and unconditionally remove the forward (and `jdwp.sock`).
fn release_android_jdwp_wait(
    netns: Option<(PathBuf, String)>,
    adb_bin: PathBuf,
    serial: String,
    pid: u32,
    run_dir: PathBuf,
) -> Result<(), Zone3Error> {
    let remote_spec = OsString::from(format!("jdwp:{pid}"));
    if let Some((ip_bin, ns)) = netns {
        let jdwp_sock = run_dir.join("jdwp.sock");
        let sock_str = jdwp_sock.to_str().ok_or(Zone3Error::InvalidSpec)?;
        let local_spec = OsString::from(format!("localfilesystem:{sock_str}"));
        let netns_ref = Some((ip_bin.as_path(), ns.as_str()));
        run_checked_tool(
            adb_command_wrapped(
                netns_ref,
                &adb_bin,
                &serial,
                &["forward".into(), local_spec.clone(), remote_spec],
            ),
            20,
        )?;

        let res: io::Result<()> = (|| {
            let deadline = Instant::now() + JDWP_TIMEOUT;
            let mut stream = loop {
                match UnixStream::connect(&jdwp_sock) {
                    Ok(s) => break s,
                    Err(e) if Instant::now() >= deadline => return Err(e),
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            };
            stream.set_read_timeout(Some(JDWP_TIMEOUT))?;
            stream.set_write_timeout(Some(JDWP_TIMEOUT))?;
            jdwp_resume_stream(&mut stream)
        })();

        let _ = run_tool(
            adb_command_wrapped(
                netns_ref,
                &adb_bin,
                &serial,
                &["forward".into(), "--remove".into(), local_spec],
            ),
            TOOL_TIMEOUT,
        );
        let _ = fs::remove_file(&jdwp_sock);
        res.map_err(Zone3Error::from)
    } else {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let jdwp_port = listener.local_addr()?.port();
        drop(listener);
        let local_spec = OsString::from(format!("tcp:{jdwp_port}"));
        run_checked_tool(
            adb_command_wrapped(
                None,
                &adb_bin,
                &serial,
                &["forward".into(), local_spec.clone(), remote_spec],
            ),
            20,
        )?;

        let res: io::Result<()> = (|| {
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, jdwp_port));
            let deadline = Instant::now() + JDWP_TIMEOUT;
            let mut stream = loop {
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(10))
                    .min(Duration::from_secs(1));
                match TcpStream::connect_timeout(&addr, left) {
                    Ok(s) => break s,
                    Err(e) if Instant::now() >= deadline => return Err(e),
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            };
            stream.set_read_timeout(Some(JDWP_TIMEOUT))?;
            stream.set_write_timeout(Some(JDWP_TIMEOUT))?;
            jdwp_resume_stream(&mut stream)
        })();

        let _ = run_tool(
            adb_command_wrapped(
                None,
                &adb_bin,
                &serial,
                &["forward".into(), "--remove".into(), local_spec],
            ),
            TOOL_TIMEOUT,
        );
        res.map_err(Zone3Error::from)
    }
}

#[cfg(test)]
type EmuIsolationHook = Arc<dyn Fn(&AndroidEmulatorConfig) -> bool + Send + Sync>;

/// Android emulator Zone 3 backend (`Cuttlefish` or `Avd`).
#[derive(Clone)]
pub struct AndroidEmulatorZone3 {
    cfg: AndroidEmulatorConfig,
    #[cfg(test)]
    os_override: Option<&'static str>,
    #[cfg(test)]
    isolation_post_override: Option<EmuIsolationHook>,
}

impl fmt::Debug for AndroidEmulatorZone3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AndroidEmulatorZone3")
            .field("cfg", &self.cfg)
            .finish()
    }
}

impl AndroidEmulatorZone3 {
    pub fn new(cfg: AndroidEmulatorConfig) -> Self {
        Self {
            cfg,
            #[cfg(test)]
            os_override: None,
            #[cfg(test)]
            isolation_post_override: None,
        }
    }

    pub fn config(&self) -> &AndroidEmulatorConfig {
        &self.cfg
    }

    #[cfg(test)]
    pub(crate) fn with_os_override(mut self, os: &'static str) -> Self {
        self.os_override = Some(os);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_post_isolation_verifier<F>(mut self, f: F) -> Self
    where
        F: Fn(&AndroidEmulatorConfig) -> bool + Send + Sync + 'static,
    {
        self.isolation_post_override = Some(Arc::new(f));
        self
    }

    fn effective_os(&self) -> &'static str {
        #[cfg(test)]
        if let Some(os) = self.os_override {
            return os;
        }
        std::env::consts::OS
    }

    /// Verify macOS `sandbox-exec` and `seatbelt_profile` (regular file <= 64 KiB
    /// denying all outbound network egress), returning the validated profile text so
    /// `launch()` passes it directly via `-p` without a TOCTOU window (S26).
    fn verify_macos_seatbelt(&self) -> Result<(PathBuf, String), Zone3Refusal> {
        let sandbox_exec_path = self
            .cfg
            .sandbox_exec_binary
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_SANDBOX_EXEC_BINARY));
        if !validate_safe_config_path(sandbox_exec_path) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        let sandbox_exec = find_executable_tool(Some(sandbox_exec_path), "")
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;

        let profile_path = self
            .cfg
            .seatbelt_profile
            .as_deref()
            .filter(|p| validate_safe_config_path(p))
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        let meta = fs::metadata(profile_path).map_err(|_| Zone3Refusal::NetworkNotIsolated)?;
        if !meta.is_file() || meta.len() > MAX_SEATBELT_PROFILE_BYTES {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        let file = fs::File::open(profile_path).map_err(|_| Zone3Refusal::NetworkNotIsolated)?;
        let mut bytes = Vec::new();
        file.take(MAX_SEATBELT_PROFILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Zone3Refusal::NetworkNotIsolated)?;
        if bytes.len() > MAX_SEATBELT_PROFILE_BYTES as usize {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        let text = String::from_utf8(bytes).map_err(|_| Zone3Refusal::NetworkNotIsolated)?;
        if !seatbelt_profile_denies_remote_egress(&text) {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        Ok((sandbox_exec, text))
    }

    /// Resolve active Linux `netns` + `ip` binary when running on Linux.
    /// Never disabled by test hooks (S14).
    fn launch_netns(&self) -> Result<Option<(PathBuf, String)>, Zone3Refusal> {
        if self.effective_os() != "linux" {
            return Ok(None);
        }
        let netns = self
            .cfg
            .netns
            .as_deref()
            .filter(|n| valid_netns_name(n))
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        let ip_bin = find_ip_binary(self.cfg.ip_binary.as_deref())
            .ok_or(Zone3Refusal::NetworkNotIsolated)?;
        Ok(Some((ip_bin, netns.to_string())))
    }

    fn check_isolation(&self, post: bool) -> Result<(), Zone3Refusal> {
        #[cfg(test)]
        if post
            && let Some(f) = &self.isolation_post_override
            && !f(&self.cfg)
        {
            return Err(Zone3Refusal::NetworkNotIsolated);
        }
        #[cfg(not(test))]
        let _ = post;

        match self.effective_os() {
            "macos" => {
                let _ = self.verify_macos_seatbelt()?;
                Ok(())
            }
            "linux" => {
                let Some((ip_bin, netns)) = self.launch_netns()? else {
                    return Err(Zone3Refusal::NetworkNotIsolated);
                };
                if verify_linux_netns_isolated(&ip_bin, &netns) {
                    Ok(())
                } else {
                    Err(Zone3Refusal::NetworkNotIsolated)
                }
            }
            _ => Err(Zone3Refusal::NetworkNotIsolated),
        }
    }

    /// Build the AVD emulator command, wrapped in either macOS `sandbox-exec -p <profile_text> --`
    /// or Linux `<ip_bin> netns exec <netns>`, always passing `-port <console_port>`.
    pub fn avd_command(
        emu_bin: &Path,
        avd_name: &str,
        console_port: u16,
        snapshot_name: Option<&str>,
        seatbelt: Option<(&Path, &str)>,
        netns: Option<(&Path, &str)>,
    ) -> Command {
        let mut cmd = if let Some((sandbox_exec, profile_text)) = seatbelt {
            let mut c = Command::new(sandbox_exec);
            c.arg("-p").arg(profile_text).arg("--").arg(emu_bin);
            c
        } else {
            wrap_netns_command(netns, emu_bin)
        };
        cmd.arg("-avd")
            .arg(avd_name)
            .arg("-port")
            .arg(console_port.to_string())
            .arg("-no-window")
            .arg("-no-audio")
            .arg("-no-boot-anim")
            .arg("-no-snapshot-save")
            .arg("-read-only")
            .arg("-dns-server")
            .arg("127.0.0.1");
        if let Some(snap) = snapshot_name {
            cmd.arg("-snapshot").arg(snap);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    /// Build the Cuttlefish `cvd start` command, wrapped in `<ip_bin> netns exec <netns>` on Linux.
    pub fn cvd_start_command(
        cvd_bin: &Path,
        home_dir: &Path,
        instance_num: u32,
        netns: Option<(&Path, &str)>,
    ) -> Command {
        let mut cmd = wrap_netns_command(netns, cvd_bin);
        cmd.arg("start")
            .arg("--daemon")
            .arg("--resume=false")
            .arg(format!("--base_instance_num={instance_num}"))
            .arg("--start_webrtc=false")
            .arg("--report_anonymous_usage_stats=n")
            .env("HOME", home_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }

    fn cvd_stop_revert_step(
        netns: Option<(&Path, &str)>,
        cvd_bin: &Path,
        home_dir: &Path,
        instance_num: u32,
    ) -> RevertStep {
        wrap_netns_revert_step(
            netns,
            cvd_bin,
            vec![
                "stop".into(),
                format!("--base_instance_num={instance_num}").into(),
            ],
            vec![("HOME".into(), home_dir.as_os_str().to_os_string())],
        )
    }
}

impl Zone3Backend for AndroidEmulatorZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::AndroidEmulator
    }

    fn supports(&self, target: Zone3Target) -> bool {
        match target {
            Zone3Target::AndroidApk(None) => true,
            Zone3Target::AndroidApk(Some(a)) => a == self.cfg.arch,
            Zone3Target::LinuxElf(_) | Zone3Target::MacosMachO(_) | Zone3Target::IosApp(_) => false,
        }
    }

    fn max_concurrency(&self) -> usize {
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        if matches!(self.cfg.engine, AndroidEmuEngine::Cuttlefish { .. })
            && self.effective_os() != "linux"
        {
            return Err(Zone3Refusal::UnsupportedPlatform);
        }
        self.check_isolation(false)?;
        if !validate_safe_config_path(&self.cfg.run_root) {
            return Err(Zone3Refusal::NotProvisioned);
        }
        match &self.cfg.engine {
            AndroidEmuEngine::Cuttlefish {
                cvd_binary,
                adb_binary,
                home_dir,
                instance_num,
                adb_serial,
                dap_port,
            } => {
                if *instance_num == 0 || !valid_adb_serial(adb_serial) || *dap_port == 0 {
                    return Err(Zone3Refusal::NotProvisioned);
                }
                if !validate_safe_config_path(home_dir) || !home_dir.is_dir() {
                    return Err(Zone3Refusal::ImageUnavailable);
                }
                let cvd = find_executable_tool(cvd_binary.as_deref(), "cvd")
                    .ok_or(Zone3Refusal::ToolUnavailable)?;
                let _adb = find_executable_tool(adb_binary.as_deref(), "adb")
                    .ok_or(Zone3Refusal::ToolUnavailable)?;
                Ok(Zone3Proof {
                    backend: TraceBackendKind::AndroidEmulator,
                    tool: cvd,
                    evidence: Zone3Evidence::new(),
                })
            }
            AndroidEmuEngine::Avd {
                emulator_binary,
                adb_binary,
                avd_name,
                snapshot_name,
                adb_serial,
                dap_port,
            } => {
                if !valid_avd_name(avd_name) {
                    return Err(Zone3Refusal::ImageUnavailable);
                }
                if let Some(snap) = snapshot_name
                    && !valid_snapshot_name(snap)
                {
                    return Err(Zone3Refusal::ImageUnavailable);
                }
                if !valid_adb_serial(adb_serial)
                    || parse_avd_console_port(adb_serial).is_none()
                    || *dap_port == 0
                {
                    return Err(Zone3Refusal::NotProvisioned);
                }
                let emu = find_executable_tool(emulator_binary.as_deref(), "emulator")
                    .ok_or(Zone3Refusal::ToolUnavailable)?;
                let _adb = find_executable_tool(adb_binary.as_deref(), "adb")
                    .ok_or(Zone3Refusal::ToolUnavailable)?;
                Ok(Zone3Proof {
                    backend: TraceBackendKind::AndroidEmulator,
                    tool: emu,
                    evidence: Zone3Evidence::new(),
                })
            }
        }
    }

    fn verify_post_launch_isolation(&self) -> Result<(), Zone3Refusal> {
        self.check_isolation(true)
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let (adb_bin, serial, dap_port) = match &self.cfg.engine {
            AndroidEmuEngine::Cuttlefish {
                adb_binary,
                adb_serial,
                dap_port,
                ..
            }
            | AndroidEmuEngine::Avd {
                adb_binary,
                adb_serial,
                dap_port,
                ..
            } => {
                let adb = find_executable_tool(adb_binary.as_deref(), "adb")
                    .ok_or(Zone3Refusal::ToolUnavailable)?;
                (adb, adb_serial.as_str(), *dap_port)
            }
        };

        let netns_owned = self.launch_netns()?;
        let netns = netns_owned
            .as_ref()
            .map(|(ip, ns)| (ip.as_path(), ns.as_str()));

        let seatbelt_owned = if self.effective_os() == "macos" {
            Some(self.verify_macos_seatbelt()?)
        } else {
            None
        };
        let seatbelt = seatbelt_owned
            .as_ref()
            .map(|(sb, prof)| (sb.as_path(), prof.as_str()));

        // S16: Validate AVD console port and probe loopback ports (console + adb) before
        // spawning when running outside a Linux netns (macOS host loopback).
        let avd_console_port = match &self.cfg.engine {
            AndroidEmuEngine::Avd { adb_serial, .. } => {
                let port =
                    parse_avd_console_port(adb_serial).ok_or(Zone3Refusal::NotProvisioned)?;
                if netns.is_none() {
                    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
                    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, port + 1))?;
                    drop(l2);
                    drop(l1);
                }
                Some(port)
            }
            AndroidEmuEngine::Cuttlefish { .. } => None,
        };

        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let staged = run_dir.join("target.apk");

        let (endpoint, forward_local) = if netns.is_some() {
            let dap_sock = run_dir.join("dap.sock");
            let sock_str = dap_sock.to_str().ok_or(Zone3Error::InvalidSpec)?;
            (
                DapEndpoint::Unix(dap_sock.clone()),
                OsString::from(format!("localfilesystem:{sock_str}")),
            )
        } else {
            (
                loopback_tcp(dap_port),
                OsString::from(format!("tcp:{dap_port}")),
            )
        };

        let mut vm = DetonationVm::new(TraceBackendKind::AndroidEmulator, endpoint, String::new())
            .with_revert(RevertStep::RemoveDir(run_dir.clone()));

        stage_sample(spec, &staged, 0o444)?;

        // Start the emulator engine and register teardown immediately so any failure
        // during isolation re-check/wait/boot/install/attach/forward cleans up on drop.
        match &self.cfg.engine {
            AndroidEmuEngine::Avd {
                avd_name,
                snapshot_name,
                ..
            } => {
                let console_port = avd_console_port.ok_or(Zone3Refusal::NotProvisioned)?;
                let mut cmd = Self::avd_command(
                    &proof.tool,
                    avd_name,
                    console_port,
                    snapshot_name.as_deref(),
                    seatbelt,
                    netns,
                );
                let child = spawn_retry(&mut cmd)?;
                vm = vm.with_child(child);
                vm.prepend_revert(vec![adb_revert_step_wrapped(
                    netns,
                    &adb_bin,
                    serial,
                    vec!["emu".into(), "kill".into()],
                )]);
            }
            AndroidEmuEngine::Cuttlefish {
                home_dir,
                instance_num,
                ..
            } => {
                run_checked_tool(
                    Self::cvd_start_command(&proof.tool, home_dir, *instance_num, netns),
                    1,
                )?;
                vm.prepend_revert(vec![Self::cvd_stop_revert_step(
                    netns,
                    &proof.tool,
                    home_dir,
                    *instance_num,
                )]);
            }
        }

        // Re-verify network isolation after starting the emulator/Cuttlefish; kill and
        // revert immediately if isolation fails before touching the guest.
        if let Err(r) = self.verify_post_launch_isolation() {
            let _ = vm.revert();
            return Err(r.into());
        }

        // Wait for the emulated guest to come online.
        run_checked_tool(
            adb_command_wrapped(
                netns,
                &adb_bin,
                serial,
                &[OsString::from("wait-for-device")],
            ),
            2,
        )?;

        // S17: Poll `sys.boot_completed` until Android package manager is ready.
        let boot_deadline = Instant::now() + self.cfg.boot_timeout;
        loop {
            if vm.child_exited() {
                let _ = vm.revert();
                return Err(Zone3Error::ToolFailed(3));
            }
            let remaining = boot_deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(50))
                .min(TOOL_TIMEOUT);
            let cmd = adb_command_wrapped(
                netns,
                &adb_bin,
                serial,
                &[
                    "shell".into(),
                    "getprop".into(),
                    "sys.boot_completed".into(),
                ],
            );
            if let Ok(Some(out)) = run_tool_stdout(cmd, remaining)
                && out.trim() == "1"
            {
                break;
            }
            if Instant::now() >= boot_deadline {
                let _ = vm.revert();
                return Err(Zone3Error::ToolFailed(3));
            }
            thread::sleep(Duration::from_millis(100));
        }

        // S15: Real Android APK debug-attach lifecycle (never push raw `.apk` as guest_program).
        let before_pkgs = adb_list_packages(netns, &adb_bin, serial, 4)?;
        run_checked_tool(
            adb_command_wrapped(
                netns,
                &adb_bin,
                serial,
                &[
                    "install".into(),
                    "-r".into(),
                    staged.as_os_str().to_os_string(),
                ],
            ),
            5,
        )?;
        let after_pkgs = adb_list_packages(netns, &adb_bin, serial, 6)?;
        let added: BTreeSet<String> = after_pkgs.difference(&before_pkgs).cloned().collect();
        let Some(target_pkg) = (added.len() == 1)
            .then(|| added.iter().next().cloned())
            .flatten()
            .filter(|p| valid_android_package_name(p))
        else {
            let _ = vm.revert();
            return Err(Zone3Error::ToolFailed(7));
        };

        let component = match adb_resolve_main_activity(netns, &adb_bin, serial, &target_pkg, 8) {
            Ok(c) => c,
            Err(e) => {
                let _ = vm.revert();
                return Err(e);
            }
        };

        vm.prepend_revert(vec![adb_revert_step_wrapped(
            netns,
            &adb_bin,
            serial,
            vec![
                "shell".into(),
                "am".into(),
                "force-stop".into(),
                OsString::from(&target_pkg),
            ],
        )]);

        run_checked_tool(
            adb_command_wrapped(
                netns,
                &adb_bin,
                serial,
                &[
                    "shell".into(),
                    "am".into(),
                    "start".into(),
                    "-D".into(),
                    "-n".into(),
                    OsString::from(&component),
                ],
            ),
            9,
        )?;

        let pid = match adb_poll_pidof(
            netns,
            &adb_bin,
            serial,
            &target_pkg,
            self.cfg.pidof_timeout,
            &mut vm,
            10,
        ) {
            Ok(p) => p,
            Err(e) => {
                let _ = vm.revert();
                return Err(e);
            }
        };

        // Forward DAP (Unix socket across netns on Linux, loopback TCP on macOS).
        let remote_spec = OsString::from(format!("tcp:{dap_port}"));
        run_checked_tool(
            adb_command_wrapped(
                netns,
                &adb_bin,
                serial,
                &["forward".into(), forward_local.clone(), remote_spec],
            ),
            11,
        )?;
        vm.prepend_revert(vec![adb_revert_step_wrapped(
            netns,
            &adb_bin,
            serial,
            vec!["forward".into(), "--remove".into(), forward_local],
        )]);

        // S22 & S23: Leave `guest_program` empty for DAP attach and register a post-attach
        // JDWP resume hook to release `am start -D` once `lldb-dap` has attached.
        let hook_netns = netns_owned.clone();
        let hook_adb = adb_bin.clone();
        let hook_serial = serial.to_string();
        let hook_run_dir = run_dir.clone();
        vm.set_attach_pid(Some(pid));
        vm.set_post_attach_hook(move || {
            release_android_jdwp_wait(hook_netns, hook_adb, hook_serial, pid, hook_run_dir)
        });
        Ok(vm)
    }
}

// ===========================================================================
// AndroidDeviceZone3 (Operator-provisioned physical Android device via adb)
// ===========================================================================

/// Configuration for [`AndroidDeviceZone3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidDeviceConfig {
    /// Explicit path to `adb` (falls back to `PATH`).
    pub adb_binary: Option<PathBuf>,
    /// Strictly validated `adb` device serial (`[A-Za-z0-9._:-]`, len 1..=64).
    pub serial: String,
    /// Loopback TCP port forwarded to the device (`> 0`).
    pub dap_port: u16,
    /// Required validated Android package name (`[A-Za-z][A-Za-z0-9_.]*`) verified after install and uninstalled on revert.
    pub package_name: Option<String>,
    /// Explicit operator opt-in (must be `true` because a physical device is not ephemeral).
    pub operator_opt_in: bool,
    /// Target CPU architecture of the physical Android device.
    pub arch: GuestArch,
    /// Per-run staging directory root.
    pub run_root: PathBuf,
    /// Deadline waiting for `pidof -s <pkg>` after `am start -D`.
    pub pidof_timeout: Duration,
}

impl AndroidDeviceConfig {
    pub fn new(serial: impl Into<String>, dap_port: u16, run_root: PathBuf) -> Self {
        Self {
            adb_binary: None,
            serial: serial.into(),
            dap_port,
            package_name: None,
            operator_opt_in: false,
            arch: GuestArch::Aarch64,
            run_root,
            pidof_timeout: DEFAULT_ANDROID_PIDOF_TIMEOUT,
        }
    }

    pub fn with_operator_opt_in(mut self, opt_in: bool) -> Self {
        self.operator_opt_in = opt_in;
        self
    }

    pub fn with_package_name(mut self, pkg: impl Into<String>) -> Self {
        self.package_name = Some(pkg.into());
        self
    }

    pub fn with_arch(mut self, arch: GuestArch) -> Self {
        self.arch = arch;
        self
    }

    pub fn with_adb_binary(mut self, binary: PathBuf) -> Self {
        self.adb_binary = Some(binary);
        self
    }

    pub fn with_pidof_timeout(mut self, timeout: Duration) -> Self {
        self.pidof_timeout = timeout;
        self
    }
}

/// Physical Android device Zone 3 backend (`adb`).
#[derive(Debug, Clone)]
pub struct AndroidDeviceZone3 {
    cfg: AndroidDeviceConfig,
}

impl AndroidDeviceZone3 {
    pub fn new(cfg: AndroidDeviceConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &AndroidDeviceConfig {
        &self.cfg
    }

    fn adb_command(&self, adb: &Path, args: &[OsString]) -> Command {
        adb_command_wrapped(None, adb, &self.cfg.serial, args)
    }

    fn adb_revert_step(&self, adb: &Path, args: Vec<OsString>) -> RevertStep {
        adb_revert_step_wrapped(None, adb, &self.cfg.serial, args)
    }
}

impl Zone3Backend for AndroidDeviceZone3 {
    fn kind(&self) -> TraceBackendKind {
        TraceBackendKind::AndroidDevice
    }

    fn supports(&self, target: Zone3Target) -> bool {
        match target {
            Zone3Target::AndroidApk(None) => true,
            Zone3Target::AndroidApk(Some(a)) => a == self.cfg.arch,
            Zone3Target::LinuxElf(_) | Zone3Target::MacosMachO(_) | Zone3Target::IosApp(_) => false,
        }
    }

    fn max_concurrency(&self) -> usize {
        1
    }

    fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
        let Some(pkg) = self.cfg.package_name.as_deref() else {
            return Err(Zone3Refusal::NotProvisioned);
        };
        if !self.cfg.operator_opt_in
            || !valid_adb_serial(&self.cfg.serial)
            || self.cfg.dap_port == 0
            || !validate_safe_config_path(&self.cfg.run_root)
            || !valid_android_package_name(pkg)
        {
            return Err(Zone3Refusal::NotProvisioned);
        }
        let tool = find_executable_tool(self.cfg.adb_binary.as_deref(), "adb")
            .ok_or(Zone3Refusal::ToolUnavailable)?;
        Ok(Zone3Proof {
            backend: TraceBackendKind::AndroidDevice,
            tool,
            evidence: Zone3Evidence::new(),
        })
    }

    fn launch(&self, spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
        spec.validate()?;
        if !self.supports(spec.target) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }
        let proof = self.probe()?;
        let package_name = self
            .cfg
            .package_name
            .as_deref()
            .filter(|p| valid_android_package_name(p))
            .ok_or(Zone3Refusal::NotProvisioned)?;

        // S28: Verify the manifest package hash from Zone 2A matches the configured
        // package BEFORE invoking `adb` so an operator's existing app can never be overwritten.
        let expected_pkg_hash = Sha256::digest(package_name.as_bytes());
        if spec.expected_package_sha256 != Some(expected_pkg_hash) {
            return Err(Zone3Refusal::BackendMismatch.into());
        }

        let run_dir = create_run_dir(&self.cfg.run_root, &spec.run_id)?;
        let staged = run_dir.join("target.apk");

        let mut vm = DetonationVm::new(
            TraceBackendKind::AndroidDevice,
            loopback_tcp(self.cfg.dap_port),
            String::new(),
        )
        .with_revert(RevertStep::RemoveDir(run_dir.clone()));

        stage_sample(spec, &staged, 0o444)?;

        // S4: Query installed packages BEFORE touching the device and refuse if
        // `package_name` is already present so we never uninstall an operator's app.
        let before_pkgs = adb_list_packages(None, &proof.tool, &self.cfg.serial, 1)?;
        if before_pkgs.contains(package_name) {
            let _ = vm.revert();
            return Err(Zone3Error::ToolFailed(2));
        }

        // S4: Register force-stop + uninstall BEFORE calling `adb install -r` so an
        // install timeout can never leak the package on the physical device.
        vm.prepend_revert(vec![
            self.adb_revert_step(
                &proof.tool,
                vec![
                    "shell".into(),
                    "am".into(),
                    "force-stop".into(),
                    OsString::from(package_name),
                ],
            ),
            self.adb_revert_step(
                &proof.tool,
                vec!["uninstall".into(), OsString::from(package_name)],
            ),
        ]);

        run_checked_tool(
            self.adb_command(
                &proof.tool,
                &[
                    "install".into(),
                    "-r".into(),
                    staged.as_os_str().to_os_string(),
                ],
            ),
            3,
        )?;

        let after_pkgs = adb_list_packages(None, &proof.tool, &self.cfg.serial, 4)?;
        let added: BTreeSet<String> = after_pkgs.difference(&before_pkgs).cloned().collect();

        // S4: If the APK installed any unexpected package, register force-stop + uninstall
        // for every added valid package immediately before failing closed.
        let mut extra_reverts = Vec::new();
        for extra in &added {
            if extra != package_name && valid_android_package_name(extra) {
                extra_reverts.push(self.adb_revert_step(
                    &proof.tool,
                    vec![
                        "shell".into(),
                        "am".into(),
                        "force-stop".into(),
                        OsString::from(extra),
                    ],
                ));
                extra_reverts.push(
                    self.adb_revert_step(
                        &proof.tool,
                        vec!["uninstall".into(), OsString::from(extra)],
                    ),
                );
            }
        }
        if !extra_reverts.is_empty() {
            vm.prepend_revert(extra_reverts);
        }
        if added.len() != 1 || !added.contains(package_name) {
            let _ = vm.revert();
            return Err(Zone3Error::ToolFailed(5));
        }

        // S15: Resolve main activity, start waiting for debugger (`am start -D`), poll PID.
        let component =
            match adb_resolve_main_activity(None, &proof.tool, &self.cfg.serial, package_name, 6) {
                Ok(c) => c,
                Err(e) => {
                    let _ = vm.revert();
                    return Err(e);
                }
            };

        run_checked_tool(
            self.adb_command(
                &proof.tool,
                &[
                    "shell".into(),
                    "am".into(),
                    "start".into(),
                    "-D".into(),
                    "-n".into(),
                    OsString::from(&component),
                ],
            ),
            7,
        )?;

        let pid = match adb_poll_pidof(
            None,
            &proof.tool,
            &self.cfg.serial,
            package_name,
            self.cfg.pidof_timeout,
            &mut vm,
            8,
        ) {
            Ok(p) => p,
            Err(e) => {
                let _ = vm.revert();
                return Err(e);
            }
        };

        let tcp_spec = OsString::from(format!("tcp:{}", self.cfg.dap_port));
        run_checked_tool(
            self.adb_command(
                &proof.tool,
                &["forward".into(), tcp_spec.clone(), tcp_spec.clone()],
            ),
            9,
        )?;
        vm.prepend_revert(vec![self.adb_revert_step(
            &proof.tool,
            vec!["forward".into(), "--remove".into(), tcp_spec],
        )]);

        // S22 & S23: Leave `guest_program` empty for DAP attach and register a post-attach
        // JDWP resume hook to release `am start -D` once `lldb-dap` has attached.
        let hook_adb = proof.tool.clone();
        let hook_serial = self.cfg.serial.clone();
        let hook_run_dir = run_dir;
        vm.set_attach_pid(Some(pid));
        vm.set_post_attach_hook(move || {
            release_android_jdwp_wait(None, hook_adb, hook_serial, pid, hook_run_dir)
        });
        Ok(vm)
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;

    use lyse_proto::caps::TargetFormatIsa;
    use lyse_proto::claim::{ClaimTier, SubmittableClaimTier};
    use lyse_proto::id::Sha256;

    use crate::zone3::select_backend;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Short temp directory under `/tmp` (Unix socket paths must stay below 104 bytes on macOS).
    struct TmpDir(PathBuf);

    impl TmpDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = PathBuf::from(format!("/tmp/lz3m-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Write a clean executable script file and flush/close it before marking `0755`.
    fn write_script(path: &Path, body: &str) {
        {
            let mut f = fs::File::create(path).unwrap();
            f.write_all(body.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn make_sample(dir: &Path, name: &str, bytes: &[u8]) -> (PathBuf, Sha256) {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        (p, Sha256::digest(bytes))
    }

    fn assert_inv_3_1(ev: Zone3Evidence) {
        assert_eq!(ev.evidence_zone(), 3);
        assert_eq!(ev.max_tier(), ClaimTier::Evidenced);
        assert_eq!(ev.submittable_tier(), SubmittableClaimTier::Evidenced);
        assert_eq!(ev.cap(ClaimTier::Verified), ClaimTier::Evidenced);
        assert_eq!(ev.cap(ClaimTier::Human), ClaimTier::Evidenced);
        assert_eq!(
            ev.check_attestation_tier(ClaimTier::Verified),
            Err(Zone3Error::VerifiedForbidden)
        );
    }

    #[test]
    fn identifier_validators_reject_injection_traversal_and_bad_formats() {
        // APFS snapshot names
        assert!(valid_apfs_snapshot("clean-base_2026:01.0"));
        for bad in [
            "",
            "-evil",
            "--snapshot",
            "../escape",
            "a..b",
            "snap;rm -rf /",
            "snap$(id)",
            "snap`id`",
            "snap|cat",
            "snap\nline2",
            "snap with space",
            "a/b",
        ] {
            assert!(
                !valid_apfs_snapshot(bad),
                "expected bad APFS snapshot to be rejected: {bad:?}"
            );
        }
        assert!(!valid_apfs_snapshot(&"a".repeat(129)));

        // iOS UDIDs (legacy 40-hex and modern 25-char hyphenated)
        assert!(valid_ios_udid("00008110-001234567890001E"));
        assert!(valid_ios_udid("0123456789abcdef0123456789abcdef01234567"));
        for bad in [
            "",
            "-0008110-001234567890001E",
            "00008110-001234567890001-",
            "short-udid",
            "00008110-001234567890001G",
            "00008110-001234567890001;",
            "00008110-001234567890001 ",
            "------------------------",
            &"a".repeat(46),
        ] {
            assert!(
                !valid_ios_udid(bad),
                "expected bad iOS UDID to be rejected: {bad:?}"
            );
        }

        // AVD and emulator snapshot names
        assert!(valid_avd_name("Pixel_8_API_35.clean"));
        assert!(valid_snapshot_name("clean-boot_1"));
        for bad in [
            "", "-avd", "../avd", "avd;id", "avd$(id)", "avd/sub", "avd:1", "avd name",
        ] {
            assert!(
                !valid_avd_name(bad),
                "expected bad AVD name to be rejected: {bad:?}"
            );
            assert!(
                !valid_snapshot_name(bad),
                "expected bad snapshot name to be rejected: {bad:?}"
            );
        }
        assert!(!valid_avd_name(&"x".repeat(65)));

        // ADB serials
        assert!(valid_adb_serial("emulator-5554"));
        assert!(valid_adb_serial("127.0.0.1:6520"));
        assert!(valid_adb_serial("R3CN30ABCDE"));
        for bad in [
            "",
            "-s",
            "../dev",
            "emu;id",
            "emu|sh",
            "emu&bg",
            "emu serial",
            "emu/dev",
        ] {
            assert!(
                !valid_adb_serial(bad),
                "expected bad adb serial to be rejected: {bad:?}"
            );
        }
        assert!(!valid_adb_serial(&"s".repeat(65)));

        // Android package names
        assert!(valid_android_package_name("com.example.demo_app2"));
        assert!(valid_android_package_name("app"));
        for bad in [
            "",
            "-com.evil",
            "1com.digit.start",
            ".com.leading.dot",
            "com.trailing.dot.",
            "com..double.dot",
            "com.example;id",
            "com.example-dash",
            "com.example/path",
            "com.example space",
        ] {
            assert!(
                !valid_android_package_name(bad),
                "expected bad Android package to be rejected: {bad:?}"
            );
        }
        assert!(!valid_android_package_name(&"a".repeat(129)));

        // Linux network namespace names
        assert!(valid_netns_name("lyse_z3-net.1"));
        for bad in [
            "", "-ns", ".hidden", "../ns", "a..b", "ns/sub", "ns;id", "ns name", "ns:1",
        ] {
            assert!(
                !valid_netns_name(bad),
                "expected bad netns name to be rejected: {bad:?}"
            );
        }
        assert!(!valid_netns_name(&"n".repeat(65)));

        // Linux netns route table isolation parser
        assert!(linux_netns_routes_isolated(""));
        assert!(linux_netns_routes_isolated("   \n\n"));
        assert!(linux_netns_routes_isolated(
            "127.0.0.0/8 dev lo proto kernel scope link src 127.0.0.1\n"
        ));
        assert!(linux_netns_routes_isolated(
            "::1 dev lo proto kernel metric 256 pref medium\n"
        ));
        for bad_routes in [
            "default via 10.0.2.2 dev eth0\n",
            "default dev lo\n",
            "0.0.0.0/0 dev lo\n",
            "::/0 dev lo\n",
            "192.168.1.0/24 dev eth0 proto kernel scope link\n",
            "127.0.0.0/8 dev lo\n10.0.0.0/24 dev veth0\n",
            "fe80::/64 dev eth0 proto kernel metric 256\n",
            "10.0.0.0/8 via 127.0.0.1 dev lo\n",
            "127.0.0.0/8 dev lo0\n",
            "blackhole 10.0.0.0/8\n",
        ] {
            assert!(
                !linux_netns_routes_isolated(bad_routes),
                "expected non-isolated routes to be rejected: {bad_routes:?}"
            );
        }

        // S18: Linux netns link parser (`ip -o link show`)
        assert!(linux_netns_links_loopback_only(
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT\n"
        ));
        assert!(linux_netns_links_loopback_only(
            "1: lo@NONE: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
        ));
        for bad_links in [
            "",
            "   \n",
            "1: eth0: <BROADCAST,MULTICAST,UP>\n",
            "1: lo: <LOOPBACK,UP>\n2: veth0@if4: <BROADCAST,UP>\n",
            "1: lo: <LOOPBACK,UP>\n2: dummy0: <BROADCAST,NOARP>\n",
            "1:\n",
        ] {
            assert!(
                !linux_netns_links_loopback_only(bad_links),
                "expected non-loopback links to be rejected: {bad_links:?}"
            );
        }

        // S16: AVD console port parser
        assert_eq!(parse_avd_console_port("emulator-5554"), Some(5554));
        assert_eq!(parse_avd_console_port("emulator-5556"), Some(5556));
        assert_eq!(parse_avd_console_port("emulator-5682"), Some(5682));
        for bad_serial in [
            "",
            "emulator-5555",
            "emulator-5552",
            "emulator-5684",
            "emulator-05554",
            "emulator-abcd",
            "127.0.0.1:6520",
            "R3CN30ABCDE",
        ] {
            assert_eq!(
                parse_avd_console_port(bad_serial),
                None,
                "expected invalid AVD console serial to be rejected: {bad_serial:?}"
            );
        }

        // S15: `pm list packages` and `resolve-activity` parsers
        let pkgs = parse_pm_list_packages(
            "package:com.android.systemui\npackage:com.example.demo\nignored line\n",
        );
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.contains("com.example.demo"));
        assert_eq!(
            parse_resolved_activity(
                "priority=0 preferredOrder=0\ncom.example.demo/.MainActivity\n",
                "com.example.demo"
            ),
            Some("com.example.demo/.MainActivity".to_string())
        );
        assert_eq!(
            parse_resolved_activity(
                "com.example.demo/com.example.demo.Outer$Inner\n",
                "com.example.demo"
            ),
            Some("com.example.demo/com.example.demo.Outer$Inner".to_string())
        );
        for bad_act in [
            "",
            "com.other.pkg/.Main",
            "com.example.demo/",
            "com.example.demo/..evil",
            "com.example.demo/.Main;id",
            "com.example.demo/.Main space",
        ] {
            assert_eq!(
                parse_resolved_activity(bad_act, "com.example.demo"),
                None,
                "expected bad resolved activity to be rejected: {bad_act:?}"
            );
        }

        // S25: iOS guest executable path validator
        assert!(valid_ios_guest_executable_path(
            "/var/containers/Bundle/Application/11111111-2222-3333-4444-555555555555/Demo.app/Demo"
        ));
        assert!(valid_ios_guest_executable_path("/a"));
        assert!(valid_ios_guest_executable_path("/var/My..App/Demo"));
        for bad_ios in [
            "",
            "/",
            "relative/App",
            "/var/mobile/App/",
            "/var/../etc/passwd",
            "/var/app/..",
            "/var/app\0/Demo",
            "/var/app /Demo",
            "/var/app\t/Demo",
            "/var/app\n/Demo",
            "/var/app\"/Demo",
            "/var/app\\/Demo",
            &format!("/{}", "a".repeat(512)),
        ] {
            assert!(
                !valid_ios_guest_executable_path(bad_ios),
                "expected bad iOS guest executable path to be rejected: {bad_ios:?}"
            );
        }

        // S1 & S26: macOS Seatbelt profile validator (strict top-level allowlist, zero network-outbound)
        for good_sb in [
            "(version 1)\n(deny default)\n(allow process*)\n(allow network-bind (local ip \"127.0.0.1:*\"))\n(allow network-inbound (local ip \"127.0.0.1:*\"))\n",
            "; comment with (allow network-outbound)\n(version 1)\n(deny network-outbound)\n(allow network-bind (local ip \"localhost:5554\"))\n",
            "(version 1)\n(deny network*)\n(allow network-inbound (local ip \"127.0.0.1:*\"))\n(debug deny)\n",
            "(version 1)\n(deny (with no-report) default)\n(allow network-bind (local ip \"127.0.0.1:*\"))\n",
        ] {
            assert!(
                seatbelt_profile_denies_remote_egress(good_sb),
                "expected valid Seatbelt profile to pass: {good_sb:?}"
            );
        }
        for bad_sb in [
            "",
            "; (deny default)\n(version 1)\n",
            "(version 1)\n(allow process*)\n",
            "(version 1)\n(deny default)\n(allow default)\n",
            "(version 1)\n(deny default)\n(allow network*)\n",
            "(version 1)\n(deny default)\n(allow network-outbound)\n",
            "(version 1)\n(deny default)\n(allow network-outbound (local ip \"localhost:*\"))\n",
            "(version 1)\n(deny default)\n(allow network-outbound (local ip \"127.0.0.1:*\"))\n",
            "(version 1)\n(deny default)\n(allow network-outbound (local unix))\n",
            "(version 1)\n(deny default)\n(allow network* (local ip \"localhost:*\"))\n",
            "(version 1)\n(deny default)\n(allow network-outbound (remote ip \"*:*\"))\n",
            "(version 1)\n(deny default)\n(allow network-outbound (remote ip \"127.0.0.1:*\"))\n",
            "(version 1)\n(deny default)\n(allow network* (remote tcp \"*:*\"))\n",
            "(version 1)\n(deny network-outbound (remote ip \"1.2.3.4:*\"))\n",
            "(version 1)\n(deny default)\n(when (param \"X\") (allow network-outbound))\n",
            "(version 1)\n(deny default)\n(define x 1)\n",
            "(version 1)\n(deny default)\n(define-macro (m) '(allow network-outbound))\n",
            "(version 1)\n(deny default)\n(let ((x 1)) x)\n",
            "(version 1)\n(deny default)\n(lambda () (allow network-outbound))\n",
            "(version 1)\n(deny default)\n(import \"system.sb\")\n",
            "(version 1)\n(deny default)\n(load \"/tmp/evil.sb\")\n",
            "(version 1)\n(deny default)\nbare-atom\n",
            "(version 1)\n(deny default\n",
        ] {
            assert!(
                !seatbelt_profile_denies_remote_egress(bad_sb),
                "expected permissive/invalid Seatbelt profile to be rejected: {bad_sb:?}"
            );
        }
    }

    #[test]
    fn probe_refusals_across_all_four_mobile_backends() {
        let tmp = TmpDir::new("probe");
        let vm_dir = tmp.0.join("vm");
        fs::create_dir_all(&vm_dir).unwrap();
        let non_exec = tmp.0.join("not-exec");
        fs::write(&non_exec, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        let exec_bin = tmp.0.join("tool");
        write_script(&exec_bin, "#!/bin/sh\nexit 0\n");

        // --- VphoneZone3 ---
        let dap: SocketAddr = "192.168.64.20:4711".parse().unwrap();
        let mut vcfg = VphoneConfig::new(vm_dir.clone(), "clean", dap, tmp.0.join("runs"));
        vcfg.binary = Some(exec_bin.clone());
        // Missing pf_anchor -> NetworkNotIsolated
        assert_eq!(
            VphoneZone3::new(vcfg.clone())
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Invalid pf_anchor -> NetworkNotIsolated
        assert_eq!(
            VphoneZone3::new(vcfg.clone().with_pf_anchor("-bad"))
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Wrong platform -> UnsupportedPlatform
        let vcfg = vcfg.with_pf_anchor("com.lyse/zone3-vphone");
        assert_eq!(
            VphoneZone3::new(vcfg.clone())
                .with_platform_override(false)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::UnsupportedPlatform
        );
        // Failed pf pre-check -> NetworkNotIsolated
        assert_eq!(
            VphoneZone3::new(vcfg.clone())
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| false)
                .probe()
                .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Invalid APFS snapshot name -> ImageUnavailable
        let mut bad_snap = vcfg.clone();
        bad_snap.apfs_snapshot = "-bad".into();
        assert_eq!(
            VphoneZone3::new(bad_snap)
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::ImageUnavailable
        );
        // Missing vm_dir -> ImageUnavailable
        let mut bad_vm = vcfg.clone();
        bad_vm.vm_dir = tmp.0.join("missing-vm");
        assert_eq!(
            VphoneZone3::new(bad_vm)
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::ImageUnavailable
        );
        // Non-executable / missing binary -> ToolUnavailable
        let mut bad_bin = vcfg.clone();
        bad_bin.binary = Some(non_exec.clone());
        assert_eq!(
            VphoneZone3::new(bad_bin)
                .with_platform_override(true)
                .with_pf_pre_verifier(|_, _| true)
                .probe()
                .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );

        // --- IosDeviceZone3 ---
        let udid = "00008110-001234567890001E";
        let icfg = IosDeviceConfig::new(udid, 4711, 4711, tmp.0.join("runs"))
            .with_iproxy_binary(exec_bin.clone())
            .with_deploy_binary(exec_bin.clone());
        // Missing operator_opt_in -> NotProvisioned
        assert_eq!(
            IosDeviceZone3::new(icfg.clone()).probe().unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Invalid UDID -> NotProvisioned
        assert_eq!(
            IosDeviceZone3::new(
                IosDeviceConfig::new("bad-udid", 4711, 4711, tmp.0.join("runs"))
                    .with_operator_opt_in(true)
                    .with_iproxy_binary(exec_bin.clone())
                    .with_deploy_binary(exec_bin.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Zero port -> NotProvisioned
        assert_eq!(
            IosDeviceZone3::new(
                IosDeviceConfig::new(udid, 0, 4711, tmp.0.join("runs"))
                    .with_operator_opt_in(true)
                    .with_iproxy_binary(exec_bin.clone())
                    .with_deploy_binary(exec_bin.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Missing deploy_binary -> ToolUnavailable
        assert_eq!(
            IosDeviceZone3::new(
                IosDeviceConfig::new(udid, 4711, 4711, tmp.0.join("runs"))
                    .with_operator_opt_in(true)
                    .with_iproxy_binary(exec_bin.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );
        // Non-executable deploy_binary -> ToolUnavailable
        assert_eq!(
            IosDeviceZone3::new(
                icfg.clone()
                    .with_operator_opt_in(true)
                    .with_deploy_binary(non_exec.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );
        // Missing / non-executable iproxy -> ToolUnavailable
        assert_eq!(
            IosDeviceZone3::new(
                icfg.clone()
                    .with_operator_opt_in(true)
                    .with_iproxy_binary(non_exec.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );

        // --- AndroidEmulatorZone3 (isolation + Avd & Cuttlefish) ---
        let good_sb = tmp.0.join("android-emu.sb");
        fs::write(
            &good_sb,
            "(version 1)\n(deny default)\n(allow network-bind (local ip \"127.0.0.1:*\"))\n(allow network-inbound (local ip \"127.0.0.1:*\"))\n",
        )
        .unwrap();
        let bad_sb = tmp.0.join("bad.sb");
        fs::write(
            &bad_sb,
            "(version 1)\n(deny default)\n(allow network-outbound (local ip \"localhost:*\"))\n",
        )
        .unwrap();
        let huge_sb = tmp.0.join("huge.sb");
        fs::write(
            &huge_sb,
            format!("(version 1)\n(deny default)\n; {}\n", "x".repeat(70 * 1024)),
        )
        .unwrap();
        let good_ip = tmp.0.join("ip-good");
        write_script(
            &good_ip,
            "#!/bin/sh\ncase \"$*\" in\n  *\"-o link show\"*) echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536' ;;\n  *\"-o route show\"*) echo '127.0.0.0/8 dev lo proto kernel' ;;\nesac\nexit 0\n",
        );
        let bad_link_ip = tmp.0.join("ip-bad-link");
        write_script(
            &bad_link_ip,
            "#!/bin/sh\ncase \"$*\" in\n  *\"-o link show\"*) echo '1: lo: <LOOPBACK,UP>'; echo '2: eth0: <BROADCAST,UP>' ;;\n  *\"-o route show\"*) echo '127.0.0.0/8 dev lo' ;;\nesac\nexit 0\n",
        );
        let bad_route_ip = tmp.0.join("ip-bad-route");
        write_script(
            &bad_route_ip,
            "#!/bin/sh\ncase \"$*\" in\n  *\"-o link show\"*) echo '1: lo: <LOOPBACK,UP>' ;;\n  *\"-o route show\"*) echo 'default via 10.0.2.2 dev eth0' ;;\nesac\nexit 0\n",
        );

        let base_avd = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                avd_name: "Pixel_8".into(),
                snapshot_name: None,
                adb_serial: "emulator-5554".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        );
        // S1: macOS without seatbelt_profile -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(base_avd.clone().with_sandbox_exec_binary(exec_bin.clone()))
                .with_os_override("macos")
                .probe()
                .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // S1: macOS with permissive seatbelt_profile -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_sandbox_exec_binary(exec_bin.clone())
                    .with_seatbelt_profile(bad_sb)
            )
            .with_os_override("macos")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // S1: macOS with oversized (> 64 KiB) seatbelt_profile -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_sandbox_exec_binary(exec_bin.clone())
                    .with_seatbelt_profile(huge_sb)
            )
            .with_os_override("macos")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // S1: macOS with non-executable sandbox-exec -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_sandbox_exec_binary(non_exec.clone())
                    .with_seatbelt_profile(good_sb.clone())
            )
            .with_os_override("macos")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // S1: Cuttlefish on macOS -> UnsupportedPlatform
        let cf_cfg = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Cuttlefish {
                cvd_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                home_dir: vm_dir.clone(),
                instance_num: 1,
                adb_serial: "127.0.0.1:6520".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_seatbelt_profile(good_sb.clone())
        .with_sandbox_exec_binary(exec_bin.clone())
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(cf_cfg.clone())
                .with_os_override("macos")
                .probe()
                .unwrap_err(),
            Zone3Refusal::UnsupportedPlatform
        );
        // Linux without netns -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(base_avd.clone().with_ip_binary(good_ip.clone()))
                .with_os_override("linux")
                .probe()
                .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Linux with invalid netns -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_netns("../bad")
                    .with_ip_binary(good_ip.clone())
            )
            .with_os_override("linux")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // S18: Linux netns with non-loopback link (`eth0`) -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_netns("lyse-z3")
                    .with_ip_binary(bad_link_ip)
            )
            .with_os_override("linux")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Linux netns with default route -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_netns("lyse-z3")
                    .with_ip_binary(bad_route_ip)
            )
            .with_os_override("linux")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );
        // Unsupported OS -> NetworkNotIsolated
        assert_eq!(
            AndroidEmulatorZone3::new(
                base_avd
                    .clone()
                    .with_seatbelt_profile(good_sb.clone())
                    .with_sandbox_exec_binary(exec_bin.clone())
                    .with_netns("lyse-z3")
                    .with_ip_binary(good_ip.clone())
            )
            .with_os_override("freebsd")
            .probe()
            .unwrap_err(),
            Zone3Refusal::NetworkNotIsolated
        );

        let avd_bad_name = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                avd_name: "-evil".into(),
                snapshot_name: None,
                adb_serial: "emulator-5554".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_seatbelt_profile(good_sb.clone())
        .with_sandbox_exec_binary(exec_bin.clone())
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(avd_bad_name).probe().unwrap_err(),
            Zone3Refusal::ImageUnavailable
        );
        // S16: AVD with invalid/odd console port serial -> NotProvisioned
        let avd_odd_port = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                avd_name: "Pixel_8".into(),
                snapshot_name: None,
                adb_serial: "emulator-5555".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_seatbelt_profile(good_sb.clone())
        .with_sandbox_exec_binary(exec_bin.clone())
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(avd_odd_port).probe().unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        let avd_bad_snap = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                avd_name: "Pixel_8".into(),
                snapshot_name: Some("../snap".into()),
                adb_serial: "emulator-5554".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_seatbelt_profile(good_sb.clone())
        .with_sandbox_exec_binary(exec_bin.clone())
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(avd_bad_snap).probe().unwrap_err(),
            Zone3Refusal::ImageUnavailable
        );
        let avd_missing_adb = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Avd {
                emulator_binary: Some(exec_bin.clone()),
                adb_binary: Some(non_exec.clone()),
                avd_name: "Pixel_8".into(),
                snapshot_name: None,
                adb_serial: "emulator-5554".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_seatbelt_profile(good_sb.clone())
        .with_sandbox_exec_binary(exec_bin.clone())
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(avd_missing_adb)
                .probe()
                .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );
        let cvd_missing_home = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Cuttlefish {
                cvd_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                home_dir: tmp.0.join("no-cvd-home"),
                instance_num: 1,
                adb_serial: "127.0.0.1:6520".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip.clone());
        assert_eq!(
            AndroidEmulatorZone3::new(cvd_missing_home)
                .with_os_override("linux")
                .probe()
                .unwrap_err(),
            Zone3Refusal::ImageUnavailable
        );
        let cvd_zero_instance = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Cuttlefish {
                cvd_binary: Some(exec_bin.clone()),
                adb_binary: Some(exec_bin.clone()),
                home_dir: vm_dir.clone(),
                instance_num: 0,
                adb_serial: "127.0.0.1:6520".into(),
                dap_port: 4711,
            },
            tmp.0.join("runs"),
        )
        .with_netns("lyse-z3")
        .with_ip_binary(good_ip);
        assert_eq!(
            AndroidEmulatorZone3::new(cvd_zero_instance)
                .with_os_override("linux")
                .probe()
                .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );

        // --- AndroidDeviceZone3 ---
        let adcfg = AndroidDeviceConfig::new("R3CN30ABCDE", 4711, tmp.0.join("runs"))
            .with_adb_binary(exec_bin.clone())
            .with_package_name("com.example.target");
        // Missing operator_opt_in -> NotProvisioned
        assert_eq!(
            AndroidDeviceZone3::new(adcfg.clone()).probe().unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Missing package_name -> NotProvisioned (S4)
        assert_eq!(
            AndroidDeviceZone3::new(
                AndroidDeviceConfig::new("R3CN30ABCDE", 4711, tmp.0.join("runs"))
                    .with_operator_opt_in(true)
                    .with_adb_binary(exec_bin.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Invalid serial -> NotProvisioned
        assert_eq!(
            AndroidDeviceZone3::new(
                AndroidDeviceConfig::new("-bad", 4711, tmp.0.join("runs"))
                    .with_operator_opt_in(true)
                    .with_package_name("com.example.target")
                    .with_adb_binary(exec_bin.clone())
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Invalid package_name -> NotProvisioned
        assert_eq!(
            AndroidDeviceZone3::new(
                adcfg
                    .clone()
                    .with_operator_opt_in(true)
                    .with_package_name("com.bad;rm")
            )
            .probe()
            .unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        // Non-executable adb -> ToolUnavailable
        assert_eq!(
            AndroidDeviceZone3::new(adcfg.with_operator_opt_in(true).with_adb_binary(non_exec))
                .probe()
                .unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );
    }

    #[test]
    fn vphone_launch_rpc_and_revert_on_drop_and_post_launch_pf_failure() {
        let tmp = TmpDir::new("vphone");
        let vm_dir = tmp.0.join("vm");
        fs::create_dir_all(&vm_dir).unwrap();
        let log_file = tmp.0.join("vphone.log");
        let installed_exec =
            "/var/containers/Bundle/Application/11111111-2222-3333-4444-555555555555/Demo.app/Demo";
        let vphone_bin = tmp.0.join("vphone-cli");
        write_script(
            &vphone_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$1\" = \"start\" ]; then\n  sleep 30\nfi\nif [ \"$1\" = \"install\" ]; then\n  echo \"{installed_exec}\"\nfi\nexit 0\n",
                log_file.display()
            ),
        );

        let sock = tmp.0.join("vphoned.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let rpc_seen = Arc::new(AtomicBool::new(false));
        let rpc_seen_srv = Arc::clone(&rpc_seen);
        let srv = thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            rpc_seen_srv.store(true, Ordering::SeqCst);
        });

        let dap: SocketAddr = "192.168.64.20:4711".parse().unwrap();
        let run_root = tmp.0.join("runs");
        let cfg = VphoneConfig::new(vm_dir.clone(), "clean-ios-18", dap, run_root.clone())
            .with_pf_anchor("com.lyse/zone3-vphone")
            .with_vphoned_sock(sock.clone())
            .with_binary(vphone_bin.clone());
        let backend = VphoneZone3::new(cfg.clone())
            .with_platform_override(true)
            .with_pf_pre_verifier(|anchor, addr| {
                anchor == "com.lyse/zone3-vphone" && addr.port() == 4711
            })
            .with_pf_post_verifier(|anchor, addr| {
                anchor == "com.lyse/zone3-vphone" && addr.port() == 4711
            });

        let proof = backend.probe().unwrap();
        assert_eq!(proof.backend, TraceBackendKind::Vphone);
        assert_inv_3_1(proof.evidence);
        assert_eq!(backend.max_concurrency(), 1);
        assert!(backend.supports(Zone3Target::IosApp(GuestArch::Aarch64)));
        assert!(!backend.supports(Zone3Target::MacosMachO(GuestArch::Aarch64)));
        assert!(!backend.supports(Zone3Target::AndroidApk(Some(GuestArch::Aarch64))));

        let (sample, sha) = make_sample(&tmp.0, "app.ipa", b"PK\x03\x04fake-ipa-bundle");
        let spec = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "0123456789abcdef".into(),
            expected_package_sha256: None,
        };

        let vm = backend.launch(&spec).unwrap();
        assert_eq!(vm.backend(), TraceBackendKind::Vphone);
        assert_eq!(vm.endpoint(), &DapEndpoint::Tcp(dap));
        assert_eq!(vm.guest_program(), installed_exec);
        assert_eq!(vm.attach_pid(), None);
        assert!(backend.verify_post_launch_isolation().is_ok());
        srv.join().unwrap();
        assert!(rpc_seen.load(Ordering::SeqCst));
        let run_dir = run_root.join(&spec.run_id);
        assert!(run_dir.is_dir());

        // Wait briefly for the background `vphone-cli start` script to log its invocation.
        for _ in 0..50 {
            if log_file.is_file()
                && fs::read_to_string(&log_file)
                    .unwrap_or_default()
                    .lines()
                    .any(|l| l.starts_with("start "))
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        drop(vm);
        assert!(!run_dir.exists(), "run_dir must be removed on drop");

        let lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(
            lines.len(),
            4,
            "expected start, install, stop, snapshot revert: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| {
                l == &format!("start --vm {} --snapshot clean-ios-18", vm_dir.display())
            })
        );
        assert!(lines.iter().any(|l| {
            l.starts_with(&format!("install --vm {} --ipa ", vm_dir.display()))
                && l.ends_with("/target.ipa")
        }));
        assert_eq!(lines[2], format!("stop --vm {}", vm_dir.display()));
        assert_eq!(
            lines[3],
            format!(
                "snapshot revert --vm {} --name clean-ios-18",
                vm_dir.display()
            )
        );

        // S25: `vphone-cli install` failure must kill & revert VM and remove run_dir.
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&log_file);
        let fail_install_bin = tmp.0.join("vphone-cli-fail-install");
        write_script(
            &fail_install_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$1\" = \"start\" ]; then\n  sleep 30\nfi\nif [ \"$1\" = \"install\" ]; then\n  exit 7\nfi\nexit 0\n",
                log_file.display()
            ),
        );
        let mut fail_install_cfg = cfg.clone();
        fail_install_cfg.binary = Some(fail_install_bin);
        fail_install_cfg.vphoned_sock = None;
        let fail_install_backend = VphoneZone3::new(fail_install_cfg)
            .with_platform_override(true)
            .with_pf_pre_verifier(|_, _| true)
            .with_pf_post_verifier(|_, _| true);
        let spec_install = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "1122334455667788".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            fail_install_backend.launch(&spec_install).unwrap_err(),
            Zone3Error::ToolFailed(1)
        );
        assert!(!run_root.join(&spec_install.run_id).exists());
        let install_fail_lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            install_fail_lines
                .iter()
                .any(|l| l == &format!("stop --vm {}", vm_dir.display()))
        );
        assert!(install_fail_lines.iter().any(|l| {
            l == &format!(
                "snapshot revert --vm {} --name clean-ios-18",
                vm_dir.display()
            )
        }));

        // S25: Invalid stdout executable path from `vphone-cli install` must fail closed & revert.
        let _ = fs::remove_file(&log_file);
        let bad_out_bin = tmp.0.join("vphone-cli-bad-out");
        write_script(
            &bad_out_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$1\" = \"start\" ]; then\n  sleep 30\nfi\nif [ \"$1\" = \"install\" ]; then\n  echo \"/var/../evil/App\"\nfi\nexit 0\n",
                log_file.display()
            ),
        );
        let mut bad_out_cfg = cfg.clone();
        bad_out_cfg.binary = Some(bad_out_bin);
        bad_out_cfg.vphoned_sock = None;
        let bad_out_backend = VphoneZone3::new(bad_out_cfg)
            .with_platform_override(true)
            .with_pf_pre_verifier(|_, _| true)
            .with_pf_post_verifier(|_, _| true);
        let spec_bad_out = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "1122334455667799".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            bad_out_backend.launch(&spec_bad_out).unwrap_err(),
            Zone3Error::ToolFailed(2)
        );
        assert!(!run_root.join(&spec_bad_out.run_id).exists());

        // Post-launch `pf` failure inside `launch()` must kill VM, revert snapshot,
        // remove run_dir, and fail closed with NetworkNotIsolated.
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&log_file);
        let mut no_sock_cfg = cfg.clone();
        no_sock_cfg.vphoned_sock = None;
        let failing_backend = VphoneZone3::new(no_sock_cfg)
            .with_platform_override(true)
            .with_pf_pre_verifier(|_, _| true)
            .with_pf_post_verifier(|_, _| false);
        let spec2 = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "fedcba9876543210".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            failing_backend.launch(&spec2).unwrap_err(),
            Zone3Error::Refused(Zone3Refusal::NetworkNotIsolated)
        );
        assert!(
            !run_root.join(&spec2.run_id).exists(),
            "run_dir must be cleaned up when post-launch pf verification fails"
        );
        let post_fail_lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            post_fail_lines
                .iter()
                .any(|l| l == &format!("stop --vm {}", vm_dir.display()))
        );
        assert!(post_fail_lines.iter().any(|l| {
            l == &format!(
                "snapshot revert --vm {} --name clean-ios-18",
                vm_dir.display()
            )
        }));

        // S19: When `vphoned_sock` is configured and never becomes connectable before the
        // deadline, `launch()` MUST fail closed and revert the VM (never silently skip!).
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&log_file);
        let timeout_cfg = cfg
            .clone()
            .with_vphoned_sock(sock.clone())
            .with_vphoned_ready_timeout(Duration::from_millis(150));
        let timeout_backend = VphoneZone3::new(timeout_cfg)
            .with_platform_override(true)
            .with_pf_pre_verifier(|_, _| true)
            .with_pf_post_verifier(|_, _| true);
        let spec_timeout = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "2233445566778899".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            timeout_backend.launch(&spec_timeout).unwrap_err(),
            Zone3Error::ToolFailed(12)
        );
        assert!(!run_root.join(&spec_timeout.run_id).exists());
        let timeout_lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            timeout_lines
                .iter()
                .any(|l| l == &format!("stop --vm {}", vm_dir.display()))
        );

        // S19: When `vphoned_sock` appears shortly after VM start, `launch()` waits and succeeds.
        let _ = fs::remove_file(&sock);
        let delayed_sock = sock.clone();
        let delayed_srv = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            let listener = UnixListener::bind(&delayed_sock).unwrap();
            let (_s, _) = listener.accept().unwrap();
        });
        let delayed_backend = VphoneZone3::new(
            cfg.with_vphoned_sock(sock.clone())
                .with_vphoned_ready_timeout(Duration::from_secs(3)),
        )
        .with_platform_override(true)
        .with_pf_pre_verifier(|_, _| true)
        .with_pf_post_verifier(|_, _| true);
        let spec_delayed = DetonationSpec {
            sample,
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "33445566778899aa".into(),
            expected_package_sha256: None,
        };
        let delayed_vm = delayed_backend.launch(&spec_delayed).unwrap();
        delayed_srv.join().unwrap();
        drop(delayed_vm);

        // JSON-RPC error or `"ok": false` from `vphoned` must fail closed without leaking response text.
        let _ = fs::remove_file(&sock);
        let err_listener = UnixListener::bind(&sock).unwrap();
        let err_srv = thread::spawn(move || {
            let (mut s, _) = err_listener.accept().unwrap();
            let mut b = [0u8; 1];
            while s.read(&mut b).unwrap() == 1 {
                if b[0] == b'\n' {
                    break;
                }
            }
            s.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"SECRET_PATH\"}}\n",
            )
            .unwrap();
        });
        let err = send_vphoned_install_rpc(
            &sock,
            Path::new(installed_exec),
            "0123456789abcdef",
            Duration::from_secs(2),
        )
        .unwrap_err();
        err_srv.join().unwrap();
        assert!(matches!(err, Zone3Error::ToolFailed(_)));
        assert!(
            !err.to_string().contains("SECRET_PATH"),
            "INV-RED-5: error display must never leak RPC message"
        );

        let _ = fs::remove_file(&sock);
        let ok_false_listener = UnixListener::bind(&sock).unwrap();
        let ok_false_srv = thread::spawn(move || {
            let (mut s, _) = ok_false_listener.accept().unwrap();
            let mut b = [0u8; 1];
            while s.read(&mut b).unwrap() == 1 {
                if b[0] == b'\n' {
                    break;
                }
            }
            s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":false}}\n")
                .unwrap();
        });
        let err_false = send_vphoned_install_rpc(
            &sock,
            Path::new(installed_exec),
            "0123456789abcdef",
            Duration::from_secs(2),
        )
        .unwrap_err();
        ok_false_srv.join().unwrap();
        assert_eq!(err_false, Zone3Error::ToolFailed(11));
    }

    #[test]
    fn ios_device_launch_deploys_sample_spawns_iproxy_and_cleans_up_on_drop() {
        let tmp = TmpDir::new("iosdev");
        let log_file = tmp.0.join("iproxy.log");
        let deploy_log = tmp.0.join("deploy.log");
        let iproxy_bin = tmp.0.join("iproxy");
        let deploy_bin = tmp.0.join("ios-deploy");
        write_script(
            &iproxy_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nsleep 30\n",
                log_file.display()
            ),
        );
        let installed_exec = "/var/containers/Bundle/Application/AAAA-BBBB/DevApp.app/DevApp";
        write_script(
            &deploy_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$3\" = \"--install\" ]; then\n  echo \"{installed_exec}\"\nfi\nexit 0\n",
                deploy_log.display()
            ),
        );

        let udid = "00008110-001234567890001E";
        let run_root = tmp.0.join("runs");
        let cfg = IosDeviceConfig::new(udid, 14711, 4711, run_root.clone())
            .with_operator_opt_in(true)
            .with_iproxy_binary(iproxy_bin.clone())
            .with_deploy_binary(deploy_bin);
        let backend = IosDeviceZone3::new(cfg);

        assert!(backend.supports(Zone3Target::IosApp(GuestArch::Aarch64)));
        assert!(!backend.supports(Zone3Target::MacosMachO(GuestArch::Aarch64)));

        let proof = backend.probe().unwrap();
        assert_eq!(proof.backend, TraceBackendKind::IosDevice);
        assert_inv_3_1(proof.evidence);

        let (sample, sha) = make_sample(&tmp.0, "dev.ipa", b"PK\x03\x04dev-signed-ipa");
        let spec = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "aabbccdd11223344".into(),
            expected_package_sha256: None,
        };
        let vm = backend.launch(&spec).unwrap();
        assert_eq!(vm.backend(), TraceBackendKind::IosDevice);
        assert_eq!(
            vm.endpoint(),
            &DapEndpoint::Tcp("127.0.0.1:14711".parse().unwrap())
        );
        assert_eq!(vm.guest_program(), installed_exec);
        assert_eq!(vm.attach_pid(), None);
        let pid = vm.pid().expect("iproxy child pid");
        let run_dir = run_root.join(&spec.run_id);
        assert!(run_dir.is_dir());

        // Wait briefly for script to write its invocation line before killing it.
        for _ in 0..50 {
            if log_file.is_file() && fs::metadata(&log_file).unwrap().len() > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        drop(vm);
        assert!(!run_dir.exists(), "run_dir must be removed on drop");
        let alive = Command::new("/bin/sh")
            .args(["-c", &format!("kill -0 {pid} 2>/dev/null")])
            .status()
            .unwrap();
        assert!(!alive.success(), "iproxy must be killed and reaped on drop");

        let logged = fs::read_to_string(&log_file).unwrap();
        assert_eq!(logged.trim(), format!("14711:4711 --udid {udid}"));

        let deploy_lines: Vec<String> = fs::read_to_string(&deploy_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(
            deploy_lines.len(),
            2,
            "expected install and uninstall-run deploy invocations: {deploy_lines:?}"
        );
        assert!(deploy_lines[0].starts_with(&format!("--udid {udid} --install ")));
        assert!(deploy_lines[0].ends_with("/target.ipa --run-id aabbccdd11223344"));
        assert_eq!(
            deploy_lines[1],
            format!("--udid {udid} --uninstall-run aabbccdd11223344")
        );

        // S27: Failed deploy `--install` fails closed AND STILL runs `--uninstall-run`
        // because revert was registered BEFORE invoking `--install`.
        let fail_deploy_log = tmp.0.join("deploy-fail.log");
        let fail_deploy = tmp.0.join("ios-deploy-fail");
        write_script(
            &fail_deploy,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$3\" = \"--install\" ]; then exit 1; fi\nexit 0\n",
                fail_deploy_log.display()
            ),
        );
        let fail_backend = IosDeviceZone3::new(
            IosDeviceConfig::new(udid, 14711, 4711, run_root.clone())
                .with_operator_opt_in(true)
                .with_iproxy_binary(iproxy_bin.clone())
                .with_deploy_binary(fail_deploy),
        );
        let spec_fail = DetonationSpec {
            sample: sample.clone(),
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "11223344aabbccdd".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            fail_backend.launch(&spec_fail).unwrap_err(),
            Zone3Error::ToolFailed(1)
        );
        assert!(!run_root.join(&spec_fail.run_id).exists());
        let fail_deploy_lines: Vec<String> = fs::read_to_string(&fail_deploy_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            fail_deploy_lines
                .iter()
                .any(|l| l == &format!("--udid {udid} --uninstall-run 11223344aabbccdd")),
            "S27: expected --uninstall-run on failed --install, got {fail_deploy_lines:?}"
        );

        // S25: Empty / invalid stdout from `--install` fails closed AND runs `--uninstall-run`.
        let bad_out_log = tmp.0.join("deploy-bad-out.log");
        let bad_out_deploy = tmp.0.join("ios-deploy-bad-out");
        write_script(
            &bad_out_deploy,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$3\" = \"--install\" ]; then echo \"relative/not-abs\"; fi\nexit 0\n",
                bad_out_log.display()
            ),
        );
        let bad_out_backend = IosDeviceZone3::new(
            IosDeviceConfig::new(udid, 14711, 4711, run_root.clone())
                .with_operator_opt_in(true)
                .with_iproxy_binary(iproxy_bin)
                .with_deploy_binary(bad_out_deploy),
        );
        let spec_bad = DetonationSpec {
            sample,
            sample_sha256: sha,
            target: Zone3Target::IosApp(GuestArch::Aarch64),
            run_id: "55667788aabbccdd".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            bad_out_backend.launch(&spec_bad).unwrap_err(),
            Zone3Error::ToolFailed(2)
        );
        assert!(!run_root.join(&spec_bad.run_id).exists());
        let bad_out_lines: Vec<String> = fs::read_to_string(&bad_out_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            bad_out_lines
                .iter()
                .any(|l| l == &format!("--udid {udid} --uninstall-run 55667788aabbccdd"))
        );
    }

    /// `false` inside the macOS Nix Seatbelt build sandbox, where `network-bind` on
    /// loopback TCP sockets returns `PermissionDenied`.
    fn loopback_tcp_bind_permitted() -> bool {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(l) => {
                drop(l);
                true
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => false,
            Err(_) => true,
        }
    }

    /// Run `launch` on each even AVD console port in `5554..=5682` (except `skip`) until one
    /// returns something other than `Io(AddrInUse)`, and return that port with its result.
    ///
    /// The test never binds a candidate port before `launch()` probes it, so a parallel
    /// test's `fork()` cannot hold an inherited `FD_CLOEXEC` copy of it at probe time. The S16
    /// probe fails closed before `run_dir` exists or the emulator spawns, so skipping a busy
    /// port leaves nothing behind.
    fn launch_on_free_avd_port<T>(
        skip: &[u16],
        mut launch: impl FnMut(u16) -> Result<T, Zone3Error>,
    ) -> (u16, Result<T, Zone3Error>) {
        for port in (5554..=5682).step_by(2).filter(|p| !skip.contains(p)) {
            match launch(port) {
                Err(Zone3Error::Io(std::io::ErrorKind::AddrInUse)) => continue,
                other => return (port, other),
            }
        }
        panic!("no free even AVD console port in 5554..=5682");
    }

    #[test]
    fn android_emulator_avd_launch_isolation_and_revert_order() {
        if !loopback_tcp_bind_permitted() {
            return;
        }
        let tmp = TmpDir::new("avd");
        let sb_log = tmp.0.join("sandbox.log");
        let emu_log = tmp.0.join("emu.log");
        let adb_log = tmp.0.join("adb.log");
        let boot_flag = tmp.0.join("boot.flag");
        let pkg_flag = tmp.0.join("pkg.flag");

        let sb_profile_text = "(version 1)\n(deny default)\n(allow network-bind (local ip \"127.0.0.1:*\"))\n(allow network-inbound (local ip \"127.0.0.1:*\"))\n";
        let sb_profile = tmp.0.join("android-emu.sb");
        fs::write(&sb_profile, sb_profile_text).unwrap();

        let sandbox_bin = tmp.0.join("sandbox-exec");
        write_script(
            &sandbox_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"--\" ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n",
                sb_log.display()
            ),
        );
        let emu_bin = tmp.0.join("emulator");
        write_script(
            &emu_bin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nsleep 30\n",
                emu_log.display()
            ),
        );
        // S15 + S17: stub adb returns "" on first `getprop sys.boot_completed`, then "1";
        // tracks installed packages before/after `install -r`, resolves activity, returns PID.
        let adb_bin = tmp.0.join("adb");
        write_script(
            &adb_bin,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"getprop\" ] && [ \"$5\" = \"sys.boot_completed\" ]; then\n\
                   if [ ! -f \"{}\" ]; then\n\
                     touch \"{}\"\n\
                     echo \"\"\n\
                   else\n\
                     echo \"1\"\n\
                   fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                   echo \"package:com.android.system\"\n\
                   if [ -f \"{}\" ]; then\n\
                     echo \"package:com.example.avdapp\"\n\
                   fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"install\" ]; then\n\
                   touch \"{}\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ] && [ \"$5\" = \"package\" ]; then\n\
                   echo \"priority=0 preferredOrder=0\"\n\
                   echo \"com.example.avdapp/.MainActivity\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then\n\
                   echo \"4242\"\n\
                   exit 0\n\
                 fi\n\
                 exit 0\n",
                adb_log.display(),
                boot_flag.display(),
                boot_flag.display(),
                pkg_flag.display(),
                pkg_flag.display(),
            ),
        );

        let arch = GuestArch::host().unwrap_or(GuestArch::Aarch64);
        let other_arch = match arch {
            GuestArch::Aarch64 => GuestArch::X86_64,
            GuestArch::X86_64 => GuestArch::Aarch64,
        };
        let run_root = tmp.0.join("runs");
        // Each launch gets its own console port, chosen by `launch_on_free_avd_port`.
        let avd_backend = |console_port: u16| {
            let cfg = AndroidEmulatorConfig::new(
                AndroidEmuEngine::Avd {
                    emulator_binary: Some(emu_bin.clone()),
                    adb_binary: Some(adb_bin.clone()),
                    avd_name: "Pixel_8_API_35".into(),
                    snapshot_name: Some("clean-boot".into()),
                    adb_serial: format!("emulator-{console_port}"),
                    dap_port: 15711,
                },
                run_root.clone(),
            )
            .with_arch(arch)
            .with_seatbelt_profile(sb_profile.clone())
            .with_sandbox_exec_binary(sandbox_bin.clone());
            AndroidEmulatorZone3::new(cfg).with_os_override("macos")
        };

        // S6 & S8: accepts AndroidApk(None) and AndroidApk(Some(arch)); rejects other arch and LinuxElf.
        // `supports()` and `probe()` only parse the console port and never bind it.
        let probe_backend = avd_backend(5554);
        assert!(
            probe_backend.supports(Zone3Target::from_format(TargetFormatIsa::AndroidApk).unwrap())
        );
        assert!(probe_backend.supports(Zone3Target::AndroidApk(Some(arch))));
        assert!(!probe_backend.supports(Zone3Target::AndroidApk(Some(other_arch))));
        assert!(!probe_backend.supports(Zone3Target::LinuxElf(arch)));

        let proof = probe_backend.probe().unwrap();
        assert_eq!(proof.backend, TraceBackendKind::AndroidEmulator);
        assert_inv_3_1(proof.evidence);

        let (apk, apk_sha) = make_sample(&tmp.0, "test.apk", b"PK\x03\x04fake-apk");
        let spec_apk = DetonationSpec {
            sample: apk.clone(),
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "1111222233334444".into(),
            expected_package_sha256: None,
        };
        let (console_port, launched) = launch_on_free_avd_port(&[], |port| {
            let backend = avd_backend(port);
            backend.launch(&spec_apk).map(|vm| (backend, vm))
        });
        let (backend, vm) = launched.unwrap();
        let serial = format!("emulator-{console_port}");
        assert_eq!(vm.backend(), TraceBackendKind::AndroidEmulator);
        assert_eq!(
            vm.endpoint(),
            &DapEndpoint::Tcp("127.0.0.1:15711".parse().unwrap())
        );
        assert_eq!(vm.guest_program(), "");
        assert_eq!(vm.attach_pid(), Some(4242));
        assert!(backend.verify_post_launch_isolation().is_ok());
        for _ in 0..50 {
            if emu_log.is_file() && fs::metadata(&emu_log).unwrap().len() > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        drop(vm);
        assert!(!run_root.join(&spec_apk.run_id).exists());

        // S1 & S26: macOS AVD launch wrapped in `<sandbox-exec> -p <profile_text> -- <emulator> ...`
        let sb_line = fs::read_to_string(&sb_log).unwrap();
        assert!(
            sb_line.starts_with(&format!("-p {sb_profile_text} -- {}", emu_bin.display())),
            "unexpected sandbox-exec invocation: {sb_line:?}"
        );
        // S16: `-port <console_port>` passed to emulator
        let emu_line = fs::read_to_string(&emu_log).unwrap();
        assert_eq!(
            emu_line.trim(),
            format!(
                "-avd Pixel_8_API_35 -port {console_port} -no-window -no-audio -no-boot-anim -no-snapshot-save -read-only -dns-server 127.0.0.1 -snapshot clean-boot"
            )
        );
        let adb_lines: Vec<String> = fs::read_to_string(&adb_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        // Expect: wait-for-device, getprop x2 (S17), pm list, install -r, pm list,
        // resolve-activity, am start -D (no -W, S23), pidof -s, forward tcp, forward --remove, am force-stop, emu kill.
        assert_eq!(
            adb_lines.len(),
            13,
            "unexpected adb sequence: {adb_lines:?}"
        );
        assert_eq!(adb_lines[0], format!("-s {serial} wait-for-device"));
        assert_eq!(
            adb_lines[1],
            format!("-s {serial} shell getprop sys.boot_completed")
        );
        assert_eq!(
            adb_lines[2],
            format!("-s {serial} shell getprop sys.boot_completed")
        );
        assert_eq!(adb_lines[3], format!("-s {serial} shell pm list packages"));
        assert!(adb_lines[4].starts_with(&format!("-s {serial} install -r ")));
        assert_eq!(adb_lines[5], format!("-s {serial} shell pm list packages"));
        assert_eq!(
            adb_lines[6],
            format!("-s {serial} shell cmd package resolve-activity --brief com.example.avdapp")
        );
        assert_eq!(
            adb_lines[7],
            format!("-s {serial} shell am start -D -n com.example.avdapp/.MainActivity")
        );
        assert_eq!(
            adb_lines[8],
            format!("-s {serial} shell pidof -s com.example.avdapp")
        );
        assert_eq!(
            adb_lines[9],
            format!("-s {serial} forward tcp:15711 tcp:15711")
        );
        assert_eq!(
            adb_lines[10],
            format!("-s {serial} forward --remove tcp:15711")
        );
        assert_eq!(
            adb_lines[11],
            format!("-s {serial} shell am force-stop com.example.avdapp")
        );
        assert_eq!(adb_lines[12], format!("-s {serial} emu kill"));

        // Post-launch isolation failure inside `launch()` kills/reverts immediately without installing.
        // It uses a console port other than `console_port`: the first launch bound and dropped
        // `console_port`, and a parallel test's `fork()` may still hold an inherited copy of it.
        let _ = fs::remove_file(&adb_log);
        let spec_post = DetonationSpec {
            sample: apk.clone(),
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "5555666677778888".into(),
            expected_package_sha256: None,
        };
        let (post_port, post_result) = launch_on_free_avd_port(&[console_port], |port| {
            avd_backend(port)
                .with_post_isolation_verifier(|_| false)
                .launch(&spec_post)
        });
        assert_eq!(
            post_result.unwrap_err(),
            Zone3Error::Refused(Zone3Refusal::NetworkNotIsolated)
        );
        assert!(!run_root.join(&spec_post.run_id).exists());
        let post_adb_lines: Vec<String> = fs::read_to_string(&adb_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(
            post_adb_lines,
            vec![format!("-s emulator-{post_port} emu kill")]
        );

        // S16: If the AVD console port is already in use, launch fails closed WITHOUT spawning emulator.
        // Occupy a port neither earlier launch probed, so the bind cannot collide with an
        // inherited copy of one of their probe sockets.
        let _ = fs::remove_file(&emu_log);
        let (busy_port, occupied) = (5554..=5682)
            .step_by(2)
            .filter(|p| *p != console_port && *p != post_port)
            .find_map(|p| {
                TcpListener::bind((Ipv4Addr::LOCALHOST, p))
                    .ok()
                    .map(|l| (p, l))
            })
            .expect("no free even AVD console port in 5554..=5682");
        let spec_busy = DetonationSpec {
            sample: apk,
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "2222333344445555".into(),
            expected_package_sha256: None,
        };
        assert_eq!(
            avd_backend(busy_port).launch(&spec_busy).unwrap_err(),
            Zone3Error::Io(std::io::ErrorKind::AddrInUse)
        );
        assert!(
            !emu_log.exists(),
            "emulator must not be spawned when console port is already in use"
        );
        assert!(!run_root.join(&spec_busy.run_id).exists());
        drop(occupied);
    }

    #[test]
    fn android_emulator_cuttlefish_launch_and_revert_order() {
        let tmp = TmpDir::new("cvd");
        let cvd_home = tmp.0.join("cvd-home");
        fs::create_dir_all(&cvd_home).unwrap();
        let log_file = tmp.0.join("ops.log");
        let pkg_flag = tmp.0.join("pkg.flag");
        let ip_bin = tmp.0.join("ip");
        let cvd_bin = tmp.0.join("cvd");
        let adb_bin = tmp.0.join("adb");

        // S14 + S18: Mock `ip` binary verifies `ip -o link show`, `ip -o route show`,
        // `ip -6 -o route show`, and executes wrapped `cvd` and `adb` commands while logging
        // every `ip netns exec` call.
        write_script(
            &ip_bin,
            &format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"netns\" ] && [ \"$2\" = \"exec\" ]; then\n\
                   ns=\"$3\"\n\
                   shift 3\n\
                   case \"$*\" in\n\
                     *\"-o link show\"*)\n\
                       echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN'\n\
                       exit 0\n\
                       ;;\n\
                     *\"-6 -o route show\"*)\n\
                       echo '::1 dev lo proto kernel metric 256'\n\
                       exit 0\n\
                       ;;\n\
                     *\"-o route show\"*)\n\
                       echo '127.0.0.0/8 dev lo proto kernel scope link src 127.0.0.1'\n\
                       exit 0\n\
                       ;;\n\
                   esac\n\
                   printf 'ip netns exec %s %s\\n' \"$ns\" \"$*\" >> \"{}\"\n\
                   exec \"$@\"\n\
                 fi\n\
                 exit 1\n",
                log_file.display()
            ),
        );
        write_script(
            &cvd_bin,
            &format!(
                "#!/bin/sh\nprintf 'cvd HOME=%s %s\\n' \"$HOME\" \"$*\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        );
        write_script(
            &adb_bin,
            &format!(
                "#!/bin/sh\n\
                 printf 'adb %s\\n' \"$*\" >> \"{}\"\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"getprop\" ]; then\n\
                   echo \"1\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                   echo \"package:com.android.system\"\n\
                   if [ -f \"{}\" ]; then\n\
                     echo \"package:com.example.cfapp\"\n\
                   fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"install\" ]; then\n\
                   touch \"{}\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then\n\
                   echo \"com.example.cfapp/.MainActivity\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then\n\
                   echo \"5353\"\n\
                   exit 0\n\
                 fi\n\
                 exit 0\n",
                log_file.display(),
                pkg_flag.display(),
                pkg_flag.display(),
            ),
        );

        let arch = GuestArch::host().unwrap_or(GuestArch::Aarch64);
        let run_root = tmp.0.join("runs");
        let cfg = AndroidEmulatorConfig::new(
            AndroidEmuEngine::Cuttlefish {
                cvd_binary: Some(cvd_bin.clone()),
                adb_binary: Some(adb_bin.clone()),
                home_dir: cvd_home.clone(),
                instance_num: 2,
                adb_serial: "127.0.0.1:6521".into(),
                dap_port: 16711,
            },
            run_root.clone(),
        )
        .with_arch(arch)
        .with_netns("lyse-z3")
        .with_ip_binary(ip_bin);
        let backend = AndroidEmulatorZone3::new(cfg).with_os_override("linux");
        let proof = backend.probe().unwrap();
        assert_eq!(proof.backend, TraceBackendKind::AndroidEmulator);
        assert_inv_3_1(proof.evidence);

        let (apk, sha) = make_sample(&tmp.0, "cf.apk", b"PK\x03\x04cf-apk");
        let spec = DetonationSpec {
            sample: apk,
            sample_sha256: sha,
            target: Zone3Target::AndroidApk(Some(arch)),
            run_id: "9999aaaabbbbcccc".into(),
            expected_package_sha256: None,
        };
        let expected_run_dir = run_root.join(&spec.run_id);
        let expected_dap_sock = expected_run_dir.join("dap.sock");

        let vm = backend.launch(&spec).unwrap();
        // S14 & S22: Linux netns exposes DAP via `DapEndpoint::Unix(run_dir/dap.sock)` and empty guest_program.
        assert_eq!(vm.endpoint(), &DapEndpoint::Unix(expected_dap_sock.clone()));
        assert_eq!(vm.guest_program(), "");
        assert_eq!(vm.attach_pid(), Some(5353));
        drop(vm);
        assert!(!expected_run_dir.exists());

        let lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        // Every `cvd` and `adb` invocation MUST be immediately preceded by `ip netns exec lyse-z3`.
        assert_eq!(
            lines.len() % 2,
            0,
            "every command must be paired with an ip netns exec wrapper: {lines:?}"
        );
        let mut wrapped_count = 0usize;
        for pair in lines.as_chunks::<2>().0 {
            assert!(
                pair[0].starts_with("ip netns exec lyse-z3 "),
                "command was not wrapped in ip netns exec: {pair:?}"
            );
            wrapped_count += 1;
        }
        // Expect 13 wrapped commands:
        // cvd start, wait-for-device, getprop, pm list, install, pm list, resolve-activity,
        // am start -D, pidof, forward localfilesystem, forward --remove, am force-stop, cvd stop.
        assert_eq!(wrapped_count, 13, "unexpected wrapped sequence: {lines:?}");

        let raw_cmds: Vec<&str> = lines
            .iter()
            .skip(1)
            .step_by(2)
            .map(String::as_str)
            .collect();
        assert_eq!(
            raw_cmds[0],
            format!(
                "cvd HOME={} start --daemon --resume=false --base_instance_num=2 --start_webrtc=false --report_anonymous_usage_stats=n",
                cvd_home.display()
            )
        );
        assert_eq!(raw_cmds[1], "adb -s 127.0.0.1:6521 wait-for-device");
        assert_eq!(
            raw_cmds[2],
            "adb -s 127.0.0.1:6521 shell getprop sys.boot_completed"
        );
        assert_eq!(raw_cmds[3], "adb -s 127.0.0.1:6521 shell pm list packages");
        assert!(raw_cmds[4].starts_with("adb -s 127.0.0.1:6521 install -r "));
        assert_eq!(raw_cmds[5], "adb -s 127.0.0.1:6521 shell pm list packages");
        assert_eq!(
            raw_cmds[6],
            "adb -s 127.0.0.1:6521 shell cmd package resolve-activity --brief com.example.cfapp"
        );
        assert_eq!(
            raw_cmds[7],
            "adb -s 127.0.0.1:6521 shell am start -D -n com.example.cfapp/.MainActivity"
        );
        assert_eq!(
            raw_cmds[8],
            "adb -s 127.0.0.1:6521 shell pidof -s com.example.cfapp"
        );
        assert_eq!(
            raw_cmds[9],
            format!(
                "adb -s 127.0.0.1:6521 forward localfilesystem:{} tcp:16711",
                expected_dap_sock.display()
            )
        );
        assert_eq!(
            raw_cmds[10],
            format!(
                "adb -s 127.0.0.1:6521 forward --remove localfilesystem:{}",
                expected_dap_sock.display()
            )
        );
        assert_eq!(
            raw_cmds[11],
            "adb -s 127.0.0.1:6521 shell am force-stop com.example.cfapp"
        );
        assert_eq!(
            raw_cmds[12],
            format!("cvd HOME={} stop --base_instance_num=2", cvd_home.display())
        );
    }

    #[test]
    fn android_device_launch_stages_target_verifies_pm_path_and_reverts() {
        let tmp = TmpDir::new("anddev");
        let log_file = tmp.0.join("adb.log");
        let pkg_flag = tmp.0.join("pkg.flag");
        let adb_bin = tmp.0.join("adb");
        write_script(
            &adb_bin,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                   echo \"package:com.android.system\"\n\
                   if [ -f \"{}\" ]; then\n\
                     echo \"package:com.example.target\"\n\
                   fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"install\" ]; then\n\
                   touch \"{}\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then\n\
                   echo \"com.example.target/.EntryActivity\"\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then\n\
                   echo \"6464\"\n\
                   exit 0\n\
                 fi\n\
                 exit 0\n",
                log_file.display(),
                pkg_flag.display(),
                pkg_flag.display(),
            ),
        );

        let run_root = tmp.0.join("runs");
        let cfg = AndroidDeviceConfig::new("R3CN30ABCDE", 17711, run_root.clone())
            .with_operator_opt_in(true)
            .with_package_name("com.example.target")
            .with_arch(GuestArch::Aarch64)
            .with_adb_binary(adb_bin);
        let backend = AndroidDeviceZone3::new(cfg);

        // S6 & S8: aarch64 AndroidDeviceZone3 supports `from_format(AndroidApk)` (arch-agnostic)
        // regardless of host arch, rejects mismatched explicit arch, and rejects LinuxElf.
        assert!(backend.supports(Zone3Target::from_format(TargetFormatIsa::AndroidApk).unwrap()));
        assert!(backend.supports(Zone3Target::AndroidApk(Some(GuestArch::Aarch64))));
        assert!(!backend.supports(Zone3Target::AndroidApk(Some(GuestArch::X86_64))));
        assert!(!backend.supports(Zone3Target::LinuxElf(GuestArch::Aarch64)));

        let proof = backend.probe().unwrap();
        assert_eq!(proof.backend, TraceBackendKind::AndroidDevice);
        assert_inv_3_1(proof.evidence);

        let (apk, apk_sha) = make_sample(&tmp.0, "dev.apk", b"PK\x03\x04dev-apk");
        let pkg_sha = Some(Sha256::digest(b"com.example.target"));
        let spec_apk = DetonationSpec {
            sample: apk.clone(),
            sample_sha256: apk_sha,
            target: Zone3Target::from_format(TargetFormatIsa::AndroidApk).unwrap(),
            run_id: "deadbeef01234567".into(),
            expected_package_sha256: pkg_sha,
        };
        let vm = backend.launch(&spec_apk).unwrap();
        assert_eq!(vm.backend(), TraceBackendKind::AndroidDevice);
        assert_eq!(
            vm.endpoint(),
            &DapEndpoint::Tcp("127.0.0.1:17711".parse().unwrap())
        );
        assert_eq!(vm.guest_program(), "");
        assert_eq!(vm.attach_pid(), Some(6464));
        drop(vm);
        assert!(!run_root.join(&spec_apk.run_id).exists());

        let lines: Vec<String> = fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(lines.len(), 10, "unexpected adb sequence: {lines:?}");
        assert_eq!(lines[0], "-s R3CN30ABCDE shell pm list packages");
        assert!(lines[1].starts_with("-s R3CN30ABCDE install -r "));
        assert_eq!(lines[2], "-s R3CN30ABCDE shell pm list packages");
        assert_eq!(
            lines[3],
            "-s R3CN30ABCDE shell cmd package resolve-activity --brief com.example.target"
        );
        assert_eq!(
            lines[4],
            "-s R3CN30ABCDE shell am start -D -n com.example.target/.EntryActivity"
        );
        assert_eq!(lines[5], "-s R3CN30ABCDE shell pidof -s com.example.target");
        assert_eq!(lines[6], "-s R3CN30ABCDE forward tcp:17711 tcp:17711");
        assert_eq!(lines[7], "-s R3CN30ABCDE forward --remove tcp:17711");
        assert_eq!(
            lines[8],
            "-s R3CN30ABCDE shell am force-stop com.example.target"
        );
        assert_eq!(lines[9], "-s R3CN30ABCDE uninstall com.example.target");

        // S28: Missing or mismatched `expected_package_sha256` fails closed with
        // `BackendMismatch` BEFORE invoking `adb` at all.
        let s28_log = tmp.0.join("adb-s28.log");
        let adb_s28 = tmp.0.join("adb-s28");
        write_script(
            &adb_s28,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                s28_log.display()
            ),
        );
        let s28_backend = AndroidDeviceZone3::new(
            AndroidDeviceConfig::new("R3CN30ABCDE", 17715, run_root.clone())
                .with_operator_opt_in(true)
                .with_package_name("com.example.target")
                .with_arch(GuestArch::Aarch64)
                .with_adb_binary(adb_s28),
        );
        for (bad_hash, run_id) in [
            (None, "aaaa000011112222"),
            (Some(Sha256::digest(b"com.other.app")), "bbbb000011112222"),
        ] {
            let spec_bad_pkg = DetonationSpec {
                sample: apk.clone(),
                sample_sha256: apk_sha,
                target: Zone3Target::AndroidApk(None),
                run_id: run_id.into(),
                expected_package_sha256: bad_hash,
            };
            assert_eq!(
                s28_backend.launch(&spec_bad_pkg).unwrap_err(),
                Zone3Error::Refused(Zone3Refusal::BackendMismatch)
            );
            assert!(!run_root.join(run_id).exists());
            assert!(
                !s28_log.exists(),
                "S28: adb must NOT be invoked when expected_package_sha256 is missing/mismatched"
            );
        }

        // S4 subtest 1: If `package_name` is already installed BEFORE install, fail closed
        // without touching the device (never install or uninstall operator's existing app!).
        let pre_log = tmp.0.join("adb-pre.log");
        let adb_pre = tmp.0.join("adb-pre");
        write_script(
            &adb_pre,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\necho \"package:com.example.target\"\nexit 0\n",
                pre_log.display()
            ),
        );
        let pre_backend = AndroidDeviceZone3::new(
            AndroidDeviceConfig::new("R3CN30ABCDE", 17712, run_root.clone())
                .with_operator_opt_in(true)
                .with_package_name("com.example.target")
                .with_arch(GuestArch::Aarch64)
                .with_adb_binary(adb_pre),
        );
        let spec_pre = DetonationSpec {
            sample: apk.clone(),
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "1111aaaa2222bbbb".into(),
            expected_package_sha256: pkg_sha,
        };
        assert_eq!(
            pre_backend.launch(&spec_pre).unwrap_err(),
            Zone3Error::ToolFailed(2)
        );
        assert!(!run_root.join(&spec_pre.run_id).exists());
        let pre_lines: Vec<String> = fs::read_to_string(&pre_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(pre_lines, vec!["-s R3CN30ABCDE shell pm list packages"]);

        // S4 subtest 2: If `adb install -r` fails, `am force-stop` and `uninstall` STILL
        // run because revert steps were registered BEFORE calling `install`.
        let inst_fail_log = tmp.0.join("adb-inst-fail.log");
        let adb_inst_fail = tmp.0.join("adb-inst-fail");
        write_script(
            &adb_inst_fail,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nif [ \"$3\" = \"install\" ]; then exit 1; fi\nexit 0\n",
                inst_fail_log.display()
            ),
        );
        let inst_fail_backend = AndroidDeviceZone3::new(
            AndroidDeviceConfig::new("R3CN30ABCDE", 17713, run_root.clone())
                .with_operator_opt_in(true)
                .with_package_name("com.example.target")
                .with_arch(GuestArch::Aarch64)
                .with_adb_binary(adb_inst_fail),
        );
        let spec_inst = DetonationSpec {
            sample: apk.clone(),
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "3333cccc4444dddd".into(),
            expected_package_sha256: pkg_sha,
        };
        assert_eq!(
            inst_fail_backend.launch(&spec_inst).unwrap_err(),
            Zone3Error::ToolFailed(3)
        );
        let inst_lines: Vec<String> = fs::read_to_string(&inst_fail_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            inst_lines
                .iter()
                .any(|l| l == "-s R3CN30ABCDE shell am force-stop com.example.target")
        );
        assert!(
            inst_lines
                .iter()
                .any(|l| l == "-s R3CN30ABCDE uninstall com.example.target")
        );

        // S4 subtest 3: If APK installs a mismatched package (`com.unexpected.pkg`), force-stop
        // and uninstall BOTH the unexpected package and configured package before failing closed.
        let mismatch_log = tmp.0.join("adb-mismatch.log");
        let mismatch_flag = tmp.0.join("mismatch.flag");
        let adb_mismatch = tmp.0.join("adb-mismatch");
        write_script(
            &adb_mismatch,
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ]; then\n\
                   if [ -f \"{}\" ]; then echo \"package:com.unexpected.pkg\"; fi\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$3\" = \"install\" ]; then touch \"{}\"; exit 0; fi\n\
                 exit 0\n",
                mismatch_log.display(),
                mismatch_flag.display(),
                mismatch_flag.display(),
            ),
        );
        let mismatch_backend = AndroidDeviceZone3::new(
            AndroidDeviceConfig::new("R3CN30ABCDE", 17714, run_root.clone())
                .with_operator_opt_in(true)
                .with_package_name("com.example.target")
                .with_arch(GuestArch::Aarch64)
                .with_adb_binary(adb_mismatch),
        );
        let spec_fail = DetonationSpec {
            sample: apk,
            sample_sha256: apk_sha,
            target: Zone3Target::AndroidApk(None),
            run_id: "cafebabe01234567".into(),
            expected_package_sha256: pkg_sha,
        };
        assert_eq!(
            mismatch_backend.launch(&spec_fail).unwrap_err(),
            Zone3Error::ToolFailed(5)
        );
        assert!(!run_root.join(&spec_fail.run_id).exists());
        let fail_lines: Vec<String> = fs::read_to_string(&mismatch_log)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert!(
            fail_lines
                .iter()
                .any(|l| l == "-s R3CN30ABCDE shell am force-stop com.unexpected.pkg")
        );
        assert!(
            fail_lines
                .iter()
                .any(|l| l == "-s R3CN30ABCDE uninstall com.unexpected.pkg")
        );
        assert!(
            fail_lines
                .iter()
                .any(|l| l == "-s R3CN30ABCDE uninstall com.example.target")
        );
    }

    #[derive(Debug)]
    struct StubMobileBackend {
        kind: TraceBackendKind,
        probe: Result<(), Zone3Refusal>,
    }

    impl Zone3Backend for StubMobileBackend {
        fn kind(&self) -> TraceBackendKind {
            self.kind
        }

        fn supports(&self, target: Zone3Target) -> bool {
            match self.kind {
                TraceBackendKind::Vphone | TraceBackendKind::IosDevice => {
                    matches!(target, Zone3Target::IosApp(GuestArch::Aarch64))
                }
                TraceBackendKind::AndroidEmulator | TraceBackendKind::AndroidDevice => {
                    matches!(target, Zone3Target::AndroidApk(_))
                }
                _ => false,
            }
        }

        fn probe(&self) -> Result<Zone3Proof, Zone3Refusal> {
            self.probe.map(|()| Zone3Proof {
                backend: self.kind,
                tool: PathBuf::from("/fake"),
                evidence: Zone3Evidence::new(),
            })
        }

        fn launch(&self, _spec: &DetonationSpec) -> Result<DetonationVm, Zone3Error> {
            Err(Zone3Error::ToolFailed(0))
        }
    }

    fn stub(kind: TraceBackendKind, probe: Result<(), Zone3Refusal>) -> Arc<dyn Zone3Backend> {
        Arc::new(StubMobileBackend { kind, probe })
    }

    #[test]
    fn select_backend_routes_ios_and_android_auto_and_explicit() {
        use TraceBackendKind::*;

        let ios_target = Zone3Target::IosApp(GuestArch::Aarch64);
        let android_target = Zone3Target::from_format(TargetFormatIsa::AndroidApk).unwrap();

        // Auto selects ONLY Vphone for IosApp and ONLY AndroidEmulator for AndroidApk.
        let all = vec![
            stub(IosDevice, Ok(())),
            stub(Vphone, Ok(())),
            stub(AndroidDevice, Ok(())),
            stub(AndroidEmulator, Ok(())),
        ];
        assert_eq!(
            select_backend(&all, ios_target, Auto).unwrap().kind(),
            Vphone
        );
        assert_eq!(
            select_backend(&all, android_target, Auto).unwrap().kind(),
            AndroidEmulator
        );

        // S5: Auto NEVER falls back to physical devices when Vphone / AndroidEmulator fail.
        let vm_down = vec![
            stub(Vphone, Err(Zone3Refusal::UnsupportedPlatform)),
            stub(IosDevice, Ok(())),
            stub(AndroidEmulator, Err(Zone3Refusal::ToolUnavailable)),
            stub(AndroidDevice, Ok(())),
        ];
        assert_eq!(
            select_backend(&vm_down, ios_target, Auto).unwrap_err(),
            Zone3Refusal::UnsupportedPlatform
        );
        assert_eq!(
            select_backend(&vm_down, android_target, Auto).unwrap_err(),
            Zone3Refusal::ToolUnavailable
        );
        let devices_only = vec![stub(IosDevice, Ok(())), stub(AndroidDevice, Ok(()))];
        assert_eq!(
            select_backend(&devices_only, ios_target, Auto).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        assert_eq!(
            select_backend(&devices_only, android_target, Auto).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );

        // Explicit backend selection honors physical devices and VMs.
        assert_eq!(
            select_backend(&all, ios_target, IosDevice).unwrap().kind(),
            IosDevice
        );
        assert_eq!(
            select_backend(&all, ios_target, Vphone).unwrap().kind(),
            Vphone
        );
        assert_eq!(
            select_backend(&all, android_target, AndroidDevice)
                .unwrap()
                .kind(),
            AndroidDevice
        );
        assert_eq!(
            select_backend(&all, android_target, AndroidEmulator)
                .unwrap()
                .kind(),
            AndroidEmulator
        );

        // Explicit backend mismatch vs not provisioned.
        assert_eq!(
            select_backend(&all, ios_target, AndroidEmulator).unwrap_err(),
            Zone3Refusal::BackendMismatch
        );
        assert_eq!(
            select_backend(&all, android_target, Vphone).unwrap_err(),
            Zone3Refusal::BackendMismatch
        );
        assert_eq!(
            select_backend(&[], ios_target, Vphone).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
        assert_eq!(
            select_backend(&[], android_target, AndroidDevice).unwrap_err(),
            Zone3Refusal::NotProvisioned
        );
    }

    fn serve_mock_jdwp<S: Read + Write>(mut stream: S) {
        let mut hs = [0u8; 14];
        stream.read_exact(&mut hs).unwrap();
        assert_eq!(&hs, b"JDWP-Handshake");
        stream.write_all(b"JDWP-Handshake").unwrap();
        stream.flush().unwrap();

        let mut cmd1 = [0u8; 11];
        stream.read_exact(&mut cmd1).unwrap();
        assert_eq!(cmd1, [0, 0, 0, 11, 0, 0, 0, 1, 0x00, 1, 9]);
        // Reply with 2 extra body bytes to test draining `len - 11`.
        stream
            .write_all(&[0, 0, 0, 13, 0, 0, 0, 1, 0x80, 0, 0, 0xaa, 0xbb])
            .unwrap();
        stream.flush().unwrap();

        let mut cmd2 = [0u8; 11];
        stream.read_exact(&mut cmd2).unwrap();
        assert_eq!(cmd2, [0, 0, 0, 11, 0, 0, 0, 2, 0x00, 1, 6]);
        stream
            .write_all(&[0, 0, 0, 11, 0, 0, 0, 2, 0x80, 0, 0])
            .unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn jdwp_resume_stream_validates_handshake_resume_and_dispose() {
        // 1. Valid handshake + Resume (with reply body) + Dispose
        {
            let (mut client, server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || serve_mock_jdwp(server));
            jdwp_resume_stream(&mut client).unwrap();
            h.join().unwrap();
        }

        // 2. Bad handshake -> InvalidData
        {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                let mut hs = [0u8; 14];
                server.read_exact(&mut hs).unwrap();
                server.write_all(b"NOT-JDWP-HAND!").unwrap();
                server.flush().unwrap();
            });
            let err = jdwp_resume_stream(&mut client).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            h.join().unwrap();
        }

        // 3. Non-zero JDWP error code on Resume -> InvalidData
        {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                let mut hs = [0u8; 14];
                server.read_exact(&mut hs).unwrap();
                server.write_all(b"JDWP-Handshake").unwrap();
                let mut cmd1 = [0u8; 11];
                server.read_exact(&mut cmd1).unwrap();
                // error_code = 112 (VM_DEAD)
                server
                    .write_all(&[0, 0, 0, 11, 0, 0, 0, 1, 0x80, 0, 112])
                    .unwrap();
                server.flush().unwrap();
            });
            let err = jdwp_resume_stream(&mut client).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            h.join().unwrap();
        }

        // 4. Non-zero JDWP error code on Dispose -> InvalidData
        {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                let mut hs = [0u8; 14];
                server.read_exact(&mut hs).unwrap();
                server.write_all(b"JDWP-Handshake").unwrap();
                let mut cmd1 = [0u8; 11];
                server.read_exact(&mut cmd1).unwrap();
                server
                    .write_all(&[0, 0, 0, 11, 0, 0, 0, 1, 0x80, 0, 0])
                    .unwrap();
                let mut cmd2 = [0u8; 11];
                server.read_exact(&mut cmd2).unwrap();
                server
                    .write_all(&[0, 0, 0, 11, 0, 0, 0, 2, 0x80, 0, 99])
                    .unwrap();
                server.flush().unwrap();
            });
            let err = jdwp_resume_stream(&mut client).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            h.join().unwrap();
        }

        // 5. Wrong flags / oversized length -> InvalidData
        for bad_hdr in [
            [0, 0, 0, 11, 0, 0, 0, 1, 0x40, 0, 0], // invalid flags (neither 0x00 nor 0x80)
            [0, 0, 0, 10, 0, 0, 0, 1, 0x80, 0, 0], // len < 11
            [0, 0, 16, 1, 0, 0, 0, 1, 0x80, 0, 0], // len = 4097 > 4096
            [0, 0, 0, 11, 0, 0, 0, 9, 0x80, 0, 0], // wrong id
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                let mut hs = [0u8; 14];
                server.read_exact(&mut hs).unwrap();
                server.write_all(b"JDWP-Handshake").unwrap();
                let mut cmd1 = [0u8; 11];
                server.read_exact(&mut cmd1).unwrap();
                server.write_all(&bad_hdr).unwrap();
                server.flush().unwrap();
            });
            let err = jdwp_resume_stream(&mut client).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            h.join().unwrap();
        }

        // 6. S31: Unsolicited VM-initiated event packets (flags == 0x00, e.g. VMStart
        // composite event) before the matching Resume reply are skipped cleanly.
        {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let h = thread::spawn(move || {
                let mut hs = [0u8; 14];
                server.read_exact(&mut hs).unwrap();
                server.write_all(b"JDWP-Handshake").unwrap();
                let mut cmd1 = [0u8; 11];
                server.read_exact(&mut cmd1).unwrap();
                // Unsolicited VMStart event packet (len=15, id=99, flags=0x00, cmdset=64, cmd=100, 4-byte body)
                server
                    .write_all(&[0, 0, 0, 15, 0, 0, 0, 99, 0x00, 64, 100, 1, 2, 3, 4])
                    .unwrap();
                // Matching Resume reply (id=1, flags=0x80, err=0)
                server
                    .write_all(&[0, 0, 0, 11, 0, 0, 0, 1, 0x80, 0, 0])
                    .unwrap();
                server.flush().unwrap();
                let mut cmd2 = [0u8; 11];
                server.read_exact(&mut cmd2).unwrap();
                // Matching Dispose reply (id=2, flags=0x80, err=0)
                server
                    .write_all(&[0, 0, 0, 11, 0, 0, 0, 2, 0x80, 0, 0])
                    .unwrap();
                server.flush().unwrap();
            });
            jdwp_resume_stream(&mut client).unwrap();
            h.join().unwrap();
        }
    }

    #[test]
    fn android_release_debug_wait_speaks_jdwp_and_cleans_up_forward() {
        // Subtest A: Non-netns TCP JDWP release via `AndroidDeviceZone3` + `vm.release_debug_wait()`.
        if loopback_tcp_bind_permitted() {
            let tmp = TmpDir::new("jdwp-tcp");
            let adb_log = tmp.0.join("adb.log");
            let pkg_flag = tmp.0.join("pkg.flag");
            let jdwp_target = tmp.0.join("jdwp.target");
            let jdwp_ready = tmp.0.join("jdwp.ready");
            let adb_bin = tmp.0.join("adb");
            write_script(
                &adb_bin,
                &format!(
                    "#!/bin/sh\n\
                     printf '%s\\n' \"$*\" >> \"{}\"\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                       echo \"package:com.android.system\"\n\
                       if [ -f \"{}\" ]; then echo \"package:com.example.jdwp\"; fi\n\
                       exit 0\n\
                     fi\n\
                     if [ \"$3\" = \"install\" ]; then touch \"{}\"; exit 0; fi\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then\n\
                       echo \"com.example.jdwp/.MainActivity\"\n\
                       exit 0\n\
                     fi\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then\n\
                       echo \"7171\"\n\
                       exit 0\n\
                     fi\n\
                     if [ \"$3\" = \"forward\" ] && [ \"$5\" = \"jdwp:7171\" ]; then\n\
                       printf '%s' \"$4\" > \"{}.tmp\"\n\
                       mv \"{}.tmp\" \"{}\"\n\
                       i=0\n\
                       while [ ! -f \"{}\" ] && [ \"$i\" -lt 100 ]; do sleep 0.02; i=$((i+1)); done\n\
                       exit 0\n\
                     fi\n\
                     exit 0\n",
                    adb_log.display(),
                    pkg_flag.display(),
                    pkg_flag.display(),
                    jdwp_target.display(),
                    jdwp_target.display(),
                    jdwp_target.display(),
                    jdwp_ready.display(),
                ),
            );

            let run_root = tmp.0.join("runs");
            let backend = AndroidDeviceZone3::new(
                AndroidDeviceConfig::new("R3CN30JDWP", 17755, run_root.clone())
                    .with_operator_opt_in(true)
                    .with_package_name("com.example.jdwp")
                    .with_arch(GuestArch::Aarch64)
                    .with_adb_binary(adb_bin),
            );
            let (apk, apk_sha) = make_sample(&tmp.0, "jdwp.apk", b"PK\x03\x04jdwp-apk");
            let spec = DetonationSpec {
                sample: apk,
                sample_sha256: apk_sha,
                target: Zone3Target::AndroidApk(None),
                run_id: "0011223344556677".into(),
                expected_package_sha256: Some(Sha256::digest(b"com.example.jdwp")),
            };
            let mut vm = backend.launch(&spec).unwrap();
            assert_eq!(vm.guest_program(), "");
            assert_eq!(vm.attach_pid(), Some(7171));

            let jdwp_seen = Arc::new(AtomicBool::new(false));
            let jdwp_seen_srv = Arc::clone(&jdwp_seen);
            let target_path = jdwp_target.clone();
            let ready_path = jdwp_ready.clone();
            let srv = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let spec_str = loop {
                    if let Ok(s) = fs::read_to_string(&target_path)
                        && !s.is_empty()
                    {
                        break s;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for jdwp.target"
                    );
                    thread::sleep(Duration::from_millis(10));
                };
                let port: u16 = spec_str.strip_prefix("tcp:").unwrap().parse().unwrap();
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
                fs::write(&ready_path, b"ok").unwrap();
                let (stream, _) = listener.accept().unwrap();
                serve_mock_jdwp(stream);
                jdwp_seen_srv.store(true, Ordering::SeqCst);
            });

            vm.release_debug_wait().unwrap();
            // Second call is a safe no-op.
            vm.release_debug_wait().unwrap();
            srv.join().unwrap();
            assert!(jdwp_seen.load(Ordering::SeqCst));
            drop(vm);

            let lines: Vec<String> = fs::read_to_string(&adb_log)
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
            let fwd = lines
                .iter()
                .find(|l| l.contains(" forward tcp:") && l.ends_with(" jdwp:7171"))
                .expect("expected adb forward tcp:<port> jdwp:7171")
                .clone();
            let tcp_spec = fwd.split_whitespace().nth(3).unwrap();
            assert!(
                lines
                    .iter()
                    .any(|l| l == &format!("-s R3CN30JDWP forward --remove {tcp_spec}")),
                "expected unconditional forward --remove {tcp_spec}, got {lines:?}"
            );
        }

        // Subtest B: Linux netns Unix socket JDWP release (`localfilesystem:<run_dir>/jdwp.sock`).
        {
            let tmp = TmpDir::new("jdwp-uds");
            let cvd_home = tmp.0.join("cvd-home");
            fs::create_dir_all(&cvd_home).unwrap();
            let ops_log = tmp.0.join("ops.log");
            let pkg_flag = tmp.0.join("pkg.flag");
            let jdwp_target = tmp.0.join("jdwp.target");
            let jdwp_ready = tmp.0.join("jdwp.ready");
            let ip_bin = tmp.0.join("ip");
            let cvd_bin = tmp.0.join("cvd");
            let adb_bin = tmp.0.join("adb");
            write_script(
                &ip_bin,
                "#!/bin/sh\n\
                 if [ \"$1\" = \"netns\" ] && [ \"$2\" = \"exec\" ]; then\n\
                   shift 3\n\
                   case \"$*\" in\n\
                     *\"-o link show\"*) echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536'; exit 0 ;;\n\
                     *\"-6 -o route show\"*) echo '::1 dev lo proto kernel metric 256'; exit 0 ;;\n\
                     *\"-o route show\"*) echo '127.0.0.0/8 dev lo proto kernel'; exit 0 ;;\n\
                   esac\n\
                   exec \"$@\"\n\
                 fi\n\
                 exit 1\n",
            );
            write_script(&cvd_bin, "#!/bin/sh\nexit 0\n");
            write_script(
                &adb_bin,
                &format!(
                    "#!/bin/sh\n\
                     printf '%s\\n' \"$*\" >> \"{}\"\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"getprop\" ]; then echo \"1\"; exit 0; fi\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pm\" ] && [ \"$5\" = \"list\" ]; then\n\
                       echo \"package:com.android.system\"\n\
                       if [ -f \"{}\" ]; then echo \"package:com.example.nsjdwp\"; fi\n\
                       exit 0\n\
                     fi\n\
                     if [ \"$3\" = \"install\" ]; then touch \"{}\"; exit 0; fi\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"cmd\" ]; then echo \"com.example.nsjdwp/.Main\"; exit 0; fi\n\
                     if [ \"$3\" = \"shell\" ] && [ \"$4\" = \"pidof\" ]; then echo \"8282\"; exit 0; fi\n\
                     if [ \"$3\" = \"forward\" ] && [ \"$5\" = \"jdwp:8282\" ]; then\n\
                       printf '%s' \"$4\" > \"{}.tmp\"\n\
                       mv \"{}.tmp\" \"{}\"\n\
                       i=0\n\
                       while [ ! -f \"{}\" ] && [ \"$i\" -lt 100 ]; do sleep 0.02; i=$((i+1)); done\n\
                       exit 0\n\
                     fi\n\
                     exit 0\n",
                    ops_log.display(),
                    pkg_flag.display(),
                    pkg_flag.display(),
                    jdwp_target.display(),
                    jdwp_target.display(),
                    jdwp_target.display(),
                    jdwp_ready.display(),
                ),
            );

            let run_root = tmp.0.join("runs");
            let backend = AndroidEmulatorZone3::new(
                AndroidEmulatorConfig::new(
                    AndroidEmuEngine::Cuttlefish {
                        cvd_binary: Some(cvd_bin),
                        adb_binary: Some(adb_bin),
                        home_dir: cvd_home,
                        instance_num: 1,
                        adb_serial: "127.0.0.1:6520".into(),
                        dap_port: 16722,
                    },
                    run_root.clone(),
                )
                .with_netns("lyse-z3")
                .with_ip_binary(ip_bin),
            )
            .with_os_override("linux");

            let (apk, apk_sha) = make_sample(&tmp.0, "nsjdwp.apk", b"PK\x03\x04nsjdwp-apk");
            let spec = DetonationSpec {
                sample: apk,
                sample_sha256: apk_sha,
                target: Zone3Target::AndroidApk(None),
                run_id: "8899aabbccddeeff".into(),
                expected_package_sha256: None,
            };
            let expected_jdwp_sock = run_root.join(&spec.run_id).join("jdwp.sock");
            let mut vm = backend.launch(&spec).unwrap();

            let jdwp_seen = Arc::new(AtomicBool::new(false));
            let jdwp_seen_srv = Arc::clone(&jdwp_seen);
            let target_path = jdwp_target.clone();
            let ready_path = jdwp_ready.clone();
            let srv = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let spec_str = loop {
                    if let Ok(s) = fs::read_to_string(&target_path)
                        && !s.is_empty()
                    {
                        break s;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for jdwp.target"
                    );
                    thread::sleep(Duration::from_millis(10));
                };
                let sock_path = PathBuf::from(spec_str.strip_prefix("localfilesystem:").unwrap());
                let listener = UnixListener::bind(&sock_path).unwrap();
                fs::write(&ready_path, b"ok").unwrap();
                let (stream, _) = listener.accept().unwrap();
                serve_mock_jdwp(stream);
                jdwp_seen_srv.store(true, Ordering::SeqCst);
            });

            vm.release_debug_wait().unwrap();
            srv.join().unwrap();
            assert!(jdwp_seen.load(Ordering::SeqCst));
            assert!(
                !expected_jdwp_sock.exists(),
                "jdwp.sock must be removed after release_debug_wait"
            );
            drop(vm);

            let lines: Vec<String> = fs::read_to_string(&ops_log)
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
            assert!(lines.iter().any(|l| {
                l == &format!(
                    "-s 127.0.0.1:6520 forward localfilesystem:{} jdwp:8282",
                    expected_jdwp_sock.display()
                )
            }));
            assert!(lines.iter().any(|l| {
                l == &format!(
                    "-s 127.0.0.1:6520 forward --remove localfilesystem:{}",
                    expected_jdwp_sock.display()
                )
            }));
        }
    }
}
