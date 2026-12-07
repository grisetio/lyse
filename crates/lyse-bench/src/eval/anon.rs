//! Transcript anonymization, redaction, SHA-256 digesting, and gzip storage.
//!
//! Removes `$RUN_DIR`, `$HOME`, username/hostname leakage, API keys (`sk-...`,
//! `ANTHROPIC_*`, `OPENAI_*`, `Bearer ...`), email addresses, and driver
//! session/request IDs before persisting transcripts as `.jsonl.gz`.

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use lyse_proto::id::Sha256;

use crate::util::{Result, err, run_capture, which};

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).to_hex()
}

/// Scrub sensitive host, path, credential, email, and session-ID fields from a
/// raw driver transcript while keeping JSONL syntax intact.
pub fn scrub_transcript(raw: &str, run_dir: &Path) -> String {
    let mut s = raw.to_string();

    // 1. Replace run_dir (canonical and literal forms, longest first).
    let mut run_paths = vec![run_dir.display().to_string()];
    if let Ok(canon) = run_dir.canonicalize() {
        let c = canon.display().to_string();
        if !run_paths.contains(&c) {
            run_paths.push(c);
        }
    }
    run_paths.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for p in run_paths {
        if !p.is_empty() && p != "/" {
            s = s.replace(&p, "<RUN_DIR>");
        }
    }

    // 2. Replace $HOME.
    if let Ok(home) = env::var("HOME")
        && home.len() >= 2
        && home != "/"
    {
        s = s.replace(&home, "<HOME>");
    }

    // 3. Replace username in path prefixes and standalone environment values.
    for var in ["USER", "LOGNAME"] {
        if let Ok(user) = env::var(var)
            && user.len() >= 3
        {
            s = s.replace(&format!("/Users/{user}"), "/Users/<USER>");
            s = s.replace(&format!("/home/{user}"), "/home/<USER>");
            s = s.replace(&format!("{var}={user}"), &format!("{var}=<USER>"));
        }
    }

    // 4. Replace hostname when known.
    if let Some(host) = detect_hostname()
        && host.len() >= 4
    {
        s = s.replace(&host, "<HOST>");
        if let Some((short, _)) = host.split_once('.')
            && short.len() >= 4
        {
            s = s.replace(short, "<HOST>");
        }
    }

    // 5. Redact API keys and secrets.
    s = redact_prefixed_tokens(&s, "sk-ant-", 12, "<REDACTED_KEY>");
    s = redact_prefixed_tokens(&s, "sk-proj-", 12, "<REDACTED_KEY>");
    s = redact_prefixed_tokens(&s, "sk-", 16, "<REDACTED_KEY>");
    s = redact_prefixed_tokens(&s, "ghp_", 16, "<REDACTED_KEY>");
    s = redact_prefixed_tokens(&s, "hf_", 16, "<REDACTED_KEY>");
    s = redact_bearer_tokens(&s);
    for env_key in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "HF_TOKEN",
    ] {
        s = redact_env_assignment(&s, env_key);
    }

    // 6. Redact email addresses.
    s = redact_emails(&s);

    // 7. Redact JSON session/thread/request ID fields while preserving JSON validity.
    for field in ["session_id", "thread_id", "request_id", "conversation_id"] {
        s = redact_json_string_field(&s, field, "<REDACTED_ID>");
    }

    s
}

fn detect_hostname() -> Option<String> {
    if let Ok(h) = env::var("HOSTNAME")
        && !h.trim().is_empty()
    {
        return Some(h.trim().to_string());
    }
    if let Ok(h) = fs::read_to_string("/etc/hostname")
        && !h.trim().is_empty()
    {
        return Some(h.trim().to_string());
    }
    None
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn redact_prefixed_tokens(input: &str, prefix: &str, min_tail: usize, repl: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with(prefix) {
            let start = i + prefix.len();
            let mut end = start;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - start >= min_tail {
                out.push_str(repl);
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let needle = "Bearer ";
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with(needle) {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            if end - start >= 12 {
                out.push_str("Bearer <REDACTED_KEY>");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_env_assignment(input: &str, var: &str) -> String {
    let needle = format!("{var}=");
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with(&needle) {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b'}' | b']'
                )
            {
                end += 1;
            }
            out.push_str(&needle);
            out.push_str("<REDACTED>");
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn redact_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' && !out.is_empty() {
            // Walk back into `out` to find local part.
            let out_bytes = out.as_bytes();
            let mut local_start = out_bytes.len();
            while local_start > 0 && is_email_local(out_bytes[local_start - 1]) {
                local_start -= 1;
            }
            let local_len = out_bytes.len() - local_start;
            // Walk forward in `input` to find domain part.
            let mut dom_end = i + 1;
            while dom_end < bytes.len() && is_email_domain(bytes[dom_end]) {
                dom_end += 1;
            }
            let domain = &input[i + 1..dom_end];
            if local_len >= 1
                && let Some((_, tld)) = domain.rsplit_once('.')
                && tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_alphabetic())
                && domain.len() >= 4
            {
                out.truncate(local_start);
                out.push_str("<EMAIL>");
                i = dom_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_json_string_field(input: &str, field: &str, repl: &str) -> String {
    let key = format!("\"{field}\"");
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with(&key) {
            let mut j = i + key.len();
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if bytes.get(j) == Some(&b':') {
                j += 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    let val_start = j + 1;
                    let mut val_end = val_start;
                    let mut escaped = false;
                    while val_end < bytes.len() {
                        let b = bytes[val_end];
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            break;
                        }
                        val_end += 1;
                    }
                    if bytes.get(val_end) == Some(&b'"') {
                        out.push_str(&input[i..=j]);
                        out.push_str(repl);
                        out.push('"');
                        i = val_end + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Write a scrubbed transcript as `.jsonl.gz` (using system `gzip -c` with a
/// pure-Rust RFC 1952 stored-deflate fallback when `gzip` is unavailable).
/// Returns the lowercase hex SHA-256 of the scrubbed UTF-8 bytes.
pub fn write_scrubbed_gzip(scrubbed: &str, dest: &Path) -> Result<String> {
    let digest = sha256_hex(scrubbed.as_bytes());
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let gz_bytes = gzip_compress(scrubbed.as_bytes())?;
    fs::write(dest, gz_bytes)?;
    Ok(digest)
}

/// Compress bytes into a valid RFC 1952 gzip stream.
pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>> {
    if let Some(gzip_bin) = which("gzip") {
        let cap = run_capture(
            Command::new(gzip_bin).args(["-c", "-n"]),
            Some(data),
            Duration::from_secs(30),
        )?;
        if cap.ok() && cap.stdout.starts_with(&[0x1f, 0x8b]) {
            return Ok(cap.stdout);
        }
    }
    Ok(gzip_store_fallback(data))
}

/// Decompress a gzip stream (used by the replay driver for `.jsonl.gz` fixtures).
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Ok(data.to_vec());
    }
    let gzip_bin = which("gzip").ok_or_else(|| err("gzip not found on PATH to read .jsonl.gz"))?;
    let cap = run_capture(
        Command::new(gzip_bin).args(["-d", "-c"]),
        Some(data),
        Duration::from_secs(30),
    )?;
    if !cap.ok() {
        return Err(err(format!("gzip -d failed: {}", cap.stderr_lossy())));
    }
    Ok(cap.stdout)
}

/// Pure-Rust RFC 1952 gzip writer using uncompressed DEFLATE blocks (BTYPE=00).
fn gzip_store_fallback(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    // GZIP header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=3 (Unix)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let bfinal: u8 = if idx + 1 == chunks.len() { 1 } else { 0 };
        out.push(bfinal); // BFINAL=bfinal, BTYPE=00 (stored)
        let len = chunk.len() as u16;
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    #[test]
    fn scrubs_paths_keys_emails_and_session_ids() {
        let run_dir = Path::new("/tmp/eval-run-xyz123");
        let raw = concat!(
            r#"{"type":"result","session_id":"sess_abc12345","thread_id":"th_987654","#,
            r#""text":"ran in /tmp/eval-run-xyz123/work with key sk-ant-api03-abcdefghijklmnop123456 "#,
            r#"and sk-1234567890abcdef123456 email alice.smith@example.org ANTHROPIC_API_KEY=secret123"}"#
        );
        let scrubbed = scrub_transcript(raw, run_dir);
        assert!(!scrubbed.contains("eval-run-xyz123"), "{scrubbed}");
        assert!(!scrubbed.contains("sess_abc12345"), "{scrubbed}");
        assert!(!scrubbed.contains("th_987654"), "{scrubbed}");
        assert!(!scrubbed.contains("sk-ant-api03"), "{scrubbed}");
        assert!(!scrubbed.contains("sk-1234567890"), "{scrubbed}");
        assert!(!scrubbed.contains("alice.smith@example.org"), "{scrubbed}");
        assert!(!scrubbed.contains("secret123"), "{scrubbed}");
        assert!(scrubbed.contains("<RUN_DIR>"), "{scrubbed}");
        assert!(scrubbed.contains("<REDACTED_KEY>"), "{scrubbed}");
        assert!(scrubbed.contains("<EMAIL>"), "{scrubbed}");
        assert!(
            scrubbed.contains(r#""session_id":"<REDACTED_ID>""#),
            "{scrubbed}"
        );
        assert!(
            scrubbed.contains(r#""thread_id":"<REDACTED_ID>""#),
            "{scrubbed}"
        );
        // Must remain valid JSON!
        assert!(
            crate::eval::json::parse_json(&scrubbed).is_ok(),
            "{scrubbed}"
        );
    }

    #[test]
    fn gzip_roundtrip_and_fallback() {
        let dir = TempDir::new("anon-gz").unwrap();
        let dest = dir.path().join("sub/t.jsonl.gz");
        let text = "{\"ok\":true}\n{\"n\":42}\n";
        let digest = write_scrubbed_gzip(text, &dest).unwrap();
        assert_eq!(digest, sha256_hex(text.as_bytes()));
        let raw_gz = fs::read(&dest).unwrap();
        assert_eq!(&raw_gz[..2], &[0x1f, 0x8b]);
        if which("gzip").is_some() {
            let dec = gzip_decompress(&raw_gz).unwrap();
            assert_eq!(dec, text.as_bytes());
            let fb = gzip_store_fallback(text.as_bytes());
            let dec_fb = gzip_decompress(&fb).unwrap();
            assert_eq!(dec_fb, text.as_bytes());
        }
    }
}
