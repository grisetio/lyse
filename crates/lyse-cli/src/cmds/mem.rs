#![forbid(unsafe_code)]

//! `lyse mem <va> [len] [--ascii] [--max-bytes <n>]` (§3.3, §6.5, INV-RED-6).

use std::fs::File;
use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_frame::{DEFAULT_MAX_BYTES, FrameKind, frame};
use lyse_proto::exit_code::ExitCode;

use crate::cmds::view::read_exact_at;
use crate::cmds::{parse_max_bytes, parse_u64_any};
use crate::db::WorkspaceSnapshot;
use crate::env::LyseEnv;
use crate::error::CliError;
use crate::output::BoundedSpillWriter;

const DEFAULT_MEM_LEN: usize = 64;
const MAX_MEM_LEN: usize = 64 * 1024;

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut va_arg: Option<String> = None;
    let mut len_arg: Option<String> = None;
    let mut show_ascii = false;
    let mut max_bytes: usize = DEFAULT_MAX_BYTES;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Short('h') | Long("help") => {
                return crate::cmds::print_verb_help(
                    "usage: lyse mem <va> [len] [--ascii] [--max-bytes <n>]",
                );
            }
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                *ws_flag = Some(v);
            }
            Long("ascii") => show_ascii = true,
            Long("max-bytes") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                max_bytes = parse_max_bytes(&v)?;
            }
            Value(val) if va_arg.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 VA"))?;
                va_arg = Some(s);
            }
            Value(val) if len_arg.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 length"))?;
                len_arg = Some(s);
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument to `mem`: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let va_str = va_arg.ok_or_else(|| {
        CliError::usage("E_INVALID_REQUEST: usage: lyse mem <va> [len] [--ascii] [--max-bytes <n>]")
    })?;
    let start_va = parse_u64_any(&va_str)?;
    let req_len = match len_arg {
        Some(ref s) => {
            let n = parse_u64_any(s)?;
            if n > MAX_MEM_LEN as u64 {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: mem length exceeds cap ({MAX_MEM_LEN})"
                )));
            }
            n as usize
        }
        None => DEFAULT_MEM_LEN,
    };

    let env = LyseEnv::from_process(ws_flag.clone());
    let snap = WorkspaceSnapshot::open(&env)?;

    let first_seg = snap.lookup_seg(start_va)?.ok_or_else(|| {
        CliError::not_found(format!("E_NOT_FOUND: address 0x{start_va:x} is unmapped"))
    })?;
    let seg_end = first_seg.va.saturating_add(first_seg.size);
    if start_va < first_seg.va || start_va >= seg_end {
        return Err(CliError::not_found(format!(
            "E_NOT_FOUND: address 0x{start_va:x} is outside mapped segments"
        )));
    }

    if req_len == 0 {
        return Ok(ExitCode::Success);
    }

    // Lazily open the sample file only if any byte comes from a file-backed region.
    let mut sample_file: Option<File> = None;
    let mut bytes = Vec::with_capacity(req_len);
    let mut is_bss = Vec::with_capacity(req_len);

    let mut cur_va = start_va;
    let mut remaining = req_len;
    let mut cur_seg = first_seg;

    while remaining > 0 {
        let cur_end = cur_seg.va.saturating_add(cur_seg.size);
        if cur_va < cur_seg.va || cur_va >= cur_end {
            match snap.lookup_seg(cur_va)? {
                Some(next) if cur_va >= next.va && cur_va < next.va.saturating_add(next.size) => {
                    cur_seg = next;
                }
                _ => break,
            }
        }
        let off_in_seg = cur_va - cur_seg.va;
        let seg_avail = (cur_seg.va.saturating_add(cur_seg.size) - cur_va) as usize;
        let chunk_len = remaining.min(seg_avail);

        let seg_is_bss = cur_seg.kind.eq_ignore_ascii_case("bss");
        if seg_is_bss || off_in_seg >= cur_seg.file_size {
            bytes.resize(bytes.len() + chunk_len, 0u8);
            is_bss.resize(is_bss.len() + chunk_len, true);
            cur_va = cur_va.saturating_add(chunk_len as u64);
            remaining -= chunk_len;
            continue;
        }

        let file_avail = (cur_seg.file_size - off_in_seg) as usize;
        let read_len = chunk_len.min(file_avail);
        if sample_file.is_none() {
            let sample_path = env.sample_path(&snap.slice_sha256);
            let f = File::open(&sample_path).map_err(|_| {
                CliError::integrity(format!(
                    "E_INTEGRITY_FAILURE: missing sample file {}",
                    sample_path.display()
                ))
            })?;
            sample_file = Some(f);
        }
        let f = sample_file.as_ref().unwrap();
        let file_off = cur_seg.file_off.saturating_add(off_in_seg);
        let start_idx = bytes.len();
        bytes.resize(start_idx + read_len, 0u8);
        read_exact_at(f, &mut bytes[start_idx..start_idx + read_len], file_off)?;
        is_bss.resize(is_bss.len() + read_len, false);

        cur_va = cur_va.saturating_add(read_len as u64);
        remaining -= read_len;
    }

    // §6.5: hex-only by default, ZERO ASCII gutter. Mark `.bss` lines with `bss`.
    let mut spill = BoundedSpillWriter::new(snap.ws_dir.clone(), "mem");
    let mut pos = 0usize;
    while pos < bytes.len() {
        let end = (pos + 16).min(bytes.len());
        let line_va = start_va.saturating_add(pos as u64);
        let mut line = format!("0x{line_va:08x}:");
        let mut line_has_bss = false;
        for i in pos..end {
            use core::fmt::Write as _;
            let _ = write!(line, " {:02x}", bytes[i]);
            if is_bss[i] {
                line_has_bss = true;
            }
        }
        if line_has_bss {
            line.push_str("  [bss]");
        }
        spill.push_line(line)?;
        pos = end;
    }

    let mut out = io::stdout().lock();
    spill.finish(&mut out)?;

    // §6.5: `--ascii` is an intentional disclosure framed strictly via `lyse_frame`.
    if show_ascii {
        let framed = frame(FrameKind::MemAscii, &bytes, max_bytes)
            .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
        writeln!(out, "{}", framed.rendered).map_err(io_err)?;
    }

    Ok(ExitCode::Success)
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}
