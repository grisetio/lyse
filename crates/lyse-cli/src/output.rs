#![forbid(unsafe_code)]

//! Bounded stdout output, spill files, and coverage footers (INV-OUT-1, INV-OUT-2).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lyse_frame::{hex_lower, sha256};

use crate::error::CliError;

/// Default maximum stdout lines per invocation (INV-OUT-1).
pub const DEFAULT_MAX_LINES: usize = 200;

/// Default maximum stdout bytes per invocation (32 KiB, INV-OUT-1).
pub const DEFAULT_MAX_BYTES: usize = 32 * 1024;

/// Streaming bounded-output writer for queries (`INV-OUT-1`).
///
/// Keeps up to `max_lines` and `max_bytes` in memory with zero disk I/O for small
/// results. Once either cap is exceeded, lazily creates `ws/<slice>/out/<verb>-<utc>-<rand>.tsv`
/// and spills the complete result there while printing only the capped prefix to stdout.
pub struct BoundedSpillWriter {
    ws_dir: PathBuf,
    verb: &'static str,
    max_lines: usize,
    max_bytes: usize,
    head_lines: Vec<String>,
    head_bytes: usize,
    total_rows: usize,
    total_bytes: usize,
    spill_path: Option<PathBuf>,
    spill_writer: Option<BufWriter<File>>,
}

impl BoundedSpillWriter {
    pub fn new(ws_dir: PathBuf, verb: &'static str) -> Self {
        Self::with_limits(ws_dir, verb, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES)
    }

    pub fn with_limits(
        ws_dir: PathBuf,
        verb: &'static str,
        max_lines: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            ws_dir,
            verb,
            max_lines,
            max_bytes,
            head_lines: Vec::with_capacity(64),
            head_bytes: 0,
            total_rows: 0,
            total_bytes: 0,
            spill_path: None,
            spill_writer: None,
        }
    }

    /// Push one line (without trailing `\n`).
    pub fn push_line(&mut self, line: String) -> Result<(), CliError> {
        let line_bytes = line.len() + 1; // include '\n'
        self.total_rows += 1;
        self.total_bytes += line_bytes;

        if self.spill_writer.is_none()
            && self.head_lines.len() < self.max_lines
            && self.head_bytes + line_bytes <= self.max_bytes
        {
            self.head_bytes += line_bytes;
            self.head_lines.push(line);
            return Ok(());
        }

        if self.spill_writer.is_none() {
            self.open_spill_file()?;
            if let Some(ref mut w) = self.spill_writer {
                for prev in &self.head_lines {
                    w.write_all(prev.as_bytes()).map_err(io_err)?;
                    w.write_all(b"\n").map_err(io_err)?;
                }
            }
        }

        if let Some(ref mut w) = self.spill_writer {
            w.write_all(line.as_bytes()).map_err(io_err)?;
            w.write_all(b"\n").map_err(io_err)?;
        }
        Ok(())
    }

    fn open_spill_file(&mut self) -> Result<(), CliError> {
        let out_dir = self.ws_dir.join("out");
        if !out_dir.exists() {
            fs::create_dir_all(&out_dir).map_err(io_err)?;
        }
        let ts = utc_timestamp_compact();
        for _ in 0..8 {
            let rnd = random_hex12();
            let path = out_dir.join(format!("{}-{}-{}.tsv", self.verb, ts, rnd));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    self.spill_path = Some(path);
                    self.spill_writer = Some(BufWriter::new(file));
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_err(e)),
            }
        }
        Err(CliError::internal(
            "E_INTERNAL: unable to allocate unique spill file in out/",
        ))
    }

    /// Flush spill file if created and emit capped lines (+ spill notice) to `out`.
    pub fn finish<W: Write>(mut self, out: &mut W) -> Result<(), CliError> {
        if let Some(mut w) = self.spill_writer.take() {
            w.flush().map_err(io_err)?;
        }
        for line in &self.head_lines {
            out.write_all(line.as_bytes()).map_err(io_err)?;
            out.write_all(b"\n").map_err(io_err)?;
        }
        if let Some(ref path) = self.spill_path {
            writeln!(
                out,
                "# spilled {} rows ({} bytes) to {}",
                self.total_rows,
                self.total_bytes,
                path.display()
            )
            .map_err(io_err)?;
        }
        Ok(())
    }
}

/// Write a `fn/` file to stdout honoring INV-OUT-1: if larger than 200 lines or 32 KiB,
/// do NOT copy to `out/`; print the `fn/` path instead.
pub fn write_fn_file_bounded<W: Write>(
    path: &Path,
    content: &str,
    out: &mut W,
) -> Result<(), CliError> {
    let line_count = content.lines().count();
    let byte_count = content.len();
    if line_count > DEFAULT_MAX_LINES || byte_count > DEFAULT_MAX_BYTES {
        writeln!(
            out,
            "# lyse fn-file exceeds output cap ({line_count} lines, {byte_count} bytes): {}",
            path.display()
        )
        .map_err(io_err)?;
        return Ok(());
    }
    out.write_all(content.as_bytes()).map_err(io_err)?;
    if !content.ends_with('\n') {
        out.write_all(b"\n").map_err(io_err)?;
    }
    Ok(())
}

/// Write an `idx/` file to stdout honoring INV-OUT-1: print at most 200 lines / 32 KiB
/// and append a path notice if truncated.
pub fn write_idx_file_bounded<W: Write>(
    path: &Path,
    content: &str,
    out: &mut W,
) -> Result<(), CliError> {
    let total_lines = content.lines().count();
    let total_bytes = content.len();
    if total_lines <= DEFAULT_MAX_LINES && total_bytes <= DEFAULT_MAX_BYTES {
        out.write_all(content.as_bytes()).map_err(io_err)?;
        if !content.is_empty() && !content.ends_with('\n') {
            out.write_all(b"\n").map_err(io_err)?;
        }
        return Ok(());
    }

    let mut printed_lines = 0usize;
    let mut printed_bytes = 0usize;
    for line in content.lines() {
        let need = line.len() + 1;
        if printed_lines >= DEFAULT_MAX_LINES || printed_bytes + need > DEFAULT_MAX_BYTES {
            break;
        }
        out.write_all(line.as_bytes()).map_err(io_err)?;
        out.write_all(b"\n").map_err(io_err)?;
        printed_lines += 1;
        printed_bytes += need;
    }
    writeln!(
        out,
        "# truncated idx file ({printed_lines}/{total_lines} lines, {total_bytes} bytes): {}",
        path.display()
    )
    .map_err(io_err)?;
    Ok(())
}

/// Compact UTC timestamp `YYYYMMDDTHHMMSSZ` without external crates.
pub fn utc_timestamp_compact() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// 12 lowercase hex random characters from `/dev/urandom` (with deterministic fallback).
pub fn random_hex12() -> String {
    let mut buf = [0u8; 6];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return hex_lower(&buf);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = [0u8; 20];
    seed[..16].copy_from_slice(&nanos.to_le_bytes());
    seed[16..20].copy_from_slice(&std::process::id().to_le_bytes());
    let digest = sha256(&seed);
    hex_lower(&digest[..6])
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: io error ({})", e.kind()))
}
