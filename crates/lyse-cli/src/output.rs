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

/// 1-based inclusive line window requested with `--lines START[:END]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    pub start: usize,
    pub end: Option<usize>,
}

impl LineRange {
    /// Parse `START`, `START:END`, or `START:` (all 1-based, `START <= END`).
    pub fn parse(s: &str) -> Result<Self, CliError> {
        let bad = || {
            CliError::usage(format!(
                "E_INVALID_REQUEST: invalid --lines '{s}' (expected START[:END], 1-based)"
            ))
        };
        let (a, b) = match s.split_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let start = a.trim().parse::<usize>().map_err(|_| bad())?;
        let end = match b.map(str::trim) {
            None | Some("") => None,
            Some(b) => Some(b.parse::<usize>().map_err(|_| bad())?),
        };
        if start == 0 || end.is_some_and(|e| e < start) {
            return Err(bad());
        }
        Ok(Self { start, end })
    }
}

/// Remaining stdout allowance of one invocation (INV-OUT-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub lines: usize,
    pub bytes: usize,
}

impl Budget {
    pub const FULL: Self = Self {
        lines: DEFAULT_MAX_LINES,
        bytes: DEFAULT_MAX_BYTES,
    };

    /// Lines and bytes of `text` as printed (one `\n` per line).
    pub fn of_lines<S: AsRef<str>>(lines: &[S]) -> Self {
        Self {
            lines: lines.len(),
            bytes: lines.iter().map(|l| l.as_ref().len() + 1).sum(),
        }
    }

    pub fn saturating_sub(self, used: Self) -> Self {
        Self {
            lines: self.lines.saturating_sub(used.lines),
            bytes: self.bytes.saturating_sub(used.bytes),
        }
    }

    /// Equal share of this budget for one of `parts` remaining outputs.
    pub fn share(self, parts: usize) -> Self {
        let parts = parts.max(1);
        Self {
            lines: self.lines / parts,
            bytes: self.bytes / parts,
        }
    }

    pub fn fits(self, line: &str, used: Self) -> bool {
        used.lines < self.lines && used.bytes + line.len() < self.bytes
    }
}

/// Bytes reserved for a trailing truncation notice line.
const NOTICE_RESERVE_BYTES: usize = 320;

/// Write a text file (a `fn/` rendering or an `idx/` table) to `out` within `budget`,
/// honoring an optional `--lines` window (INV-OUT-1).
///
/// The file is never copied to `out/`. Line 1 (the `// lyse gen=` header of `fn/`
/// files, the column header of `idx/` files) is always printed first. When lines are
/// left out, the last line names the window, the total size, the file path, and the
/// exact `--lines` window that continues it (`next: <next_cmd> --lines A:B`).
/// Returns the stdout lines and bytes used.
pub fn write_text_window<W: Write>(
    path: &Path,
    content: &str,
    range: Option<LineRange>,
    budget: Budget,
    next_cmd: &str,
    out: &mut W,
) -> Result<Budget, CliError> {
    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let total_bytes = content.len();
    let mut used = Budget { lines: 0, bytes: 0 };

    let rendered_bytes = Budget::of_lines(&lines).bytes;
    if range.is_none() && total <= budget.lines && rendered_bytes <= budget.bytes {
        for line in &lines {
            emit(out, line, &mut used)?;
        }
        return Ok(used);
    }

    let start = range.map_or(1, |r| r.start);
    if start > total {
        let full = format!(
            "# lines {start}.. out of range ({total} lines, {total_bytes} bytes): {}",
            path.display()
        );
        let short = format!("# lines {start}.. out of range ({total} lines)");
        if budget.fits(&full, used) {
            emit(out, &full, &mut used)?;
        } else if budget.fits(&short, used) {
            emit(out, &short, &mut used)?;
        }
        return Ok(used);
    }
    let want_end = range.and_then(|r| r.end).unwrap_or(total).min(total);
    let inner = Budget {
        lines: budget.lines.saturating_sub(1),
        bytes: budget.bytes.saturating_sub(NOTICE_RESERVE_BYTES),
    };

    if start > 1 && inner.fits(lines[0], used) {
        emit(out, lines[0], &mut used)?;
    }
    let mut last = start - 1;
    for (i, line) in lines.iter().enumerate().take(want_end).skip(start - 1) {
        if !inner.fits(line, used) {
            break;
        }
        emit(out, line, &mut used)?;
        last = i + 1;
    }

    if last < total {
        let label = if last < want_end {
            "truncated"
        } else {
            "lines"
        };
        let win = (last + 1 - start).max(1);
        let shown = if last >= start {
            format!("{start}..{last}")
        } else {
            "none".to_string()
        };
        let next_start = last + 1;
        let next_end = (next_start + win - 1).min(total);
        let full = format!(
            "# {label} ({shown} of {total} lines, {total_bytes} bytes): {}  next: {next_cmd} --lines {next_start}:{next_end}",
            path.display()
        );
        let short =
            format!("# {label} ({shown}/{total}) next: {next_cmd} --lines {next_start}:{next_end}");
        let tiny = format!("# {label} ({shown}/{total})");
        if budget.fits(&full, used) {
            emit(out, &full, &mut used)?;
        } else if budget.fits(&short, used) {
            emit(out, &short, &mut used)?;
        } else if budget.fits(&tiny, used) {
            emit(out, &tiny, &mut used)?;
        }
    }
    Ok(used)
}

/// Write a `fn/` file honoring INV-OUT-1 (never copied to `out/`).
pub fn write_fn_file_bounded<W: Write>(
    path: &Path,
    content: &str,
    range: Option<LineRange>,
    budget: Budget,
    next_cmd: &str,
    out: &mut W,
) -> Result<Budget, CliError> {
    write_text_window(path, content, range, budget, next_cmd, out)
}

/// Write an `idx/` file honoring INV-OUT-1 and an optional `--lines` window.
pub fn write_idx_file_bounded<W: Write>(
    path: &Path,
    content: &str,
    range: Option<LineRange>,
    out: &mut W,
) -> Result<(), CliError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    write_text_window(
        path,
        content,
        range,
        Budget::FULL,
        &format!("lyse view idx/{name}"),
        out,
    )?;
    Ok(())
}

/// Write generated output made of atomic groups (for example a header line plus a
/// `lyse-frame` block) within `budget`, honoring an optional `--lines` window.
///
/// Lines are numbered as if the whole output were printed: `header` is line 1 and
/// the groups follow. A group is printed whole or not at all, so a framed block is
/// never split; a group that starts inside the window is printed whole. When groups are left out, a final line gives the shown window and
/// the `--lines` window that continues it.
pub fn write_groups_bounded<W: Write>(
    header: Option<&str>,
    groups: &[Vec<String>],
    range: Option<LineRange>,
    budget: Budget,
    out: &mut W,
) -> Result<Budget, CliError> {
    let mut used = Budget { lines: 0, bytes: 0 };
    let inner = Budget {
        lines: budget.lines.saturating_sub(1),
        bytes: budget.bytes.saturating_sub(NOTICE_RESERVE_BYTES),
    };
    let start = range.map_or(1, |r| r.start);
    let end = range.and_then(|r| r.end);
    if let Some(h) = header
        && budget.fits(h, used)
    {
        emit(out, h, &mut used)?;
    }

    let mut line_no = usize::from(header.is_some());
    let total_lines = line_no + groups.iter().map(Vec::len).sum::<usize>();
    let mut shown_first: Option<usize> = None;
    let mut shown_last = 0usize;
    let mut shown_groups = 0usize;
    let mut stopped_at: Option<usize> = None;
    for group in groups {
        let first = line_no + 1;
        let last = line_no + group.len();
        line_no = last;
        if first < start {
            continue;
        }
        // A group that starts inside the window is shown whole, even past its end.
        if end.is_some_and(|e| first > e) {
            stopped_at.get_or_insert(first);
            continue;
        }
        if stopped_at.is_some() {
            continue;
        }
        let cost = Budget::of_lines(group);
        if used.lines + cost.lines > inner.lines || used.bytes + cost.bytes > inner.bytes {
            stopped_at = Some(first);
            continue;
        }
        for line in group {
            emit(out, line, &mut used)?;
        }
        shown_first.get_or_insert(first);
        shown_last = last;
        shown_groups += 1;
    }

    if let Some(next_start) = stopped_at {
        let shown = match shown_first {
            Some(a) => format!("{a}..{shown_last}"),
            None => "none".to_string(),
        };
        let win = shown_first
            .map_or(DEFAULT_MAX_LINES, |a| shown_last + 1 - a)
            .max(1);
        let line = format!(
            "# truncated ({shown} of {total_lines} lines, {shown_groups} of {} entries)  next: --lines {next_start}:{}",
            groups.len(),
            next_start + win - 1
        );
        let short = format!("# truncated ({shown}/{total_lines})");
        if budget.fits(&line, used) {
            emit(out, &line, &mut used)?;
        } else if budget.fits(&short, used) {
            emit(out, &short, &mut used)?;
        }
    }
    Ok(used)
}

fn emit<W: Write>(out: &mut W, line: &str, used: &mut Budget) -> Result<(), CliError> {
    out.write_all(line.as_bytes()).map_err(io_err)?;
    out.write_all(b"\n").map_err(io_err)?;
    used.lines += 1;
    used.bytes += line.len() + 1;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn write_text_window_never_exceeds_byte_budget_even_with_long_path() {
        let long_path = PathBuf::from(format!("/{}/0x401000.c", "a".repeat(400)));
        let mut content = String::new();
        for i in 0..50 {
            content.push_str(&format!("int line_{i} = {i};\n"));
        }
        for cap in [16usize, 48, 128, 255, 512] {
            let budget = Budget {
                lines: 10,
                bytes: cap,
            };
            let mut out = Vec::new();
            let used = write_text_window(
                &long_path,
                &content,
                None,
                budget,
                "lyse view 0x401000 --c",
                &mut out,
            )
            .unwrap();
            assert_eq!(used.bytes, out.len(), "cap={cap}");
            assert!(
                out.len() <= cap,
                "cap={cap}: wrote {} bytes: {}",
                out.len(),
                String::from_utf8_lossy(&out)
            );
            assert!(used.lines <= budget.lines, "cap={cap}");
        }
    }
}
