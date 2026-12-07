//! Bounded text form of a [`TraceScript`].
//!
//! One directive per line, `#` starts a comment, ASCII only:
//!
//! ```text
//! stop-on-entry
//! bp 0x401000
//! max-stops 16
//! timeout-ms 5000
//! mem 0x601000 32
//! regs 8
//! ```
//!
//! The parser builds the closed `lyse_proto` type and runs its validation, so the
//! text form can never express more than the wire form.

use core::fmt;

use lyse_proto::wire::{TraceBreakpoint, TraceMemProbe, TraceScript};

use crate::dap::parse_u64_text;

/// Maximum script text size.
pub const MAX_SCRIPT_BYTES: usize = 16 * 1024;
/// Maximum length of one line.
pub const MAX_SCRIPT_LINE: usize = 256;

/// Closed parse error with the 1-based line number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptError {
    TooLarge,
    NotAscii,
    LineTooLong(usize),
    UnknownDirective(usize),
    BadArgument(usize),
    Duplicate(usize),
    /// The finished script failed the closed-schema caps.
    Invalid,
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("E_SCRIPT_TOO_LARGE"),
            Self::NotAscii => f.write_str("E_SCRIPT_NOT_ASCII"),
            Self::LineTooLong(l) => write!(f, "E_SCRIPT_LINE_TOO_LONG(line {l})"),
            Self::UnknownDirective(l) => write!(f, "E_SCRIPT_UNKNOWN_DIRECTIVE(line {l})"),
            Self::BadArgument(l) => write!(f, "E_SCRIPT_BAD_ARGUMENT(line {l})"),
            Self::Duplicate(l) => write!(f, "E_SCRIPT_DUPLICATE(line {l})"),
            Self::Invalid => f.write_str("E_SCRIPT_INVALID"),
        }
    }
}

impl std::error::Error for ScriptError {}

/// Parse and validate a trace script.
pub fn parse_script(text: &str) -> Result<TraceScript, ScriptError> {
    if text.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptError::TooLarge);
    }
    if !text.is_ascii() {
        return Err(ScriptError::NotAscii);
    }
    let mut s = TraceScript {
        stop_on_entry: false,
        ..TraceScript::default()
    };
    let mut seen_max_stops = false;
    let mut seen_timeout = false;
    let mut seen_regs = false;
    let mut seen_entry = false;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        if raw.len() > MAX_SCRIPT_LINE {
            return Err(ScriptError::LineTooLong(line_no));
        }
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let directive = parts.next().unwrap_or("");
        let args: Vec<&str> = parts.collect();
        let bad = ScriptError::BadArgument(line_no);
        let num = |s: &str| parse_u64_text(s).ok_or(bad);
        let once = |seen: &mut bool| {
            if std::mem::replace(seen, true) {
                Err(ScriptError::Duplicate(line_no))
            } else {
                Ok(())
            }
        };
        match (directive, args.as_slice()) {
            ("stop-on-entry", []) => {
                once(&mut seen_entry)?;
                s.stop_on_entry = true;
            }
            ("bp", [va]) => s.breakpoints.push(TraceBreakpoint { va: num(va)? }),
            ("max-stops", [n]) => {
                once(&mut seen_max_stops)?;
                s.max_stops = u32::try_from(num(n)?).map_err(|_| bad)?;
            }
            ("timeout-ms", [n]) => {
                once(&mut seen_timeout)?;
                s.max_wall_ms = u32::try_from(num(n)?).map_err(|_| bad)?;
            }
            ("regs", [n]) => {
                once(&mut seen_regs)?;
                s.max_reg_snapshots = u32::try_from(num(n)?).map_err(|_| bad)?;
            }
            ("mem", [va, len]) => s.mem_probes.push(TraceMemProbe {
                va: num(va)?,
                len: u16::try_from(num(len)?).map_err(|_| bad)?,
            }),
            ("stop-on-entry" | "bp" | "max-stops" | "timeout-ms" | "regs" | "mem", _) => {
                return Err(bad);
            }
            _ => return Err(ScriptError::UnknownDirective(line_no)),
        }
    }
    s.validate().map_err(|_| ScriptError::Invalid)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::wire::{MAX_TRACE_BREAKPOINTS, MAX_TRACE_STOPS};

    #[test]
    fn parses_full_script() {
        let s = parse_script(
            "# demo\nstop-on-entry\nbp 0x401000\nbp 4198912 # decimal\nmax-stops 4\ntimeout-ms 2500\nmem 0x601000 0x20\nregs 2\n",
        )
        .unwrap();
        assert!(s.stop_on_entry);
        assert_eq!(
            s.breakpoints,
            vec![
                TraceBreakpoint { va: 0x401000 },
                TraceBreakpoint { va: 0x401200 }
            ]
        );
        assert_eq!(
            (s.max_stops, s.max_wall_ms, s.max_reg_snapshots),
            (4, 2500, 2)
        );
        assert_eq!(
            s.mem_probes,
            vec![TraceMemProbe {
                va: 0x601000,
                len: 32
            }]
        );
    }

    #[test]
    fn rejects_bad_scripts() {
        let too_many: String = (0..=MAX_TRACE_BREAKPOINTS)
            .map(|i| format!("bp 0x{:x}\n", 0x1000 + i))
            .collect();
        let cases = [
            ("bp\n", ScriptError::BadArgument(1)),
            ("bp 0xzz\n", ScriptError::BadArgument(1)),
            ("step 1\n", ScriptError::UnknownDirective(1)),
            (
                "bp 0x1\nmax-stops 1\nmax-stops 2\n",
                ScriptError::Duplicate(3),
            ),
            ("bp 0x1\nmem 0x10 0\n", ScriptError::Invalid),
            ("bp 0x1\nmem 0x10 70000\n", ScriptError::BadArgument(2)),
            ("max-stops 4\n", ScriptError::Invalid),
            ("bp 0x1\nbp 0x1\n", ScriptError::Invalid),
            (too_many.as_str(), ScriptError::Invalid),
            ("bp 0x1 # é\n", ScriptError::NotAscii),
        ];
        for (text, err) in cases {
            assert_eq!(parse_script(text).unwrap_err(), err, "{text:?}");
        }
        let over = format!("bp 0x1\nmax-stops {}\n", MAX_TRACE_STOPS + 1);
        assert_eq!(parse_script(&over).unwrap_err(), ScriptError::Invalid);
        assert_eq!(
            parse_script(&format!("bp 0x1 #{}\n", "a".repeat(MAX_SCRIPT_LINE))).unwrap_err(),
            ScriptError::LineTooLong(1)
        );
        assert_eq!(
            parse_script(&"#\n".repeat(MAX_SCRIPT_BYTES)).unwrap_err(),
            ScriptError::TooLarge
        );
    }
}
