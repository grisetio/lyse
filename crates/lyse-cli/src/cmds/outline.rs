#![forbid(unsafe_code)]

//! `lyse view 0xVA --outline`: a structural skeleton of a large `fn/` render with the
//! exact `--lines S:E` range of every landmark, so an agent jumps to the relevant slice
//! instead of paging blindly.
//!
//! The skeleton quotes only lines of the host-rendered `fn/` file, which `lyse view`
//! prints anyway (INV-RED-1..7), and caps each quoted line.

use lyse_proto::manifest::FnRenderKind;

/// Functions with at most this many lines print in full instead of as a skeleton.
pub const OUTLINE_FULL_MAX_LINES: usize = 120;
/// Most landmarks listed; shallow and large blocks win when there are more.
const MAX_LANDMARKS: usize = 72;
/// Longest quoted landmark text, in bytes.
const TEXT_MAX: usize = 72;
/// Smallest `if` block worth listing.
const MIN_IF_LINES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landmark {
    /// 1-based file line numbers, as `--lines` takes them.
    pub start: usize,
    pub end: usize,
    /// Brace depth of the statement inside the function body (1 = top level).
    pub depth: usize,
    pub kind: &'static str,
    pub text: String,
    /// `case` labels directly inside a `switch`.
    pub cases: usize,
}

/// Per-line brace depths: `(before, max, after)`.
fn brace_depths(lines: &[&str]) -> Vec<(usize, usize, usize)> {
    let mut depth = 0usize;
    let mut in_block_comment = false;
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let before = depth;
        let mut max = depth;
        let b = line.as_bytes();
        let mut i = 0usize;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if in_block_comment {
                if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 1;
                }
            } else if let Some(q) = quote {
                if c == b'\\' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            } else {
                match c {
                    b'/' if b.get(i + 1) == Some(&b'/') => break,
                    b'/' if b.get(i + 1) == Some(&b'*') => {
                        in_block_comment = true;
                        i += 1;
                    }
                    b'"' | b'\'' => quote = Some(c),
                    b'{' => {
                        depth += 1;
                        max = max.max(depth);
                    }
                    b'}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            i += 1;
        }
        out.push((before, max, depth));
    }
    out
}

fn keyword_at(s: &str, kw: &str) -> bool {
    s.strip_prefix(kw)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '(', '{']))
}

fn classify(trimmed: &str) -> Option<&'static str> {
    if keyword_at(trimmed, "switch") {
        Some("switch")
    } else if keyword_at(trimmed, "for")
        || keyword_at(trimmed, "while")
        || keyword_at(trimmed, "do")
    {
        Some("loop")
    } else if keyword_at(trimmed, "if") {
        Some("if")
    } else if is_label(trimmed) {
        Some("label")
    } else {
        None
    }
}

fn is_label(t: &str) -> bool {
    let Some(name) = t.strip_suffix(':') else {
        return false;
    };
    !name.is_empty()
        && name != "default"
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn clip(s: &str) -> String {
    if s.len() <= TEXT_MAX {
        return s.to_string();
    }
    let mut end = TEXT_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Signature range (1-based, inclusive) and every control-flow landmark of a C render.
/// `lines[0]` is the `// lyse gen=` header.
pub fn c_landmarks(lines: &[&str]) -> (Option<(usize, usize)>, Vec<Landmark>) {
    let depths = brace_depths(lines);
    // The signature runs from the first code line to the line that opens the body.
    let first_code = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*")
        })
        .map(|(i, _)| i);
    let body_open = depths.iter().position(|&(_, max, _)| max >= 1);
    let sig = match (first_code, body_open) {
        (Some(a), Some(b)) if b >= a => Some((a + 1, b + 1)),
        _ => None,
    };
    let mut marks: Vec<Landmark> = Vec::new();
    for (i, line) in lines.iter().enumerate().skip(1) {
        let trimmed = line.trim_start();
        // `} while (x);` closes a `do`, and `} else ...` continues an `if` chain.
        if trimmed.starts_with('}') {
            continue;
        }
        let Some(kind) = classify(trimmed) else {
            if (trimmed.starts_with("case ") || trimmed.starts_with("default:"))
                && let Some(sw) = marks
                    .iter_mut()
                    .rev()
                    .find(|m| m.kind == "switch" && m.end > i)
            {
                sw.cases += 1;
            }
            continue;
        };
        let d = depths[i].0;
        let end = if kind == "label" {
            i + 1
        } else {
            block_end(lines, &depths, i, d)
        };
        marks.push(Landmark {
            start: i + 1,
            end,
            depth: d,
            kind,
            text: clip(trimmed),
            cases: 0,
        });
    }
    (sig, marks)
}

/// Last line (1-based) of the statement starting at `i` with brace depth `d`.
fn block_end(lines: &[&str], depths: &[(usize, usize, usize)], i: usize, d: usize) -> usize {
    let mut opened = false;
    for j in i..lines.len() {
        let (_, max, after) = depths[j];
        if max > d {
            opened = true;
        }
        if opened && after <= d {
            return j + 1;
        }
        let t = lines[j].trim_end();
        if !opened && t.ends_with(';') && (j > i || !t.trim_start().starts_with("do")) {
            return j + 1;
        }
        if !opened && j > i + 2 {
            break;
        }
    }
    i + 1
}

/// Asm landmarks: each label line starts a block that runs to the next label.
pub fn asm_landmarks(lines: &[&str]) -> Vec<Landmark> {
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, l)| {
            !l.starts_with([' ', '\t', ';', '/', '#'])
                && l.trim_end().ends_with(':')
                && !l.trim().is_empty()
        })
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::with_capacity(starts.len());
    for (k, &s) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map_or(lines.len(), |&n| n);
        out.push(Landmark {
            start: s + 1,
            end,
            depth: 1,
            kind: "block",
            text: clip(lines[s].trim()),
            cases: 0,
        });
    }
    out
}

/// Keep at most [`MAX_LANDMARKS`]: every switch and loop plus `if` blocks of at least
/// [`MIN_IF_LINES`] lines, preferring shallow then large blocks; file order.
fn select(mut marks: Vec<Landmark>) -> (Vec<Landmark>, usize) {
    let total = marks.len();
    marks.retain(|m| m.kind != "if" || m.end + 1 - m.start >= MIN_IF_LINES);
    if marks.len() > MAX_LANDMARKS {
        let mut ranked: Vec<(usize, Landmark)> = marks.into_iter().enumerate().collect();
        ranked.sort_by_key(|(i, m)| {
            let kind_rank = match m.kind {
                "switch" => 0,
                "loop" => 1,
                "label" | "block" => 2,
                _ => 3,
            };
            (m.depth, kind_rank, std::cmp::Reverse(m.end - m.start), *i)
        });
        ranked.truncate(MAX_LANDMARKS);
        ranked.sort_by_key(|(i, _)| *i);
        marks = ranked.into_iter().map(|(_, m)| m).collect();
    }
    let shown = marks.len();
    (marks, total - shown)
}

/// The skeleton of `content`, or `None` when the render is short enough to print whole.
pub fn outline_lines(va: u64, kind: FnRenderKind, content: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.len() <= OUTLINE_FULL_MAX_LINES {
        return None;
    }
    let flag = match kind {
        FnRenderKind::C => "--c",
        FnRenderKind::Asm => "--asm",
    };
    let mut out = vec![
        lines[0].to_string(),
        format!(
            "// outline 0x{va:x} {flag}: {} lines; open a block with: lyse view 0x{va:x} {flag} --lines S:E",
            lines.len()
        ),
    ];
    let (sig, marks) = match kind {
        FnRenderKind::C => c_landmarks(&lines),
        FnRenderKind::Asm => (None, asm_landmarks(&lines)),
    };
    if let Some((a, b)) = sig {
        for (k, line) in lines.iter().enumerate().take(b.min(a + 3)).skip(a - 1) {
            out.push(format!(
                "--lines {}:{} sig {}",
                k + 1,
                k + 1,
                clip(line.trim())
            ));
        }
    }
    let counts = |k: &str| marks.iter().filter(|m| m.kind == k).count();
    let summary = format!(
        "// landmarks: switch={} loop={} if={} label={} block={}",
        counts("switch"),
        counts("loop"),
        counts("if"),
        counts("label"),
        counts("block"),
    );
    let (shown, hidden) = select(marks);
    out.push(summary);
    for m in &shown {
        let indent = "  ".repeat(m.depth.saturating_sub(1).min(6));
        let cases = if m.cases > 0 {
            format!(" [cases={}]", m.cases)
        } else {
            String::new()
        };
        out.push(format!(
            "--lines {}:{} {indent}{} {}{cases}",
            m.start, m.end, m.kind, m.text
        ));
    }
    if hidden > 0 {
        out.push(format!(
            "// {hidden} smaller or deeper landmarks not listed"
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_c() -> String {
        let mut s = String::from("// lyse gen=1 fn=0x401000 kind=c engine=kuna\n");
        s.push_str("int\n");
        s.push_str("sub_401000(int a, int b) {\n");
        s.push_str("  int i;\n");
        s.push_str("  for (i = 0; i < a; i = i + 1) {\n");
        s.push_str("    switch (b) {\n");
        s.push_str("    case 1:\n");
        s.push_str("      b = b + 1;\n");
        s.push_str("      break;\n");
        s.push_str("    case 2:\n");
        s.push_str("      b = \"}\" ;\n");
        s.push_str("      break;\n");
        s.push_str("    default:\n");
        s.push_str("      break;\n");
        s.push_str("    }\n");
        s.push_str("  }\n");
        s.push_str("  if (a != 0) {\n");
        s.push_str("    a = 1;\n");
        s.push_str("    a = 2;\n");
        s.push_str("  } else {\n");
        s.push_str("    a = 3;\n");
        s.push_str("  }\n");
        s.push_str("  if (b) return 0;\n");
        s.push_str("  do {\n");
        s.push_str("    a = a - 1;\n");
        s.push_str("  } while (a != 0);\n");
        s.push_str("LAB_1:\n");
        s.push_str("  return a;\n");
        s.push_str("}\n");
        s
    }

    #[test]
    fn c_landmarks_have_exact_ranges() {
        let src = sample_c();
        let lines: Vec<&str> = src.lines().collect();
        let (sig, marks) = c_landmarks(&lines);
        assert_eq!(sig, Some((2, 3)));
        let got: Vec<(usize, usize, usize, &str, usize)> = marks
            .iter()
            .map(|m| (m.start, m.end, m.depth, m.kind, m.cases))
            .collect();
        assert_eq!(
            got,
            vec![
                (5, 16, 1, "loop", 0),
                (6, 15, 2, "switch", 3),
                (17, 22, 1, "if", 0),
                (23, 23, 1, "if", 0),
                (24, 26, 1, "loop", 0),
                (27, 27, 1, "label", 0),
            ]
        );
    }

    #[test]
    fn short_functions_print_whole_and_long_ones_outline() {
        let src = sample_c();
        assert!(outline_lines(0x401000, FnRenderKind::C, &src).is_none());

        let mut big = src.replace("  return a;\n}\n", "");
        for _ in 0..150 {
            big.push_str("  a = a + 1;\n");
        }
        big.push_str("  return a;\n}\n");
        let out = outline_lines(0x401000, FnRenderKind::C, &big).unwrap();
        assert!(out[0].starts_with("// lyse gen=1 "));
        assert!(out[1].contains("lyse view 0x401000 --c --lines S:E"));
        assert!(out.iter().any(|l| l == "--lines 2:2 sig int"));
        assert!(
            out.iter()
                .any(|l| l == "--lines 5:16 loop for (i = 0; i < a; i = i + 1) {")
        );
        assert!(
            out.iter()
                .any(|l| l == "--lines 6:15   switch switch (b) { [cases=3]")
        );
        // The 1-line `if` is too small to list.
        assert!(!out.iter().any(|l| l.starts_with("--lines 23:23")));
        assert!(out.len() < 20);
    }

    #[test]
    fn asm_outline_splits_at_labels() {
        let mut s =
            String::from("// lyse gen=1 fn=0x401000 kind=asm engine=lyse-disasm\nsub_401000:\n");
        for i in 0..70 {
            s.push_str(&format!("  mov eax, {i}\n"));
        }
        s.push_str(".L1:\n");
        for _ in 0..70 {
            s.push_str("  ret\n");
        }
        let out = outline_lines(0x401000, FnRenderKind::Asm, &s).unwrap();
        assert!(out.iter().any(|l| l == "--lines 2:72 block sub_401000:"));
        assert!(out.iter().any(|l| l == "--lines 73:143 block .L1:"));
    }
}
