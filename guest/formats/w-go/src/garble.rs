#![forbid(unsafe_code)]

//! Heuristics for `garble`-obfuscated Go binaries.
//!
//! garble replaces package paths and many identifiers with short random
//! base64-like names, rewrites file names, and strips module information.
//! These heuristics read names inside the worker and report counts, ratios
//! in permille, and a closed verdict. No name leaves this module.

use crate::out::JsonOut;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    None,
    Weak,
    Likely,
    Strong,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Weak => "weak",
            Self::Likely => "likely",
            Self::Strong => "strong",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metrics {
    pub funcs: u64,
    pub runtime_funcs: u64,
    pub std_funcs: u64,
    pub main_funcs: u64,
    pub thirdparty_funcs: u64,
    /// Functions whose package path is one random-looking element.
    pub random_pkg_funcs: u64,
    /// Functions whose last identifier looks random.
    pub random_ident_funcs: u64,
    pub files: u64,
    pub random_files: u64,
    /// Mean Shannon entropy of package elements, in milli-bits per byte.
    pub pkg_entropy_milli: u64,
    pub buildinfo_present: bool,
    pub modinfo_present: bool,
    pub score: u32,
}

/// Shannon entropy in milli-bits per byte.
pub fn entropy_milli(s: &[u8]) -> u64 {
    if s.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &c in s {
        counts[c as usize] += 1;
    }
    let n = s.len() as f64;
    let h: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    (h * 1000.0) as u64
}

/// A base64-like token: 5..=24 alphanumerics (plus `_`), with an uppercase
/// letter after a lowercase one or a digit between letters. Go package names
/// are conventionally lowercase, so this rarely fires on real packages.
pub fn looks_random(s: &[u8]) -> bool {
    if !(5..=24).contains(&s.len()) || !s.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return false;
    }
    let mut lower_then_upper = 0;
    let mut digit_inside = false;
    for w in s.windows(2) {
        if w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase() {
            lower_then_upper += 1;
        }
        if w[0].is_ascii_alphabetic() && w[1].is_ascii_digit() {
            digit_inside = true;
        }
    }
    let upper = s.iter().filter(|c| c.is_ascii_uppercase()).count();
    (lower_then_upper >= 2 || (digit_inside && upper >= 1)) && entropy_milli(s) >= 2300
}

/// Split a Go symbol into `(package path, identifier)`.
fn split_symbol(name: &[u8]) -> (&[u8], &[u8]) {
    let slash = name.iter().rposition(|&c| c == b'/').map_or(0, |p| p + 1);
    match name[slash..].iter().position(|&c| c == b'.') {
        Some(d) => (&name[..slash + d], &name[slash + d + 1..]),
        None => (name, &name[..0]),
    }
}

fn last_ident(id: &[u8]) -> &[u8] {
    let start = id
        .iter()
        .rposition(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
        .map_or(0, |p| p + 1);
    &id[start..]
}

pub fn analyze(
    names: &[&[u8]],
    files: &[&[u8]],
    buildinfo_present: bool,
    modinfo_present: bool,
) -> Metrics {
    let mut m = Metrics {
        funcs: names.len() as u64,
        files: files.len() as u64,
        buildinfo_present,
        modinfo_present,
        ..Metrics::default()
    };
    let mut ent_sum = 0u64;
    let mut ent_n = 0u64;
    for name in names {
        let (pkg, ident) = split_symbol(name);
        let first = pkg.split(|&c| c == b'/').next().unwrap_or(pkg);
        if pkg == b"runtime" || pkg.starts_with(b"runtime/") || pkg.starts_with(b"internal/") {
            m.runtime_funcs += 1;
        } else if pkg == b"main" {
            m.main_funcs += 1;
        } else if first.contains(&b'.') {
            m.thirdparty_funcs += 1;
        } else if looks_random(pkg) {
            m.random_pkg_funcs += 1;
        } else {
            m.std_funcs += 1;
        }
        if !pkg.is_empty() {
            ent_sum += entropy_milli(pkg.rsplit(|&c| c == b'/').next().unwrap_or(pkg));
            ent_n += 1;
        }
        if looks_random(last_ident(ident)) {
            m.random_ident_funcs += 1;
        }
    }
    for f in files {
        let base = f.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(f);
        let stem = base.strip_suffix(b".go").unwrap_or(base);
        if looks_random(stem) {
            m.random_files += 1;
        }
    }
    m.pkg_entropy_milli = ent_sum.checked_div(ent_n).unwrap_or(0);
    let permille = |a: u64, b: u64| a.saturating_mul(1000).checked_div(b).unwrap_or(0);
    let nonruntime = m.funcs - m.runtime_funcs;
    let mut score = 0u32;
    if permille(m.random_pkg_funcs, nonruntime) >= 300 {
        score += 3;
    } else if m.random_pkg_funcs > 0 {
        score += 1;
    }
    if permille(m.random_ident_funcs, m.funcs) >= 200 {
        score += 2;
    }
    if permille(m.random_files, m.files) >= 300 {
        score += 2;
    }
    if m.funcs > 0 && (!buildinfo_present || !modinfo_present) {
        score += 1;
    }
    if m.funcs > 0 && m.main_funcs == 0 {
        score += 1;
    }
    m.score = score;
    m
}

impl Metrics {
    pub fn verdict(&self) -> Verdict {
        match self.score {
            0..=1 => Verdict::None,
            2..=3 => Verdict::Weak,
            4..=5 => Verdict::Likely,
            _ => Verdict::Strong,
        }
    }

    pub fn write_json(&self, j: &mut JsonOut) {
        j.begin_obj();
        j.field_name("verdict", self.verdict().as_str());
        j.field_u64("score", u64::from(self.score));
        for (k, v) in [
            ("funcs", self.funcs),
            ("runtime_funcs", self.runtime_funcs),
            ("std_funcs", self.std_funcs),
            ("main_funcs", self.main_funcs),
            ("thirdparty_funcs", self.thirdparty_funcs),
            ("random_pkg_funcs", self.random_pkg_funcs),
            ("random_ident_funcs", self.random_ident_funcs),
            ("files", self.files),
            ("random_files", self.random_files),
            ("pkg_entropy_milli", self.pkg_entropy_milli),
        ] {
            j.field_u64(k, v);
        }
        j.field_bool("buildinfo_present", self.buildinfo_present);
        j.field_bool("modinfo_present", self.modinfo_present);
        j.end_obj();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn randomness_classifier() {
        for r in [&b"aZ3kQ9xT"[..], b"Xq7bLm2P", b"pQrStUvW1"] {
            assert!(looks_random(r), "{}", String::from_utf8_lossy(r));
        }
        for n in [
            &b"fmt"[..],
            b"strings",
            b"encoding",
            b"ServeHTTP",
            b"main",
            b"http2",
            b"sha256",
        ] {
            assert!(!looks_random(n), "{}", String::from_utf8_lossy(n));
        }
    }

    #[test]
    fn plain_binary_scores_none() {
        let names: Vec<&[u8]> = vec![
            b"runtime.main",
            b"main.main",
            b"fmt.Println",
            b"github.com/x/y.(*T).Run",
            b"net/http.(*Server).Serve",
        ];
        let files: Vec<&[u8]> = vec![b"/src/main.go", b"/go/src/fmt/print.go"];
        let m = analyze(&names, &files, true, true);
        assert_eq!(m.verdict(), Verdict::None);
        assert_eq!(
            (
                m.runtime_funcs,
                m.main_funcs,
                m.std_funcs,
                m.thirdparty_funcs
            ),
            (1, 1, 2, 1)
        );
    }

    #[test]
    fn garbled_binary_scores_strong() {
        let names: Vec<&[u8]> = vec![
            b"runtime.main",
            b"aZ3kQ9xT.Xq7bLm2P",
            b"Xq7bLm2P.pQrStUvW1",
            b"pQrStUvW1.aZ3kQ9xT",
            b"fmt.Println",
        ];
        let files: Vec<&[u8]> = vec![b"aZ3kQ9xT.go", b"Xq7bLm2P.go"];
        let m = analyze(&names, &files, true, false);
        assert_eq!(m.random_pkg_funcs, 3);
        assert_eq!(m.verdict(), Verdict::Strong);
        let mut j = JsonOut::new();
        m.write_json(&mut j);
        assert!(!j.into_string().contains("aZ3k"));
    }
}
