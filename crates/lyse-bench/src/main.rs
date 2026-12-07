#![forbid(unsafe_code)]

//! `lyse-bench`: gate suites for lyse (ARCHITECTURE.md 3.9, 6.6, 7, 8.1, 9.5).

mod canary;
mod corpus;
mod eval;
mod forgery;
mod leak;
mod perf;
mod scan;
mod state;
mod trustenv;
mod util;
mod workers;

use std::process::ExitCode;

const USAGE: &str = "\
lyse-bench: lyse gate suites (ARCHITECTURE.md 9.5)

USAGE:
  lyse-bench perf-synth --out <DIR>      synthetic published LYSE_STATE for the G-READ gate
  lyse-bench leak [options]              unique-marker leak suite (INV-RED-7)
  lyse-bench forgery [options]           attestation and tier forgery suite (INV-AUTH, INV-ATT)
  lyse-bench eval [options]              paired multi-arm evaluation harness (4-axis scorecard, Step 7)
  lyse-bench corpus [options]            corpus conformance: INV-CAP-1, boundary recall, T0/T2 timing,
                                         and verifier conformance (Steps 3 to 6)
  lyse-bench eval-state [options]        publish a LYSE_STATE snapshot of one sample (scripts/eval-arms)

Run `lyse-bench <command> --help` for the options of a command.
";

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("__mock-ghidra") {
        // Hidden: hostile stand-in for `analyzeHeadless` used by the leak suite.
        return ExitCode::from(workers::mock_ghidra_main(&raw[1..]) as u8);
    }
    let mut parser = lexopt::Parser::from_env();
    let cmd = match parser.next() {
        Ok(Some(lexopt::Arg::Value(v))) => v.to_string_lossy().into_owned(),
        Ok(Some(lexopt::Arg::Long("help") | lexopt::Arg::Short('h'))) | Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Some(other)) => {
            eprintln!("lyse-bench: unexpected argument {:?}\n\n{USAGE}", other);
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("lyse-bench: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match cmd.as_str() {
        "perf-synth" => perf::cmd_perf_synth(&mut parser),
        "forgery" => forgery::cmd_forgery(&mut parser),
        "leak" => leak::cmd_leak(&mut parser),
        "eval" => eval::cmd_eval(&mut parser),
        "corpus" => corpus::cmd_corpus(&mut parser),
        "eval-state" => leak::cmd_eval_state(&mut parser),
        _ => {
            eprintln!("lyse-bench: unknown command '{cmd}'\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("lyse-bench {cmd}: error: {e}");
            ExitCode::from(2)
        }
    }
}
