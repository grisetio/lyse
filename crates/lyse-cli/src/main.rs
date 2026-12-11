#![forbid(unsafe_code)]

//! `lyse` — fast, read-direct CLI for agent-native reverse engineering (§3.1–§3.9).

mod attest;
mod cmds;
mod daemon;
mod db;
mod env;
mod error;
mod graph;
mod output;

use std::io::{self, Write};

use lexopt::prelude::*;
use lyse_proto::exit_code::ExitCode;

use crate::error::CliError;

const USAGE: &str = "\
lyse 0.1.0 — agent-native reverse engineering CLI

USAGE:
  lyse [--ws <slice_sha256_prefix>] <verb> [args...]

VERBS:
  open   <path> [--wait] [--timeout <s>] [--preanalyze]
  view   <0xVA|VA>... [--c] [--asm] [--lines S[:E]] [--depth 0..3] [--no-ctx] [--deref-strings] [--deref-syms] [--rodata] [--outline] [--t3] [--verify]
  view   (--match <s> | --all) [--c] [--asm] [--lines S[:E]] [--depth 0..3] [--deref-syms] [--rodata] [--outline]
  view   idx/strings.tsv [--match <s>] [--referenced] [--deref] [--lines S[:E]]
  view   idx/functions.tsv [--match <s>] [--deref-syms] [--app-only] [--sort centrality|size|va] [--lines S[:E]]
  view   <idx/NAME|claim@ID|att@ID|str@...|sym@...>... [--max-bytes <n>] [--verify]
  q      '<sql>' [--header] [--hex] [--verify]
  query  paths --to <import|0xVA> [--max-depth N] | consts <hex|0xIMM|str:text> | suspicious [--limit N]
  diff   [<ws_old> [ws_new]] [--fn 0xVA] [--c|--asm]
  dossier <0xVA> [--depth 0..3] [--lines S[:E]] | --audit | --diff <ws_old>
  mem    <va> [len] [--hex | --ascii | --u8|--u16|--u32|--u64 [--be]] [--max-bytes <n>]
  claim  <name|sig|type|const|impl|note> <VA> <value> [--check bytes|equiv]
  claim  impl <VA> (<source> | --file <path|-> | --src <path|->) [--domain <spec>] [--stub <spec>]... [--data [name=]0xVA:LEN[:u8|u16|u32|u64|u16be|u32be|u64be]]...
  claim  --retract <id> | transfer --from <slice> [--to <slice>] [--dry-run]
  check  <claim_id|j-JOB> --mode bytes|equiv
  run    [--bp 0xVA]... [--entry] [--mem 0xVA:LEN]... [--regs N] [--max-stops N] [--timeout-ms N] [--backend auto|firecracker|lume|cold-linux] [--wait]
  status [job_id] [--verify]
  calc   '<c17: void calc(void){out_hex(buf,n);} | uint64_t calc(void){...}>' | --src -  [--data [name=]0xVA:BYTES[:u32|...]]... [--ascii]   (sandboxed, hex-only stdout; --ascii adds framed text)
  solve  <0xVA> [--summary] [--in buf<N>:<len>|arg<N>:u64:<v>|arg<N>:hex:<hex>]... [--ret <v>|--ret-ne <v>|--out buf<N>:<hex>] [--ascii] [--timeout-ms <ms>] [--max-steps <n>]   (pure-static SLEIGH transform solve)
  eval   <0xVA> [--in buf:<hex>|buf:zero:<len>|u64:<v>]... [--probe] [--tap 0xVA:<arg>:<len>]... [--capture 0xVA:<len>]... [--max-insns <n>] [--ascii]   (Zone 2A micro-emulation; lysed --enable-eval)

  view, claim, and check block by default (view 15 s, --t3 120 s, claim/check 30 s);
  --no-wait queues and prints the job ID; --wait [--timeout <s>] blocks up to 300 s.
  `lyse <verb> --help` prints one verb's flags.
";

fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => code.into(),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{}", err.message);
            err.code.into()
        }
    }
}

fn run() -> Result<ExitCode, CliError> {
    let mut parser = lexopt::Parser::from_env();
    let mut ws_flag: Option<String> = None;

    while let Some(arg) = parser
        .next()
        .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
    {
        match arg {
            Short('h') | Long("help") => {
                let _ = io::stdout().write_all(USAGE.as_bytes());
                return Ok(ExitCode::Success);
            }
            Short('V') | Long("version") => {
                println!("lyse {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::Success);
            }
            Long("ws") => {
                let v = parser
                    .value()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?
                    .string()
                    .map_err(|e| CliError::usage(format!("E_INVALID_REQUEST: {e}")))?;
                ws_flag = Some(v);
            }
            Value(val) => {
                let verb = val
                    .into_string()
                    .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 verb"))?;
                return match verb.as_str() {
                    "open" => cmds::open::execute(&mut parser, &mut ws_flag),
                    "view" => cmds::view::execute(&mut parser, &mut ws_flag),
                    "q" => cmds::query::execute(&mut parser, &mut ws_flag, "q"),
                    "query" => cmds::query::execute(&mut parser, &mut ws_flag, "query"),
                    "diff" => cmds::diff::execute(&mut parser, &mut ws_flag),
                    "dossier" => cmds::dossier::execute(&mut parser, &mut ws_flag),
                    "mem" => cmds::mem::execute(&mut parser, &mut ws_flag),
                    "claim" => cmds::claim::execute(&mut parser, &mut ws_flag),
                    "check" => cmds::check::execute(&mut parser, &mut ws_flag),
                    "run" => cmds::run::execute(&mut parser, &mut ws_flag),
                    "status" => cmds::status::execute(&mut parser, &mut ws_flag),
                    "calc" => cmds::calc::execute(&mut parser, &mut ws_flag),
                    "solve" => cmds::solve::execute(&mut parser, &mut ws_flag),
                    "eval" => cmds::eval::execute(&mut parser, &mut ws_flag),
                    _ => Err(CliError::usage(format!(
                        "E_INVALID_REQUEST: unknown verb '{verb}' (expected open|status|view|q|query|diff|dossier|mem|claim|check|run|calc|solve|eval)"
                    ))),
                };
            }
            _ => {
                return Err(CliError::usage(format!(
                    "E_INVALID_REQUEST: unexpected argument: {}",
                    arg.unexpected()
                )));
            }
        }
    }

    let _ = io::stderr().write_all(USAGE.as_bytes());
    Ok(ExitCode::UsageError)
}
