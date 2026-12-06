//! `lyse-jail` command-line entry point. See `lyse-jail --help`.

use lyse_jail::bpf::disassemble;
use lyse_jail::cli::{Command, USAGE, parse};
use lyse_jail::profile::{exec_gate_spec, filter_spec};
use lyse_jail::{Mode, Profile, Violation};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let cmd = match parse(std::env::args_os().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lyse-jail: {e}\n\n{USAGE}");
            return 2;
        }
    };
    match cmd {
        Command::Help => {
            print!("{USAGE}");
            0
        }
        Command::Version => {
            println!("lyse-jail {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Command::DumpFilter {
            profile,
            arch,
            mode,
        } => {
            let spec = filter_spec(profile, arch, mode, Violation::Errno);
            match spec.compile() {
                Ok(prog) => {
                    println!(
                        "; profile {profile}, arch {arch}, mode {mode:?}, {} instructions",
                        prog.len()
                    );
                    print!("{}", disassemble(&prog, Some(arch)));
                    if profile == Profile::StrictRust && mode == Mode::Launcher {
                        let gate = exec_gate_spec(arch).compile().expect("gate compiles");
                        println!("; exec gate (stacked), {} instructions", gate.len());
                        print!("{}", disassemble(&gate, Some(arch)));
                    }
                    0
                }
                Err(e) => {
                    eprintln!("lyse-jail: {e}");
                    1
                }
            }
        }
        other => run_linux(other),
    }
}

#[cfg(target_os = "linux")]
fn run_linux(cmd: Command) -> i32 {
    use lyse_jail::{linux, selftest};
    match cmd {
        Command::Run(cfg) => linux::launch(&cfg),
        Command::SelfTest(p) => selftest::run_self_test(p),
        Command::SelfTestProbe(p) => selftest::run_probe(p),
        Command::SelfTestGate => selftest::run_gate_probe(),
        Command::Help | Command::Version | Command::DumpFilter { .. } => {
            unreachable!("handled above")
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_linux(cmd: Command) -> i32 {
    match cmd {
        Command::Run(_) => {
            eprintln!(
                "lyse-jail: unsupported: seccomp, Landlock, and namespaces exist only on Linux"
            );
            125
        }
        _ => {
            eprintln!("lyse-jail: unsupported: the self-test needs Linux");
            4
        }
    }
}
