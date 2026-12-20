use lyse_guest::config::{self, Cli, USAGE};
use lyse_guest::{ServeEnd, Supervisor};

fn main() {
    std::process::exit(run());
}

fn is_pid1() -> bool {
    std::process::id() == 1
}

fn run() -> i32 {
    let pid1 = is_pid1();
    let cli = match config::parse(std::env::args_os().skip(1), pid1) {
        Ok(c) => c,
        Err(e) => {
            if pid1 {
                lyse_guest_power_off();
            }
            eprintln!("lyse-guest: {e}\n\n{USAGE}");
            return 2;
        }
    };
    let (config, transport, init) = match cli {
        Cli::Help => {
            print!("{USAGE}");
            return 0;
        }
        Cli::Version => {
            println!("lyse-guest {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Cli::Run {
            config,
            transport,
            init,
        } => (*config, transport, init),
    };

    if let Some(opts) = init {
        run_init(config, &transport, &opts);
    }

    become_subreaper();
    let mut chan = match lyse_guest::transport::open(&transport) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "lyse-guest: cannot open host channel: os error {}",
                e.raw_os_error().unwrap_or(0)
            );
            return 3;
        }
    };
    let sup = Supervisor::new(config);
    let end = sup.serve(&mut chan);
    drop(sup);
    match end {
        ServeEnd::HostClosed | ServeEnd::SingleShotDone => 0,
        ServeEnd::ProtocolError | ServeEnd::WriteFailed => 1,
    }
}

#[cfg(target_os = "linux")]
fn run_init(
    config: lyse_guest::Config,
    transport: &lyse_guest::TransportSpec,
    opts: &config::InitOpts,
) -> ! {
    lyse_guest::init::run(config, transport, opts)
}

#[cfg(not(target_os = "linux"))]
fn run_init(
    _config: lyse_guest::Config,
    _transport: &lyse_guest::TransportSpec,
    _opts: &config::InitOpts,
) -> ! {
    eprintln!("lyse-guest: --init needs Linux");
    std::process::exit(2)
}

#[cfg(target_os = "linux")]
fn lyse_guest_power_off() -> ! {
    lyse_guest::init::power_off()
}

#[cfg(not(target_os = "linux"))]
fn lyse_guest_power_off() -> ! {
    std::process::exit(2)
}

#[cfg(target_os = "linux")]
fn become_subreaper() {
    if lyse_guest::init::set_child_subreaper().is_ok() {
        lyse_guest::init::default_sigchld();
        lyse_guest::reap::start_global_reaper();
    }
}

#[cfg(not(target_os = "linux"))]
fn become_subreaper() {}
