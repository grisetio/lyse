use std::env;
use std::path::Path;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(lyse_link_libkrun)");
    println!("cargo:rerun-if-env-changed=LIBKRUN_LIB_DIR");

    let Ok(lib_dir) = env::var("LIBKRUN_LIB_DIR") else {
        // INV-WS-1: bare `cargo build` and `cargo test` succeed without libkrun
        // in LIBRARY_PATH. At runtime, KrunLib falls back to dlopen("libkrun...")
        // and never loads libkrunfw (INV-LIC-4).
        return;
    };

    let trimmed = lib_dir.trim();
    if trimmed.is_empty() {
        return;
    }

    // INV-LIC-4: defensive build-time guard against misconfigured paths.
    if trimmed.to_ascii_lowercase().contains("krunfw") {
        panic!("LIBKRUN_LIB_DIR must never reference libkrunfw (INV-LIC-4)");
    }

    let path = Path::new(trimmed);
    if !path.is_dir() {
        panic!("LIBKRUN_LIB_DIR does not exist or is not a directory: {trimmed}");
    }

    println!("cargo:rustc-link-search=native={trimmed}");
    println!("cargo:rustc-link-lib=dylib=krun");
    println!("cargo:rustc-cfg=lyse_link_libkrun");

    // Embed rpath on Unix targets so `lyse-vmm` resolves `libkrun` directly
    // without requiring DYLD_LIBRARY_PATH / LD_LIBRARY_PATH (which macOS SIP
    // strips across /usr/bin/sandbox-exec).
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" || target_os == "linux" {
        println!("cargo:rustc-link-arg-bin=lyse-vmm=-Wl,-rpath,{trimmed}");
    }
}
