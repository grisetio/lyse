//! Links the user's IDA Pro 9.5 libraries only when the `ida-sdk` feature is
//! on. The default build links nothing and needs no IDA installation.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=IDADIR");
    #[cfg(feature = "ida-sdk")]
    link_ida();
}

#[cfg(feature = "ida-sdk")]
fn link_ida() {
    if std::env::var_os("IDADIR").is_some() {
        // Real installation: link `libida` and `libidalib` from `IDADIR` and
        // set the rpath so `w-ida` finds them at run time.
        if let Err(e) = idalib_build::configure_linkage() {
            panic!("ida-sdk: cannot configure IDA linkage from IDADIR: {e}");
        }
    } else {
        // No installation: link the stub libraries shipped in the vendored
        // SDK. The binary builds and type-checks but cannot open a database.
        println!(
            "cargo::warning=IDADIR is not set; linking IDA SDK stubs (w-ida will report the tier unavailable at run time)"
        );
        idalib_build::configure_idasdk_linkage();
    }
}
