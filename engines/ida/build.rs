fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=IDADIR");
    #[cfg(feature = "ida-sdk")]
    link_ida();
}

#[cfg(feature = "ida-sdk")]
fn link_ida() {
    if std::env::var_os("IDADIR").is_some() {
        if let Err(e) = idalib_build::configure_linkage() {
            panic!("ida-sdk: cannot configure IDA linkage from IDADIR: {e}");
        }
    } else {
        println!(
            "cargo::warning=IDADIR is not set; linking IDA SDK stubs (w-ida will report the tier unavailable at run time)"
        );
        idalib_build::configure_idasdk_linkage();
    }
}
