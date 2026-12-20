fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=BINARYNINJADIR");
    #[cfg(feature = "binja-sdk")]
    link_binja();
}

#[cfg(feature = "binja-sdk")]
fn link_binja() {
    let Some(path) = std::env::var_os("DEP_BINARYNINJACORE_PATH") else {
        panic!("binja-sdk: binaryninjacore-sys did not export DEP_BINARYNINJACORE_PATH");
    };
    let path = path.to_string_lossy();
    println!("cargo::rustc-link-lib=dylib=binaryninjacore");
    println!("cargo::rustc-link-search={path}");
    #[cfg(not(target_os = "windows"))]
    println!("cargo::rustc-link-arg=-Wl,-rpath,{path}");
}
