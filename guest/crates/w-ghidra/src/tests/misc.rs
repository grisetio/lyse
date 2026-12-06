//! CLI, launch command, and queue tests.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::cli::{self, CliError};
use crate::launch::{
    self, FORBIDDEN_FLAGS, JailConfig, LaunchConfig, POST_SCRIPT, PRE_SCRIPT, ScratchDir,
};
use crate::queue::{ResultCache, WorkQueue, order_by_centrality};
use lyse_proto::wire::{ErrorCode, TypedError, WorkerResponse};

fn cfg() -> LaunchConfig {
    LaunchConfig {
        sample: "/sample/bin".into(),
        headless: "/opt/ghidra/support/analyzeHeadless".into(),
        headless_prefix: Vec::new(),
        ghidra_home: Some("/opt/ghidra".into()),
        script_dir: "/opt/lyse/w-ghidra/java".into(),
        scratch_root: "/scratch".into(),
        java_home: Some("/opt/jdk".into()),
        max_cpu: Some(2),
        analysis_timeout_s: Some(600),
        jail: None,
        path_env: None,
    }
}

fn strs(v: &[OsString]) -> Vec<String> {
    v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
}

#[test]
fn headless_command_has_scripts_and_no_network_flags() {
    let spec = launch::child_spec(&cfg(), Path::new("/scratch/w-ghidra-x"), "abc123");
    assert_eq!(
        spec.program,
        PathBuf::from("/opt/ghidra/support/analyzeHeadless")
    );
    let a = strs(&spec.args);
    assert_eq!(a[0], "/scratch/w-ghidra-x/project");
    assert_eq!(a[1], "lyse");
    let pos = |s: &str| a.iter().position(|x| x == s).unwrap();
    assert_eq!(a[pos("-import") + 1], "/sample/bin");
    assert_eq!(a[pos("-preScript") + 1], PRE_SCRIPT);
    assert_eq!(a[pos("-postScript") + 1], POST_SCRIPT);
    assert_eq!(
        a[pos("-postScript") + 2],
        "abc123",
        "nonce is the post-script argument"
    );
    assert!(a.contains(&"-deleteProject".to_string()));
    assert!(
        a.contains(&"-readOnly".to_string()),
        "imports are never saved"
    );
    assert_eq!(a[pos("-max-cpu") + 1], "2");
    for f in FORBIDDEN_FLAGS {
        assert!(!a.iter().any(|x| x == f), "forbidden flag {f}");
    }
    assert!(!a.iter().any(|x| x.starts_with("ghidra:")));
    assert!(
        !a.iter()
            .any(|x| x.to_ascii_lowercase().contains("pyghidra"))
    );

    let env: Vec<(String, String)> = spec
        .env
        .iter()
        .map(|(k, v)| (k.to_string_lossy().into(), v.to_string_lossy().into()))
        .collect();
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(get("HOME").as_deref(), Some("/scratch/w-ghidra-x/home"));
    assert_eq!(get("JAVA_HOME").as_deref(), Some("/opt/jdk"));
    assert!(
        get("JAVA_TOOL_OPTIONS")
            .unwrap()
            .contains("-Duser.home=/scratch/w-ghidra-x/home")
    );
}

#[test]
fn jail_wraps_the_headless_command() {
    let mut c = cfg();
    c.jail = Some(JailConfig {
        program: "/usr/bin/lyse-jail".into(),
        extra_args: vec!["--namespaces".into()],
    });
    let spec = launch::child_spec(&c, Path::new("/scratch/s"), "n");
    assert_eq!(spec.program, PathBuf::from("/usr/bin/lyse-jail"));
    let a = strs(&spec.args);
    assert_eq!(&a[..2], ["--profile", "jvm-decompiler"]);
    let sep = a.iter().position(|x| x == "--").unwrap();
    let jail = &a[..sep];
    assert!(jail.windows(2).any(|w| w == ["--rw", "/scratch/s"]));
    assert!(jail.windows(2).any(|w| w == ["--ro", "/sample/bin"]));
    assert!(jail.windows(2).any(|w| w == ["--exec", "/opt/ghidra"]));
    assert!(jail.windows(2).any(|w| w == ["--exec", "/opt/jdk"]));
    assert!(jail.contains(&"--namespaces".to_string()));
    assert_eq!(a[sep + 1], "/opt/ghidra/support/analyzeHeadless");
}

#[test]
fn java_argfile_prefix_comes_before_the_headless_arguments() {
    let mut c = cfg();
    c.headless = "/jdk/bin/java".into();
    c.headless_prefix = vec!["@/opt/ghidra/support/headless.args".into()];
    let spec = launch::child_spec(&c, Path::new("/scratch/s"), "n");
    assert_eq!(spec.program, PathBuf::from("/jdk/bin/java"));
    let a = strs(&spec.args);
    assert_eq!(a[0], "@/opt/ghidra/support/headless.args");
    assert_eq!(a[1], "/scratch/s/project");
    // The JVM itself: no process group, which `jvm-decompiler` would deny.
    assert!(!spec.own_group);
    assert!(launch::child_spec(&cfg(), Path::new("/scratch/s"), "n").own_group);

    c.jail = Some(JailConfig {
        program: "/bin/lyse-jail".into(),
        extra_args: vec![],
    });
    let a = strs(&launch::child_spec(&c, Path::new("/scratch/s"), "n").args);
    let sep = a.iter().position(|x| x == "--").unwrap();
    assert_eq!(
        &a[sep + 1..sep + 4],
        [
            "/jdk/bin/java",
            "@/opt/ghidra/support/headless.args",
            "/scratch/s/project"
        ]
    );

    let parsed = cli::parse(
        [
            "--sample",
            "/s",
            "--headless",
            "/jdk/bin/java",
            "--headless-arg",
            "@/g/support/headless.args",
            "--headless-arg",
            "-Xmx1G",
            "--script-dir",
            "/d",
        ]
        .map(OsString::from),
    )
    .unwrap();
    assert_eq!(
        strs(&parsed.launch.headless_prefix),
        ["@/g/support/headless.args", "-Xmx1G"]
    );
}

#[test]
fn scratch_dir_is_removed_on_drop() {
    let root = std::env::temp_dir().join(format!("w-ghidra-test-{}", launch::new_nonce()));
    let path = {
        let s = ScratchDir::create(&root, &launch::new_nonce()).unwrap();
        assert!(s.path().join("project").is_dir());
        s.path().to_path_buf()
    };
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn only_non_regular_samples_are_staged() {
    let root = std::env::temp_dir().join(format!("w-ghidra-test-{}", launch::new_nonce()));
    let s = ScratchDir::create(&root, &launch::new_nonce()).unwrap();
    let file = s.path().join("regular.bin");
    std::fs::write(&file, b"\x7fELF").unwrap();
    assert_eq!(launch::stage_sample(&file, s.path()).unwrap(), None);

    // A device stands in for the guest's /dev/vdb.
    let staged = launch::stage_sample(Path::new("/dev/null"), s.path())
        .unwrap()
        .expect("a device is staged");
    assert_eq!(
        staged,
        s.path().join(launch::STAGED_SAMPLE_DIR).join("null")
    );
    assert!(staged.is_file());
    drop(s);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn nonces_are_unique_hex() {
    let a = launch::new_nonce();
    let b = launch::new_nonce();
    assert_ne!(a, b);
    assert_eq!(a.len(), 32);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[test]
fn cli_parses_and_rejects() {
    let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    let ok = cli::parse(args(&[
        "--sample",
        "/s",
        "--headless",
        "/h",
        "--script-dir",
        "/j",
        "--link-base",
        "0x400000",
        "--timeout-s",
        "45",
        "--slice-sha256",
        &"ab".repeat(32),
        "--jail",
        "/bin/lyse-jail",
        "--jail-arg",
        "--namespaces",
    ]))
    .unwrap();
    assert_eq!(ok.link_base, Some(0x400000));
    assert_eq!(ok.timeout_s, 45);
    assert_eq!(ok.slice.unwrap().as_bytes(), &[0xab; 32]);
    assert_eq!(
        ok.launch.jail.unwrap().extra_args,
        vec![OsString::from("--namespaces")]
    );

    let bad = [
        (vec!["--sample", "/s"], CliError::MissingRequired),
        (vec!["--bogus", "x"], CliError::UnknownFlag),
        (vec!["--sample"], CliError::MissingValue),
        (vec!["--timeout-s", "0"], CliError::BadValue),
        (vec!["--link-base", "400000"], CliError::BadValue),
        (vec!["--slice-sha256", "AB"], CliError::BadValue),
        (vec!["--help"], CliError::Help),
    ];
    for (a, want) in bad {
        assert_eq!(cli::parse(args(&a)).unwrap_err(), want, "{a:?}");
    }
}

#[test]
fn queue_keeps_priority_order() {
    let mut q = WorkQueue::new();
    q.push(3u64);
    q.extend_prioritized([1, 2]);
    assert_eq!(q.len(), 3);
    assert_eq!(
        [q.pop(), q.pop(), q.pop(), q.pop()],
        [Some(3), Some(1), Some(2), None]
    );
    assert!(q.is_empty());

    let ordered = order_by_centrality(vec![(0x10, 5), (0x20, 9), (0x30, 5), (0x20, 1), (0x40, 0)]);
    assert_eq!(ordered, vec![0x20, 0x10, 0x30, 0x40]);
}

#[test]
fn result_cache_is_bounded() {
    let mut c = ResultCache::new(2);
    let r = |d| WorkerResponse::Error(TypedError::new(ErrorCode::Internal, d));
    c.insert([0; 32], 1, r(1));
    c.insert([0; 32], 2, r(2));
    c.insert([0; 32], 3, r(3));
    assert_eq!(c.len(), 2);
    assert!(c.get(&[0; 32], 1).is_none());
    assert_eq!(c.get(&[0; 32], 3), Some(&r(3)));
    assert!(c.get(&[1; 32], 3).is_none());
    let mut none = ResultCache::new(0);
    none.insert([0; 32], 1, r(1));
    assert!(none.is_empty());
}
