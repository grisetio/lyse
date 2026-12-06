//! End-to-end tests of the `lyse-jail` binary.
//!
//! The portable tests run everywhere. The Linux tests run the real
//! self-tests and the launcher; they print the self-test output so a CI log
//! shows every probe.

use std::process::Command;

fn jail() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lyse-jail"))
}

#[test]
fn usage_error_exits_2() {
    let out = jail().arg("--bogus").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option"));
}

#[test]
fn dump_filter_lists_both_filters() {
    for arch in ["aarch64", "x86_64"] {
        let out = jail()
            .args(["--dump-filter", "strict-rust", "--arch", arch])
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("; socket"), "{text}");
        assert!(text.contains("exec gate"), "{text}");
        assert!(text.contains("ret user-notif"), "{text}");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn run_is_unsupported_off_linux() {
    let out = jail()
        .args(["--profile", "strict-rust", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    let out = jail()
        .args(["--self-test", "strict-rust"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::jail;

    fn self_test(profile: &str) {
        let out = jail().args(["--self-test", profile]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        println!("{stdout}{stderr}");
        assert_eq!(
            out.status.code(),
            Some(0),
            "self-test {profile} failed:\n{stdout}{stderr}"
        );
        assert!(stdout.contains("PASS  seccomp"));
    }

    #[test]
    fn self_test_strict_rust() {
        self_test("strict-rust");
    }

    #[test]
    fn self_test_jvm_decompiler() {
        self_test("jvm-decompiler");
    }

    fn sh() -> String {
        for c in ["/bin/sh", "/usr/bin/sh"] {
            if std::path::Path::new(c).exists() {
                return c.to_string();
            }
        }
        "sh".to_string()
    }

    #[test]
    fn jvm_launcher_propagates_exit_status() {
        let out = jail()
            .args([
                "--profile",
                "jvm-decompiler",
                "--ro",
                "/",
                "--exec",
                "/",
                "--verbose",
                "--",
            ])
            .args([sh().as_str(), "-c", "exit 7"])
            .output()
            .unwrap();
        println!("{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(7));
    }

    #[test]
    fn strict_launcher_refuses_dynamic_targets() {
        let out = jail()
            .args(["--profile", "strict-rust", "--"])
            .arg(sh())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        // A static /bin/sh (busybox) is accepted; a dynamic one is refused.
        if err.contains("dynamically linked") {
            assert_eq!(out.status.code(), Some(126));
        }
    }

    #[test]
    fn missing_program_exits_127() {
        let out = jail()
            .args([
                "--profile",
                "jvm-decompiler",
                "--",
                "/nonexistent/lyse-jail-missing",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(127));
    }

    #[test]
    fn namespaces_make_the_target_pid_1() {
        let out = jail()
            .args([
                "--profile",
                "jvm-decompiler",
                "--namespaces",
                "--ro",
                "/",
                "--exec",
                "/",
                "--",
            ])
            .args([sh().as_str(), "-c", "echo $$"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() == Some(125) && stderr.contains("namespaces") {
            println!("skipped: {stderr}");
            return;
        }
        assert!(out.status.success(), "{stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1");
    }
}
