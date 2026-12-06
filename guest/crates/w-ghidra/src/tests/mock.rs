//! Mock headless Ghidra. The test binary re-executes itself with only this
//! ignored test selected, and the test then speaks the post-script's
//! protocol on stdin/stdout. libtest's own stdout lines double as the log
//! noise that real `analyzeHeadless` prints.

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::thread;
use std::time::Duration;

use crate::json::{self, Value};
use crate::rpc::{ChildSpec, LINE_TAG, Limits};
use crate::service::{Service, ServiceConfig, Spawn, SpawnFn};
use lyse_proto::id::SliceSha256;

pub const ENV_SCENARIO: &str = "W_GHIDRA_MOCK";
pub const ENV_NONCE: &str = "W_GHIDRA_MOCK_NONCE";
pub const ENV_MARKER: &str = "W_GHIDRA_MOCK_MARKER";
pub const ENV_BASE: &str = "W_GHIDRA_MOCK_BASE";

/// Entries with special behavior in the mock (Ghidra addresses when the
/// image base equals the link base).
pub const VA_HANG: u64 = 0x401100;
pub const VA_CRASH: u64 = 0x401200;
pub const VA_REMOTE_ERR: u64 = 0x401300;
pub const VA_GARBAGE: u64 = 0x401400;
pub const VA_WRONG_ENTRY: u64 = 0x401500;
pub const VA_ENGINE_TIMEOUT: u64 = 0x401600;
pub const VA_HUGE: u64 = 0x401700;

pub fn slice() -> SliceSha256 {
    SliceSha256::from_bytes([0x5a; 32])
}

/// Child spec that runs the mock in `scenario`.
pub fn spec(scenario: &str, nonce: &str, marker: &str, base: u64) -> ChildSpec {
    let exe = std::env::current_exe().expect("current test executable");
    ChildSpec {
        program: exe,
        args: [
            "--ignored",
            "--exact",
            "tests::mock::mock_ghidra_child",
            "--nocapture",
            "--test-threads=1",
        ]
        .into_iter()
        .map(OsString::from)
        .collect(),
        env: vec![
            (ENV_SCENARIO.into(), scenario.into()),
            (ENV_NONCE.into(), nonce.into()),
            (ENV_MARKER.into(), marker.into()),
            (ENV_BASE.into(), format!("0x{base:x}").into()),
        ],
        cwd: None,
        own_group: true,
    }
}

/// Spawn hook for [`Service`] running the mock.
pub fn spawner(scenario: &'static str, marker: String, base: u64) -> SpawnFn {
    Box::new(move |nonce: &str| {
        Ok(Spawn {
            spec: spec(scenario, nonce, &marker, base),
            scratch: None,
        })
    })
}

pub fn fast_limits() -> Limits {
    Limits {
        startup_timeout: Duration::from_secs(60),
        call_grace: Duration::from_secs(1),
        shutdown_grace: Duration::from_secs(10),
        max_line_bytes: 1024 * 1024,
    }
}

pub fn service(scenario: &'static str, marker: &str, base: u64, link_base: Option<u64>) -> Service {
    let mut cfg = ServiceConfig::new(slice());
    cfg.link_base = link_base;
    cfg.timeout_s = 1;
    cfg.limits = fast_limits();
    Service::new(cfg, spawner(scenario, marker.to_string(), base))
}

fn q(s: &str) -> String {
    let mut out = String::new();
    json::write_str(&mut out, s);
    out
}

/// Ordinary decompiler output for the function at `e`:
/// `int FUN(char *p) { /* c */ if (p != 0x0) { memcpy(p, "s", 4); } return g; }`
pub fn normal_tokens(e: u64) -> String {
    let callee = e + 0x1000;
    format!(
        r#"[
{{"k":"type","n":"int","tp":"/int","bi":true,"sz":4}},{{"k":"sp"}},
{{"k":"fn","a":"0x{e:x}","n":"FUN_{e:08x}"}},{{"k":"syn","t":"("}},
{{"k":"type","n":"char","tp":"/char","bi":true,"sz":1}},{{"k":"sp"}},{{"k":"syn","t":"*","u":true}},
{{"k":"var","v":7}},{{"k":"syn","t":")"}},{{"k":"br","i":0}},{{"k":"syn","t":"{{"}},
{{"k":"br","i":2}},{{"k":"cmt"}},
{{"k":"br","i":2}},{{"k":"syn","t":"if"}},{{"k":"sp"}},{{"k":"syn","t":"("}},{{"k":"var","v":7}},
{{"k":"syn","t":" != "}},{{"k":"num","v":"0x0","w":64,"r":"hex"}},{{"k":"syn","t":") {{"}},
{{"k":"br","i":4}},{{"k":"ext","a":"0x{callee:x}","n":"memcpy"}},{{"k":"syn","t":"("}},
{{"k":"var","v":7}},{{"k":"syn","t":","}},{{"k":"sp"}},
{{"k":"str","a":"0x{s:x}","h":"ba7816bf8f01"}},{{"k":"syn","t":", "}},
{{"k":"num","v":4,"w":32,"r":"dec"}},{{"k":"syn","t":");"}},
{{"k":"br","i":2}},{{"k":"syn","t":"}}"}},
{{"k":"br","i":2}},{{"k":"syn","t":"return"}},{{"k":"sp"}},{{"k":"glob","a":"0x{g:x}","n":"DAT_{g:x}"}},{{"k":"syn","t":";"}},
{{"k":"br","i":0}},{{"k":"syn","t":"}}"}}
]"#,
        s = e + 0x2000,
        g = e + 0x3000,
    )
    .replace('\n', "")
}

/// Hostile output: the marker in every target-controlled channel.
pub fn hostile_tokens(e: u64, m: &str) -> String {
    let parts = [
        format!(r#"{{"k":"cmt","t":{}}}"#, q(&format!("/* {m} */"))),
        format!(r#"{{"k":"fn","a":"0x{e:x}","n":{}}}"#, q(m)),
        format!(r#"{{"k":"fn","n":{}}}"#, q(&format!("memcpy{m}"))),
        format!(r#"{{"k":"ext","a":"0x{:x}","n":{}}}"#, e + 8, q(m)),
        format!(r#"{{"k":"ext","n":{}}}"#, q(m)),
        format!(r#"{{"k":"glob","a":"0x{:x}","n":{}}}"#, e + 16, q(m)),
        format!(r#"{{"k":"var","v":1,"n":{}}}"#, q(m)),
        format!(r#"{{"k":"var","v":{}}}"#, q(m)),
        format!(
            r#"{{"k":"str","a":"0x{:x}","h":{},"t":{}}}"#,
            e + 24,
            q(m),
            q(m)
        ),
        format!(
            r#"{{"k":"str","a":"0x{:x}","h":"ba7816bf8f01","t":{}}}"#,
            e + 32,
            q(&format!("\"{m}\""))
        ),
        format!(
            r#"{{"k":"type","n":{},"tp":{}}}"#,
            q(m),
            q(&format!("/{m}"))
        ),
        format!(r#"{{"k":"type","n":{},"bi":true,"sz":4}}"#, q(m)),
        format!(
            r#"{{"k":"field","tp":{},"o":8,"n":{}}}"#,
            q(&format!("/{m}")),
            q(m)
        ),
        format!(r#"{{"k":"field","tp":"/s","o":{},"n":{}}}"#, q(m), q(m)),
        format!(r#"{{"k":"label","a":"0x{:x}","n":{}}}"#, e + 40, q(m)),
        format!(r#"{{"k":"syn","t":{}}}"#, q(m)),
        format!(
            r#"{{"k":"syn","t":{}}}"#,
            q(&format!("({m} + \"{m}\" '{m}') {m}.{m}->x"))
        ),
        format!(r#"{{"k":"syn","t":{}}}"#, q(&format!("12{m} 0x{m}"))),
        format!(r#"{{"k":"num","v":{},"w":{},"r":{}}}"#, q(m), q(m), q(m)),
        format!(r#"{{"k":"num","v":"0x1","r":{}}}"#, q(m)),
        format!(r#"{{"k":"diag","c":{}}}"#, q(m)),
        format!(r#"{{"k":"diag","c":2,"t":{}}}"#, q(m)),
        format!(r#"{{"k":{}}}"#, q(m)),
        format!(r#"{{"k":"br","i":{}}}"#, q(m)),
        q(m),
        format!(r#"[{}]"#, q(m)),
        format!(r#"{{{}:{}}}"#, q(m), q(m)),
    ];
    format!("[{}]", parts.join(","))
}

fn emit(out: &mut impl Write, nonce: &str, body: &str) {
    let _ = writeln!(out, "{LINE_TAG} {nonce} {body}");
    let _ = out.flush();
}

fn result_line(id: &str, entry: &str, tokens: &str, extra: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"entry_va":{},"tokens":{tokens}{extra}}}}}"#,
        q(entry)
    )
}

fn error_line(id: &str, code: i64, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":{},"data":{{"detail":{}}}}}}}"#,
        q(msg),
        q(msg)
    )
}

/// The mock child. Does nothing unless the scenario variable is set.
#[test]
#[ignore = "mock headless Ghidra child; run only by re-exec from other tests"]
fn mock_ghidra_child() {
    let Ok(scenario) = std::env::var(ENV_SCENARIO) else {
        return;
    };
    let nonce = std::env::var(ENV_NONCE).unwrap_or_default();
    let marker = std::env::var(ENV_MARKER).unwrap_or_default();
    let base = std::env::var(ENV_BASE).unwrap_or_else(|_| "0x0".into());
    let hostile = scenario == "hostile";
    let mut out = io::stdout().lock();

    // Log noise that must be ignored, including forged readiness lines.
    let _ = writeln!(out, "INFO  HEADLESS Script Paths: {marker}");
    let _ = writeln!(
        out,
        r#"{{"jsonrpc":"2.0","method":"ready","params":{{"image_base":"0xdead0000"}}}}"#
    );
    emit(
        &mut out,
        "0000wrongnonce0000",
        r#"{"jsonrpc":"2.0","method":"ready","params":{"image_base":"0xbad00000"}}"#,
    );
    let _ = writeln!(io::stderr(), "ERROR decompiler: {marker}");

    if scenario == "no-ready" {
        // Never become ready; exit once stdin closes.
        for _ in io::stdin().lock().lines() {}
        std::process::exit(0);
    }
    if hostile {
        emit(
            &mut out,
            &nonce,
            &format!(
                r#"{{"jsonrpc":"2.0","method":"log","params":{{"text":{}}}}}"#,
                q(&marker)
            ),
        );
    }
    emit(
        &mut out,
        &nonce,
        &format!(
            r#"{{"jsonrpc":"2.0","method":"ready","params":{{"image_base":{},"functions":3}}}}"#,
            q(&base)
        ),
    );

    let mut calls = 0u64;
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(req) = json::parse(line.as_bytes()) else {
            continue;
        };
        let id = match req.get("id").and_then(Value::as_u64) {
            Some(i) => i.to_string(),
            None => continue,
        };
        match req.get("method").and_then(Value::as_str) {
            Some("shutdown") => {
                emit(
                    &mut out,
                    &nonce,
                    &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":null}}"#),
                );
                std::process::exit(0);
            }
            Some("decompile") => {}
            _ => {
                emit(&mut out, &nonce, &error_line(&id, -32601, "unknown method"));
                continue;
            }
        }
        calls += 1;
        let params = req.get("params");
        let entry_s = params
            .and_then(|p| p.get("entry_va"))
            .and_then(Value::as_str)
            .unwrap_or("0x0")
            .to_string();
        let entry = json::parse_hex_u64(&entry_s).unwrap_or(0);
        if hostile {
            let _ = writeln!(io::stderr(), "WARNING: {marker} in function");
            let _ = writeln!(out, "WARN  Decompiler {marker}");
        }
        let body = match entry {
            VA_HANG => {
                thread::sleep(Duration::from_secs(3600));
                continue;
            }
            VA_CRASH => std::process::exit(3),
            VA_REMOTE_ERR => error_line(&id, -32000, &marker),
            VA_ENGINE_TIMEOUT => error_line(&id, -32001, &marker),
            VA_GARBAGE => format!("{{not json {marker}"),
            VA_WRONG_ENTRY => result_line(&id, "0x1", &hostile_tokens(1, &marker), ""),
            VA_HUGE => format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{}}}"#,
                q(&format!("{marker}{}", "x".repeat(2 * 1024 * 1024)))
            ),
            _ if hostile => result_line(
                &id,
                &entry_s,
                &hostile_tokens(entry, &marker),
                &format!(r#","truncated":false,"note":{}"#, q(&marker)),
            ),
            _ => {
                // Append the call count so tests can tell cached replies apart.
                let mut t = normal_tokens(entry);
                t.pop();
                t.push_str(&format!(r#",{{"k":"num","v":{calls},"w":32,"r":"dec"}}]"#));
                result_line(&id, &entry_s, &t, "")
            }
        };
        emit(&mut out, &nonce, &body);
    }
    std::process::exit(0);
}
