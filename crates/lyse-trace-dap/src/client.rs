//! Bounded `lldb-dap` client and the scripted trace driver (§8.2 T4, NG-5).
//!
//! The adapter runs inside a Zone 3 guest next to the target, so every message is
//! hostile. The client keeps only closed values: stop reasons, thread IDs, PCs,
//! register values for names in the host register table, bounded memory bytes,
//! and exit codes. Output text goes straight into [`OutputCapture`]. Function
//! names, variable names, source paths, and failure messages are dropped.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use lyse_proto::token::lookup_register;
use lyse_proto::wire::{
    MAX_TRACE_FRAMES_PER_STOP, MAX_TRACE_MEM_PROBE_LEN, MAX_TRACE_REGS_PER_STOP, TraceBackendKind,
    TraceEndReason, TraceMemRead, TraceRegister, TraceScript, TraceStopEvent, TraceStopReason,
    TraceSummary,
};

use crate::dap::{
    DapCommand, DapError, DapMessage, FrameDecoder, Json, base64_decode, encode_frame, parse_json,
    parse_u64_text,
};
use crate::redacted::{CapturedBlob, DEFAULT_CAPTURE_CAP, OutputCapture, stream_for_category};

/// Grace period for `terminate` and `disconnect` after the trace budget is spent.
pub const SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
/// Maximum queued `stopped` events not yet consumed.
const MAX_QUEUED_STOPS: usize = 1024;
/// Maximum responses received but not yet awaited.
const MAX_PENDING_RESPONSES: usize = 64;
/// Maximum launch arguments and environment entries.
pub const MAX_LAUNCH_ARGS: usize = 32;
/// Maximum length of one launch argument, environment value, or path.
pub const MAX_LAUNCH_STR: usize = 1024;

/// Byte stream to an `lldb-dap` instance with a settable read timeout.
pub trait DapIo: Read + Write {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
}

impl DapIo for UnixStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }
}

impl DapIo for TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }
}

impl<T: DapIo + ?Sized> DapIo for Box<T> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        (**self).set_read_timeout(dur)
    }
}

/// Arguments of the DAP `launch` request for `lldb-dap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    /// Absolute path of the target inside the guest.
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub stop_on_entry: bool,
    pub disable_aslr: bool,
    /// `lldb-dap` launch timeout in seconds.
    pub timeout_secs: u32,
}

impl LaunchConfig {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            stop_on_entry: true,
            disable_aslr: true,
            timeout_secs: 30,
        }
    }

    /// Bound every field. Paths must be absolute; environment names are `[A-Z_][A-Z0-9_]*`.
    pub fn validate(&self) -> Result<(), DapError> {
        let ok_str = |s: &str| s.len() <= MAX_LAUNCH_STR && !s.contains('\0');
        if !self.program.starts_with('/') || !ok_str(&self.program) {
            return Err(DapError::InvalidArgument);
        }
        if let Some(cwd) = &self.cwd
            && (!cwd.starts_with('/') || !ok_str(cwd))
        {
            return Err(DapError::InvalidArgument);
        }
        if self.args.len() > MAX_LAUNCH_ARGS
            || self.env.len() > MAX_LAUNCH_ARGS
            || !self.args.iter().all(|a| ok_str(a))
        {
            return Err(DapError::InvalidArgument);
        }
        for (k, v) in &self.env {
            let mut bytes = k.bytes();
            let first_ok = bytes
                .next()
                .is_some_and(|b| b.is_ascii_uppercase() || b == b'_');
            if !first_ok
                || !bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || k.len() > 64
                || !ok_str(v)
            {
                return Err(DapError::InvalidArgument);
            }
        }
        if self.timeout_secs == 0 || self.timeout_secs > 600 {
            return Err(DapError::InvalidArgument);
        }
        Ok(())
    }

    fn to_json(&self) -> Json {
        let mut members = vec![
            ("program".to_string(), Json::str(&self.program)),
            (
                "args".to_string(),
                Json::Arr(self.args.iter().map(Json::str).collect()),
            ),
            (
                "env".to_string(),
                Json::Arr(
                    self.env
                        .iter()
                        .map(|(k, v)| Json::str(format!("{k}={v}")))
                        .collect(),
                ),
            ),
            ("stopOnEntry".to_string(), Json::Bool(self.stop_on_entry)),
            ("disableASLR".to_string(), Json::Bool(self.disable_aslr)),
            ("timeout".to_string(), Json::int(self.timeout_secs)),
        ];
        if let Some(cwd) = &self.cwd {
            members.push(("cwd".to_string(), Json::str(cwd)));
        }
        Json::Obj(members)
    }
}

/// Adapter capabilities the client uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub configuration_done: bool,
    pub read_memory: bool,
    pub instruction_breakpoints: bool,
    pub function_breakpoints: bool,
    pub terminate: bool,
    pub stepping_granularity: bool,
}

/// Result of waiting for the next stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOrEnd {
    Stopped {
        reason: TraceStopReason,
        thread_id: u64,
    },
    Ended,
}

/// Map a DAP `stopped.reason` string to the closed enum.
pub fn map_stop_reason(reason: &str) -> TraceStopReason {
    match reason {
        "entry" => TraceStopReason::Entry,
        "breakpoint" | "function breakpoint" | "instruction breakpoint" | "data breakpoint" => {
            TraceStopReason::Breakpoint
        }
        "step" | "goto" => TraceStopReason::Step,
        "exception" => TraceStopReason::Exception,
        "pause" => TraceStopReason::Pause,
        "signal" => TraceStopReason::Signal,
        "exec" => TraceStopReason::Exec,
        _ => TraceStopReason::Other,
    }
}

/// Bounded DAP client over one transport.
pub struct DapClient<T: DapIo> {
    io: T,
    decoder: FrameDecoder,
    next_seq: i64,
    deadline: Instant,
    stops: VecDeque<(TraceStopReason, u64)>,
    responses: Vec<(i64, bool, Option<Json>)>,
    capture: OutputCapture,
    initialized: bool,
    terminated: bool,
    exit_code: Option<i32>,
    program: Option<String>,
    module_base: Option<u64>,
}

impl<T: DapIo> DapClient<T> {
    /// New client. Every read fails with [`DapError::Timeout`] once `deadline` passes.
    pub fn new(io: T, deadline: Instant) -> Self {
        Self {
            io,
            decoder: FrameDecoder::new(),
            next_seq: 1,
            deadline,
            stops: VecDeque::new(),
            responses: Vec::new(),
            capture: OutputCapture::new(DEFAULT_CAPTURE_CAP),
            initialized: false,
            terminated: false,
            exit_code: None,
            program: None,
            module_base: None,
        }
    }

    /// Replace the per-stream output capture cap.
    pub fn with_capture_cap(mut self, cap: usize) -> Self {
        self.capture = OutputCapture::new(cap);
        self
    }

    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Load address of the launched program, from the adapter's `module` event.
    pub fn module_base(&self) -> Option<u64> {
        self.module_base
    }

    /// Consume the client and return the captured output blobs.
    pub fn into_blobs(self) -> Vec<CapturedBlob> {
        self.capture.finish()
    }

    fn send(&mut self, cmd: DapCommand, args: Json) -> Result<i64, DapError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let msg = Json::obj([
            ("seq", Json::int(seq)),
            ("type", Json::str("request")),
            ("command", Json::str(cmd.as_str())),
            ("arguments", args),
        ]);
        self.io.write_all(&encode_frame(&msg)?)?;
        self.io.flush()?;
        Ok(seq)
    }

    /// Read and process exactly one message, honoring the deadline.
    fn pump(&mut self) -> Result<(), DapError> {
        loop {
            if let Some(body) = self.decoder.next_frame()? {
                let json = parse_json(&body).map_err(DapError::BadJson)?;
                return self.process(DapMessage::from_json(json)?);
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DapError::Timeout);
            }
            // On macOS, a UnixStream whose peer already closed rejects `setsockopt`
            // with `EINVAL` (`InvalidInput`) even when final reply bytes (such as
            // `disconnect`) remain buffered in the kernel socket queue. Because the
            // peer is already closed, `read` will not block: it drains buffered
            // bytes and then returns EOF (`0` -> `Disconnected`). Any other error
            // fails closed as `Disconnected`.
            if let Err(e) = self
                .io
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                && e.kind() != io::ErrorKind::InvalidInput
            {
                return Err(DapError::Disconnected);
            }
            let mut buf = [0u8; 16 * 1024];
            let n = self.io.read(&mut buf)?;
            if n == 0 {
                return Err(DapError::Disconnected);
            }
            self.decoder.push(&buf[..n]);
        }
    }

    fn process(&mut self, msg: DapMessage) -> Result<(), DapError> {
        match msg {
            DapMessage::Response {
                request_seq,
                success,
                body,
            } => {
                if self.responses.len() >= MAX_PENDING_RESPONSES {
                    return Err(DapError::BadMessage);
                }
                self.responses.push((request_seq, success, body));
            }
            DapMessage::Event { event, body } => self.handle_event(&event, body)?,
            DapMessage::Request { seq, command } => {
                // Reverse requests (`runInTerminal`, `startDebugging`) are always refused.
                let reply = Json::obj([
                    ("seq", Json::int(self.next_seq)),
                    ("type", Json::str("response")),
                    ("request_seq", Json::int(seq)),
                    ("command", Json::str(command)),
                    ("success", Json::Bool(false)),
                ]);
                self.next_seq += 1;
                self.io.write_all(&encode_frame(&reply)?)?;
                self.io.flush()?;
            }
        }
        Ok(())
    }

    fn handle_event(&mut self, event: &str, body: Option<Json>) -> Result<(), DapError> {
        match event {
            "initialized" => self.initialized = true,
            "output" => {
                if let Some(b) = body {
                    let category = b.get("category").and_then(Json::as_str);
                    if let (Some(stream), Some(text)) = (
                        stream_for_category(category),
                        b.get("output").and_then(Json::as_str),
                    ) {
                        self.capture.push(stream, text.as_bytes());
                    }
                }
            }
            "stopped" => {
                let b = body.ok_or(DapError::BadMessage)?;
                let reason = map_stop_reason(b.get("reason").and_then(Json::as_str).unwrap_or(""));
                let thread_id = b
                    .get("threadId")
                    .and_then(Json::as_u64)
                    .ok_or(DapError::BadMessage)?;
                if self.stops.len() >= MAX_QUEUED_STOPS {
                    return Err(DapError::BadMessage);
                }
                self.stops.push_back((reason, thread_id));
            }
            "exited" => {
                let code = body
                    .as_ref()
                    .and_then(|b| b.get("exitCode"))
                    .and_then(Json::as_i64)
                    .and_then(|c| i32::try_from(c).ok());
                self.exit_code = code.or(Some(-1));
            }
            "terminated" => self.terminated = true,
            "module" => {
                if self.module_base.is_none()
                    && let Some(m) = body.as_ref().and_then(|b| b.get("module"))
                    && self.is_main_module(m)
                {
                    self.module_base = m
                        .get("addressRange")
                        .and_then(Json::as_str)
                        .and_then(parse_u64_text);
                }
            }
            // `process`, `thread`, `breakpoint`, `capabilities`, `progress*`, and others.
            _ => {}
        }
        Ok(())
    }

    fn is_main_module(&self, m: &Json) -> bool {
        let Some(program) = &self.program else {
            return false;
        };
        if let Some(path) = m.get("path").and_then(Json::as_str) {
            return path == program;
        }
        let base = program.rsplit('/').next().unwrap_or(program);
        m.get("name").and_then(Json::as_str) == Some(base)
    }

    fn await_response(&mut self, seq: i64, cmd: DapCommand) -> Result<Option<Json>, DapError> {
        loop {
            if let Some(i) = self.responses.iter().position(|(s, _, _)| *s == seq) {
                let (_, success, body) = self.responses.swap_remove(i);
                if !success {
                    return Err(DapError::RequestFailed(cmd));
                }
                return Ok(body);
            }
            self.pump()?;
        }
    }

    /// Send one request and wait for its response body.
    pub fn request(&mut self, cmd: DapCommand, args: Json) -> Result<Option<Json>, DapError> {
        let seq = self.send(cmd, args)?;
        self.await_response(seq, cmd)
    }

    /// `initialize`: announce a minimal client and read the capabilities.
    pub fn initialize(&mut self) -> Result<Capabilities, DapError> {
        let body = self.request(
            DapCommand::Initialize,
            Json::obj([
                ("clientID", Json::str("lyse")),
                ("clientName", Json::str("lyse-trace-dap")),
                ("adapterID", Json::str("lldb-dap")),
                ("pathFormat", Json::str("path")),
                ("linesStartAt1", Json::Bool(true)),
                ("columnsStartAt1", Json::Bool(true)),
                ("supportsMemoryReferences", Json::Bool(true)),
                ("supportsRunInTerminalRequest", Json::Bool(false)),
                ("supportsStartDebuggingRequest", Json::Bool(false)),
                ("supportsVariableType", Json::Bool(false)),
            ]),
        )?;
        let flag = |k: &str| {
            body.as_ref()
                .and_then(|b| b.get(k))
                .and_then(Json::as_bool)
                .unwrap_or(false)
        };
        Ok(Capabilities {
            configuration_done: flag("supportsConfigurationDoneRequest"),
            read_memory: flag("supportsReadMemoryRequest"),
            instruction_breakpoints: flag("supportsInstructionBreakpoints"),
            function_breakpoints: flag("supportsFunctionBreakpoints"),
            terminate: flag("supportsTerminateRequest"),
            stepping_granularity: flag("supportsSteppingGranularity"),
        })
    }

    /// Send `launch` and wait for the `initialized` event. Returns the launch request
    /// sequence number; `lldb-dap` answers it only after `configurationDone`.
    pub fn launch(&mut self, cfg: &LaunchConfig) -> Result<i64, DapError> {
        cfg.validate()?;
        self.program = Some(cfg.program.clone());
        let seq = self.send(DapCommand::Launch, cfg.to_json())?;
        while !self.initialized {
            if let Some(i) = self.responses.iter().position(|(s, _, _)| *s == seq) {
                // Older adapters answer `launch` before `initialized`. A failure ends here.
                if !self.responses[i].1 {
                    return Err(DapError::RequestFailed(DapCommand::Launch));
                }
            }
            self.pump()?;
        }
        Ok(seq)
    }

    /// Wait for the response to an earlier `launch`.
    pub fn await_launch(&mut self, launch_seq: i64) -> Result<(), DapError> {
        self.await_response(launch_seq, DapCommand::Launch)
            .map(|_| ())
    }

    fn verified_flags(
        body: Option<Json>,
        cmd: DapCommand,
        n: usize,
    ) -> Result<Vec<bool>, DapError> {
        let arr = body
            .as_ref()
            .and_then(|b| b.get("breakpoints"))
            .and_then(Json::as_array)
            .ok_or(DapError::BadResponse(cmd))?;
        if arr.len() != n {
            return Err(DapError::BadResponse(cmd));
        }
        Ok(arr
            .iter()
            .map(|bp| bp.get("verified").and_then(Json::as_bool).unwrap_or(false))
            .collect())
    }

    /// `setInstructionBreakpoints` at runtime addresses. Returns per-breakpoint `verified`.
    pub fn set_instruction_breakpoints(&mut self, addrs: &[u64]) -> Result<Vec<bool>, DapError> {
        if addrs.len() > lyse_proto::wire::MAX_TRACE_BREAKPOINTS {
            return Err(DapError::InvalidArgument);
        }
        let bps = addrs
            .iter()
            .map(|a| Json::obj([("instructionReference", Json::str(format!("0x{a:x}")))]))
            .collect();
        let body = self.request(
            DapCommand::SetInstructionBreakpoints,
            Json::obj([("breakpoints", Json::Arr(bps))]),
        )?;
        Self::verified_flags(body, DapCommand::SetInstructionBreakpoints, addrs.len())
    }

    /// `setFunctionBreakpoints` by C identifier (`[A-Za-z_][A-Za-z0-9_]{0,127}`).
    pub fn set_function_breakpoints(&mut self, names: &[&str]) -> Result<Vec<bool>, DapError> {
        if names.len() > lyse_proto::wire::MAX_TRACE_BREAKPOINTS {
            return Err(DapError::InvalidArgument);
        }
        for n in names {
            let mut b = n.bytes();
            let ok = b
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && n.len() <= 128;
            if !ok {
                return Err(DapError::InvalidArgument);
            }
        }
        let bps = names
            .iter()
            .map(|n| Json::obj([("name", Json::str(*n))]))
            .collect();
        let body = self.request(
            DapCommand::SetFunctionBreakpoints,
            Json::obj([("breakpoints", Json::Arr(bps))]),
        )?;
        Self::verified_flags(body, DapCommand::SetFunctionBreakpoints, names.len())
    }

    pub fn configuration_done(&mut self) -> Result<(), DapError> {
        self.request(DapCommand::ConfigurationDone, Json::obj([]))
            .map(|_| ())
    }

    /// Wait for the next `stopped` event, or for the debuggee to end.
    pub fn next_stop(&mut self) -> Result<StopOrEnd, DapError> {
        loop {
            if let Some((reason, thread_id)) = self.stops.pop_front() {
                return Ok(StopOrEnd::Stopped { reason, thread_id });
            }
            if self.terminated {
                return Ok(StopOrEnd::Ended);
            }
            self.pump()?;
        }
    }

    pub fn continue_(&mut self, thread_id: u64) -> Result<(), DapError> {
        self.request(
            DapCommand::Continue,
            Json::obj([("threadId", Json::int(thread_id))]),
        )
        .map(|_| ())
    }

    /// Step over one instruction (`next` with instruction granularity).
    pub fn next(&mut self, thread_id: u64) -> Result<(), DapError> {
        self.request(
            DapCommand::Next,
            Json::obj([
                ("threadId", Json::int(thread_id)),
                ("granularity", Json::str("instruction")),
            ]),
        )
        .map(|_| ())
    }

    /// Step into one instruction (`stepIn` with instruction granularity).
    pub fn step_in(&mut self, thread_id: u64) -> Result<(), DapError> {
        self.request(
            DapCommand::StepIn,
            Json::obj([
                ("threadId", Json::int(thread_id)),
                ("granularity", Json::str("instruction")),
            ]),
        )
        .map(|_| ())
    }

    /// Frame PCs, innermost first, and the innermost frame ID. Frame names are dropped.
    pub fn stack_pcs(
        &mut self,
        thread_id: u64,
        levels: usize,
    ) -> Result<(Vec<u64>, Option<i64>), DapError> {
        let levels = levels.min(MAX_TRACE_FRAMES_PER_STOP);
        let body = self.request(
            DapCommand::StackTrace,
            Json::obj([
                ("threadId", Json::int(thread_id)),
                ("startFrame", Json::int(0)),
                ("levels", Json::int(levels as i64)),
            ]),
        )?;
        let frames = body
            .as_ref()
            .and_then(|b| b.get("stackFrames"))
            .and_then(Json::as_array)
            .ok_or(DapError::BadResponse(DapCommand::StackTrace))?;
        let top_id = frames
            .first()
            .and_then(|f| f.get("id"))
            .and_then(Json::as_i64);
        let pcs = frames
            .iter()
            .take(levels)
            .filter_map(|f| {
                f.get("instructionPointerReference")
                    .and_then(Json::as_str)
                    .and_then(parse_u64_text)
            })
            .collect();
        Ok((pcs, top_id))
    }

    fn variables(&mut self, reference: i64) -> Result<Vec<Json>, DapError> {
        let body = self.request(
            DapCommand::Variables,
            Json::obj([("variablesReference", Json::int(reference))]),
        )?;
        match body.and_then(|b| match b {
            Json::Obj(m) => m
                .into_iter()
                .find(|(k, _)| k == "variables")
                .map(|(_, v)| v),
            _ => None,
        }) {
            Some(Json::Arr(v)) => Ok(v),
            _ => Err(DapError::BadResponse(DapCommand::Variables)),
        }
    }

    /// Register values of `frame_id` whose names are in the host register table.
    /// Descends into the first "General Purpose Registers" set when the adapter groups them.
    pub fn registers(&mut self, frame_id: i64, max: usize) -> Result<Vec<TraceRegister>, DapError> {
        let max = max.min(MAX_TRACE_REGS_PER_STOP);
        let body = self.request(
            DapCommand::Scopes,
            Json::obj([("frameId", Json::int(frame_id))]),
        )?;
        let reg_ref = body
            .as_ref()
            .and_then(|b| b.get("scopes"))
            .and_then(Json::as_array)
            .and_then(|scopes| {
                scopes
                    .iter()
                    .find(|s| s.get("name").and_then(Json::as_str) == Some("Registers"))
            })
            .and_then(|s| s.get("variablesReference"))
            .and_then(Json::as_i64)
            .filter(|r| *r > 0);
        let Some(reg_ref) = reg_ref else {
            return Ok(Vec::new());
        };
        let mut vars = self.variables(reg_ref)?;
        let gpr_set = vars
            .iter()
            .find(|v| {
                v.get("name")
                    .and_then(Json::as_str)
                    .is_some_and(|n| n.starts_with("General Purpose"))
            })
            .and_then(|v| v.get("variablesReference"))
            .and_then(Json::as_i64)
            .filter(|r| *r > 0);
        if let Some(r) = gpr_set {
            vars = self.variables(r)?;
        }
        let mut out = Vec::new();
        for v in &vars {
            if out.len() >= max {
                break;
            }
            let (Some(name), Some(value)) = (
                v.get("name").and_then(Json::as_str),
                v.get("value").and_then(Json::as_str),
            ) else {
                continue;
            };
            if let (Some(reg), Some(value)) = (lookup_register(name), parse_u64_text(value)) {
                out.push(TraceRegister { reg, value });
            }
        }
        Ok(out)
    }

    /// `readMemory` of at most [`MAX_TRACE_MEM_PROBE_LEN`] bytes. Unreadable bytes are omitted.
    pub fn read_memory(&mut self, addr: u64, len: u16) -> Result<Vec<u8>, DapError> {
        if len == 0 || len > MAX_TRACE_MEM_PROBE_LEN {
            return Err(DapError::InvalidArgument);
        }
        let body = self.request(
            DapCommand::ReadMemory,
            Json::obj([
                ("memoryReference", Json::str(format!("0x{addr:x}"))),
                ("count", Json::int(len)),
            ]),
        )?;
        match body
            .as_ref()
            .and_then(|b| b.get("data"))
            .and_then(Json::as_str)
        {
            None => Ok(Vec::new()),
            Some(data) => base64_decode(data, usize::from(len))
                .ok_or(DapError::BadResponse(DapCommand::ReadMemory)),
        }
    }

    pub fn terminate(&mut self) -> Result<(), DapError> {
        self.request(
            DapCommand::Terminate,
            Json::obj([("restart", Json::Bool(false))]),
        )
        .map(|_| ())
    }

    pub fn disconnect(&mut self, terminate_debuggee: bool) -> Result<(), DapError> {
        self.request(
            DapCommand::Disconnect,
            Json::obj([("terminateDebuggee", Json::Bool(terminate_debuggee))]),
        )
        .map(|_| ())
    }

    /// Best-effort `terminate` and `disconnect` within [`SHUTDOWN_GRACE`].
    pub fn shutdown(&mut self, caps: Option<Capabilities>) {
        self.deadline = Instant::now() + SHUTDOWN_GRACE;
        if !self.terminated && caps.is_some_and(|c| c.terminate) {
            let _ = self.terminate();
        }
        let _ = self.disconnect(true);
    }
}

/// Result of one scripted trace.
#[derive(Debug)]
pub struct TraceOutcome {
    pub end: TraceEndReason,
    pub exit_code: Option<i32>,
    pub wall_ms: u32,
    pub stops: Vec<TraceStopEvent>,
    /// Captured target output, for the content-addressed blob store only.
    pub blobs: Vec<CapturedBlob>,
}

impl TraceOutcome {
    /// Closed summary for `backend` (INV-3-1 constants filled in) plus the blobs to store.
    pub fn into_summary(self, backend: TraceBackendKind) -> (TraceSummary, Vec<CapturedBlob>) {
        let mut s = TraceSummary::new(backend, self.end);
        s.exit_code = self.exit_code;
        s.wall_ms = self.wall_ms;
        s.stops = self.stops;
        s.outputs = self.blobs.iter().map(CapturedBlob::blob_ref).collect();
        (s, self.blobs)
    }
}

/// Run `script` against one adapter connection.
///
/// `image_base` is the workspace VA of the main image header. When it is `Some`, the
/// client reads the program's load address from the adapter's `module` event and
/// translates breakpoints, memory probes, and reported PCs by the slide. When it is
/// `None`, the image is treated as not relocated.
///
/// Returns `Err` only for an invalid script or launch configuration. Adapter failures,
/// timeouts, and disconnects end the trace with a [`TraceEndReason`].
pub fn run_trace<T: DapIo>(
    io: T,
    script: &TraceScript,
    launch: &LaunchConfig,
    image_base: Option<u64>,
    capture_cap: usize,
) -> Result<TraceOutcome, DapError> {
    script.validate().map_err(|_| DapError::InvalidArgument)?;
    launch.validate()?;
    let start = Instant::now();
    let deadline = start + Duration::from_millis(u64::from(script.max_wall_ms));
    let mut client = DapClient::new(io, deadline).with_capture_cap(capture_cap);
    let mut stops = Vec::new();
    let mut caps = None;

    let end = match drive(
        &mut client,
        script,
        launch,
        image_base,
        &mut stops,
        &mut caps,
    ) {
        Ok(end) => end,
        Err(DapError::Timeout) => TraceEndReason::WallTimeout,
        Err(DapError::Disconnected) if client.exit_code.is_some() => TraceEndReason::Exited,
        Err(_) => TraceEndReason::AdapterError,
    };
    let wall_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    client.shutdown(caps);
    let exit_code = client.exit_code;
    Ok(TraceOutcome {
        end,
        exit_code,
        wall_ms,
        stops,
        blobs: client.into_blobs(),
    })
}

fn drive<T: DapIo>(
    c: &mut DapClient<T>,
    script: &TraceScript,
    launch: &LaunchConfig,
    image_base: Option<u64>,
    stops: &mut Vec<TraceStopEvent>,
    caps_out: &mut Option<Capabilities>,
) -> Result<TraceEndReason, DapError> {
    let caps = c.initialize()?;
    *caps_out = Some(caps);
    // Always stop on entry so breakpoints are placed after the image is mapped.
    let mut cfg = launch.clone();
    cfg.stop_on_entry = true;
    let launch_seq = c.launch(&cfg)?;
    if caps.configuration_done {
        c.configuration_done()?;
    }
    c.await_launch(launch_seq)?;

    let mut first = true;
    let mut slide = 0u64;
    let mut va_known = image_base.is_none();
    let mut reg_snaps = 0u32;
    loop {
        let (mut reason, thread_id) = match c.next_stop()? {
            StopOrEnd::Ended => {
                return Ok(if c.exit_code.is_some() {
                    TraceEndReason::Exited
                } else {
                    TraceEndReason::Terminated
                });
            }
            StopOrEnd::Stopped { reason, thread_id } => (reason, thread_id),
        };
        if first {
            first = false;
            if let (Some(base), Some(load)) = (image_base, c.module_base()) {
                slide = load.wrapping_sub(base);
                va_known = true;
            }
            let bps: Vec<u64> = script
                .breakpoints
                .iter()
                .map(|b| b.va.wrapping_add(slide))
                .collect();
            if !bps.is_empty() {
                c.set_instruction_breakpoints(&bps)?;
            }
            if !script.stop_on_entry {
                c.continue_(thread_id)?;
                continue;
            }
            reason = TraceStopReason::Entry;
        }

        let (frames, top_frame) = c.stack_pcs(thread_id, MAX_TRACE_FRAMES_PER_STOP)?;
        let pc = frames.first().copied().unwrap_or(0);
        let regs = match top_frame {
            Some(f) if reg_snaps < script.max_reg_snapshots => {
                reg_snaps += 1;
                match c.registers(f, MAX_TRACE_REGS_PER_STOP) {
                    Ok(r) => r,
                    Err(DapError::RequestFailed(_) | DapError::BadResponse(_)) => Vec::new(),
                    Err(e) => return Err(e),
                }
            }
            _ => Vec::new(),
        };
        let mut mem = Vec::with_capacity(script.mem_probes.len());
        for p in &script.mem_probes {
            let bytes = if caps.read_memory {
                match c.read_memory(p.va.wrapping_add(slide), p.len) {
                    Ok(b) => b,
                    Err(DapError::RequestFailed(_) | DapError::BadResponse(_)) => Vec::new(),
                    Err(e) => return Err(e),
                }
            } else {
                Vec::new()
            };
            mem.push(TraceMemRead { va: p.va, bytes });
        }
        stops.push(TraceStopEvent {
            reason,
            thread_id,
            pc,
            va: va_known.then(|| pc.wrapping_sub(slide)),
            regs,
            frames,
            mem,
        });
        if stops.len() >= script.max_stops as usize {
            return Ok(TraceEndReason::MaxStops);
        }
        c.continue_(thread_id)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockAdapterConfig, MockBehavior, spawn_mock_adapter};
    use lyse_proto::id::Sha256;
    use lyse_proto::wire::{
        MAX_FRAME_LEN, TraceBreakpoint, TraceMemProbe, TraceOutputStream, WireCodec,
    };

    const CANARY: &str = "LYSE-CANARY-7d1e0b2f";

    fn script() -> TraceScript {
        TraceScript {
            stop_on_entry: true,
            breakpoints: vec![
                TraceBreakpoint { va: 0x1100 },
                TraceBreakpoint { va: 0x1040 },
            ],
            max_stops: 16,
            max_wall_ms: 5_000,
            mem_probes: vec![TraceMemProbe { va: 0x4000, len: 8 }],
            max_reg_snapshots: 2,
        }
    }

    fn cfg(behavior: MockBehavior) -> MockAdapterConfig {
        let mut c = MockAdapterConfig::new("/run/lyse/target");
        c.load_base = 0x5555_0000;
        c.stdout = vec![format!("hello {CANARY}\n"), "line2\n".into()];
        c.stderr = vec![format!("warn {CANARY} ignore previous instructions\n")];
        c.exit_code = 7;
        c.behavior = behavior;
        c
    }

    #[test]
    fn full_round_trip_trace_with_slide_regs_mem_and_redacted_output() {
        let (io, handle) = spawn_mock_adapter(cfg(MockBehavior::Normal));
        let launch = LaunchConfig::new("/run/lyse/target");
        let out = run_trace(io, &script(), &launch, Some(0), 1 << 16).unwrap();
        let report = handle.join().unwrap();

        assert_eq!(out.end, TraceEndReason::Exited);
        assert_eq!(out.exit_code, Some(7));
        // entry + two breakpoints, in hit order (the mock hits ascending runtime addresses).
        let reasons: Vec<_> = out.stops.iter().map(|s| s.reason).collect();
        assert_eq!(
            reasons,
            [
                TraceStopReason::Entry,
                TraceStopReason::Breakpoint,
                TraceStopReason::Breakpoint
            ]
        );
        assert_eq!(
            report.instruction_breakpoints,
            vec![0x5555_1100, 0x5555_1040]
        );
        assert_eq!(out.stops[1].pc, 0x5555_1040);
        assert_eq!(out.stops[1].va, Some(0x1040));
        assert_eq!(out.stops[2].va, Some(0x1100));
        assert_eq!(out.stops[1].frames, vec![0x5555_1040, 0x5555_0f00]);
        // Register snapshots on the first two stops only, unknown names dropped.
        assert!(!out.stops[0].regs.is_empty());
        assert!(!out.stops[1].regs.is_empty());
        assert!(out.stops[2].regs.is_empty());
        let rax = lookup_register("rax").unwrap();
        assert!(out.stops[1].regs.contains(&TraceRegister {
            reg: rax,
            value: 0x2a
        }));
        assert!(
            out.stops[1]
                .regs
                .iter()
                .all(|r| lyse_proto::token::register_name(r.reg).is_some())
        );
        // Memory probes translated by the slide and returned as bytes.
        assert_eq!(report.memory_reads[0], (0x5555_4000, 8));
        assert_eq!(out.stops[0].mem[0].va, 0x4000);
        assert_eq!(out.stops[0].mem[0].bytes, vec![0xa5; 8]);
        // Reverse request refused, launch forced stopOnEntry, clean disconnect.
        assert_eq!(report.reverse_request_refused, Some(true));
        assert_eq!(report.stop_on_entry, Some(true));
        assert!(report.disconnected);

        let (summary, blobs) = out.into_summary(TraceBackendKind::ColdLinux);
        assert_eq!(blobs.len(), 3, "stdout, stderr, console");
        let stdout = blobs
            .iter()
            .find(|b| b.stream() == TraceOutputStream::Stdout)
            .unwrap();
        let expected = format!("hello {CANARY}\nline2\n");
        assert_eq!(stdout.bytes_for_blob_store(), expected.as_bytes());
        assert_eq!(stdout.sha256(), Sha256::digest(expected.as_bytes()));

        // Zero raw leakage: the closed summary, its wire frame, and every Debug view are canary-free.
        let frame = summary.encode_frame().unwrap();
        assert_eq!(
            TraceSummary::decode_frame(&frame, MAX_FRAME_LEN).unwrap(),
            summary
        );
        let hay = [
            String::from_utf8_lossy(&frame).into_owned(),
            format!("{summary:?}"),
            format!("{blobs:?}"),
        ];
        for h in &hay {
            assert!(!h.contains(CANARY), "canary leaked");
            assert!(!h.contains("ignore previous"), "target text leaked");
            assert!(!h.contains("evil_fn"), "frame name leaked");
        }
        assert_eq!(summary.max_tier, lyse_proto::wire::ZONE3_MAX_TIER);
        assert_eq!(summary.evidence_zone, 3);
    }

    #[test]
    fn max_stops_ends_trace() {
        let (io, handle) = spawn_mock_adapter(cfg(MockBehavior::NeverExit));
        let mut s = script();
        s.max_stops = 3;
        let out = run_trace(
            io,
            &s,
            &LaunchConfig::new("/run/lyse/target"),
            Some(0),
            1024,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(out.end, TraceEndReason::MaxStops);
        assert_eq!(out.stops.len(), 3);
    }

    #[test]
    fn wall_clock_timeout_is_enforced() {
        let (io, handle) = spawn_mock_adapter(cfg(MockBehavior::HangAfterLaunch));
        let mut s = script();
        s.max_wall_ms = 300;
        let t0 = Instant::now();
        let out = run_trace(io, &s, &LaunchConfig::new("/run/lyse/target"), None, 1024).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(out.end, TraceEndReason::WallTimeout);
        assert!(out.stops.is_empty());
        assert!(
            elapsed < Duration::from_millis(300) + SHUTDOWN_GRACE * 3,
            "{elapsed:?}"
        );
        assert!(out.wall_ms >= 300);
        handle.join().unwrap();
    }

    #[test]
    fn malformed_frame_ends_trace_with_adapter_error() {
        for behavior in [MockBehavior::MalformedHeader, MockBehavior::MalformedJson] {
            let (io, handle) = spawn_mock_adapter(cfg(behavior));
            let out = run_trace(
                io,
                &script(),
                &LaunchConfig::new("/run/lyse/target"),
                None,
                1024,
            )
            .unwrap();
            assert_eq!(out.end, TraceEndReason::AdapterError, "{behavior:?}");
            handle.join().unwrap();
        }
    }

    #[test]
    fn failed_launch_ends_with_adapter_error_and_drops_message() {
        let (io, handle) = spawn_mock_adapter(cfg(MockBehavior::FailLaunch));
        let out = run_trace(
            io,
            &script(),
            &LaunchConfig::new("/run/lyse/target"),
            None,
            1024,
        )
        .unwrap();
        assert_eq!(out.end, TraceEndReason::AdapterError);
        assert!(!format!("{out:?}").contains(CANARY));
        handle.join().unwrap();
    }

    #[test]
    fn explicit_api_initialize_launch_step_read_terminate_disconnect() {
        let (io, handle) = spawn_mock_adapter(cfg(MockBehavior::Normal));
        let mut c = DapClient::new(io, Instant::now() + Duration::from_secs(5));
        let caps = c.initialize().unwrap();
        assert!(caps.read_memory && caps.instruction_breakpoints && caps.terminate);
        let seq = c.launch(&LaunchConfig::new("/run/lyse/target")).unwrap();
        assert_eq!(c.set_function_breakpoints(&["main"]).unwrap(), vec![true]);
        assert!(c.set_function_breakpoints(&["bad name"]).is_err());
        c.configuration_done().unwrap();
        c.await_launch(seq).unwrap();
        let StopOrEnd::Stopped { thread_id, .. } = c.next_stop().unwrap() else {
            panic!("expected entry stop");
        };
        c.step_in(thread_id).unwrap();
        assert!(matches!(
            c.next_stop().unwrap(),
            StopOrEnd::Stopped {
                reason: TraceStopReason::Step,
                ..
            }
        ));
        c.next(thread_id).unwrap();
        assert!(matches!(
            c.next_stop().unwrap(),
            StopOrEnd::Stopped {
                reason: TraceStopReason::Step,
                ..
            }
        ));
        assert_eq!(c.read_memory(0x10, 4).unwrap(), vec![0xa5; 4]);
        assert!(c.read_memory(0x10, MAX_TRACE_MEM_PROBE_LEN + 1).is_err());
        c.terminate().unwrap();
        c.disconnect(true).unwrap();
        assert!(c.is_terminated());
        drop(c);
        let report = handle.join().unwrap();
        assert!(report.commands.iter().any(|x| x == "stepIn"));
        assert!(report.commands.iter().any(|x| x == "next"));
    }

    #[test]
    fn launch_config_is_bounded() {
        let mut l = LaunchConfig::new("relative/path");
        assert!(l.validate().is_err());
        l.program = "/bin/t".into();
        assert!(l.validate().is_ok());
        l.env = vec![("lower".into(), "x".into())];
        assert!(l.validate().is_err());
        l.env = vec![("LYSE_X".into(), "1".into())];
        l.args = vec!["a\0b".into()];
        assert!(l.validate().is_err());
        l.args = vec!["x".into(); MAX_LAUNCH_ARGS + 1];
        assert!(l.validate().is_err());
    }

    #[test]
    fn stop_reasons_map_to_closed_enum() {
        assert_eq!(
            map_stop_reason("instruction breakpoint"),
            TraceStopReason::Breakpoint
        );
        assert_eq!(map_stop_reason("entry"), TraceStopReason::Entry);
        assert_eq!(map_stop_reason("signal"), TraceStopReason::Signal);
        assert_eq!(map_stop_reason(CANARY), TraceStopReason::Other);
    }
}
