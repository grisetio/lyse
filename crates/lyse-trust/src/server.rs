#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use lyse_proto::scm::peer_uid;
use lyse_proto::wire::{
    ErrorCode, HumanRequest, HumanResponse, MAX_FRAME_LEN, TrustRequest, TrustResponse, TypedError,
    read_frame, write_frame,
};

use crate::engine::TrustEngine;

pub const MAX_TRUST_FRAME_LEN: usize = MAX_FRAME_LEN;

pub const MAX_HUMAN_FRAME_LEN: usize = 256 * 1024;

pub struct TrustServer {
    trust_sock_path: PathBuf,
    human_sock_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    trust_thread: Option<JoinHandle<()>>,
    human_thread: Option<JoinHandle<()>>,
    engine: Arc<Mutex<TrustEngine>>,
}

impl TrustServer {
    pub fn start(
        engine: Arc<Mutex<TrustEngine>>,
        trust_sock_path: PathBuf,
        human_sock_path: PathBuf,
    ) -> io::Result<Self> {
        let trust_listener = bind_unix_socket(&trust_sock_path, 0o660)?;
        let human_listener = bind_unix_socket(&human_sock_path, 0o666)?;

        let shutdown = Arc::new(AtomicBool::new(false));

        let trust_thread = {
            let engine = Arc::clone(&engine);
            let shutdown = Arc::clone(&shutdown);
            thread::Builder::new()
                .name("lyse-trustd-sock".into())
                .spawn(move || serve_trust_loop(trust_listener, engine, shutdown))?
        };

        let human_thread = {
            let engine = Arc::clone(&engine);
            let shutdown = Arc::clone(&shutdown);
            thread::Builder::new()
                .name("lyse-trustd-human".into())
                .spawn(move || serve_human_loop(human_listener, engine, shutdown))?
        };

        Ok(Self {
            trust_sock_path,
            human_sock_path,
            shutdown,
            trust_thread: Some(trust_thread),
            human_thread: Some(human_thread),
            engine,
        })
    }

    pub fn trust_sock_path(&self) -> &Path {
        &self.trust_sock_path
    }

    pub fn human_sock_path(&self) -> &Path {
        &self.human_sock_path
    }

    pub fn engine(&self) -> &Arc<Mutex<TrustEngine>> {
        &self.engine
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.trust_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.human_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut eng) = self.engine.lock() {
            let _ = eng.store_mut().publish_snapshot_rate_limited();
        }
        let _ = fs::remove_file(&self.trust_sock_path);
        let _ = fs::remove_file(&self.human_sock_path);
    }
}

impl Drop for TrustServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn bind_unix_socket(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn serve_trust_loop(
    listener: UnixListener,
    engine: Arc<Mutex<TrustEngine>>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => handle_trust_connection(stream, &engine),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(mut eng) = engine.try_lock()
                    && !eng.store().is_rollback_locked()
                {
                    let _ = eng.store_mut().publish_snapshot_rate_limited();
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_trust_connection(mut stream: UnixStream, engine: &Arc<Mutex<TrustEngine>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let uid = match peer_uid(&stream) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &TrustResponse::Error(TypedError::new(ErrorCode::Unauthorized, 0)),
            );
            return;
        }
    };

    let expected_daemon_uid = match engine.lock() {
        Ok(eng) => eng.config().daemon_uid,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &TrustResponse::Error(TypedError::new(ErrorCode::Internal, 1)),
            );
            return;
        }
    };

    if uid != expected_daemon_uid {
        let _ = write_frame(
            &mut stream,
            &TrustResponse::Error(TypedError::new(ErrorCode::Unauthorized, uid as u64)),
        );
        return;
    }

    let req: TrustRequest = match read_frame(&mut stream, MAX_TRUST_FRAME_LEN) {
        Ok(r) => r,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &TrustResponse::Error(TypedError::new(ErrorCode::ValidationFailed, 0)),
            );
            return;
        }
    };

    let resp = match engine.lock() {
        Ok(mut eng) => eng.handle_trust_request(uid, req),
        Err(_) => TrustResponse::Error(TypedError::new(ErrorCode::Internal, 2)),
    };
    let _ = write_frame(&mut stream, &resp);
}

fn serve_human_loop(
    listener: UnixListener,
    engine: Arc<Mutex<TrustEngine>>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => handle_human_connection(stream, &engine),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_human_connection(mut stream: UnixStream, engine: &Arc<Mutex<TrustEngine>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let uid = match peer_uid(&stream) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &HumanResponse::Error(TypedError::new(ErrorCode::Unauthorized, 0)),
            );
            return;
        }
    };

    let req: HumanRequest = match read_frame(&mut stream, MAX_HUMAN_FRAME_LEN) {
        Ok(r) => r,
        Err(_) => {
            let _ = write_frame(
                &mut stream,
                &HumanResponse::Error(TypedError::new(ErrorCode::InvalidRequest, 0)),
            );
            return;
        }
    };

    let resp = match engine.lock() {
        Ok(mut eng) => eng.handle_human_request(uid, req),
        Err(_) => HumanResponse::Error(TypedError::new(ErrorCode::Internal, 3)),
    };
    let _ = write_frame(&mut stream, &resp);
}

pub fn send_trust_request(sock_path: &Path, req: &TrustRequest) -> io::Result<TrustResponse> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    if let Err(write_err) = write_frame(&mut stream, req) {
        if matches!(
            write_err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) && let Ok(resp) = read_frame(&mut stream, MAX_FRAME_LEN)
        {
            return Ok(resp);
        }
        return Err(write_err);
    }
    read_frame(&mut stream, MAX_FRAME_LEN)
}

pub fn send_human_request(sock_path: &Path, req: &HumanRequest) -> io::Result<HumanResponse> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    if let Err(write_err) = write_frame(&mut stream, req) {
        if matches!(
            write_err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) && let Ok(resp) = read_frame(&mut stream, MAX_FRAME_LEN)
        {
            return Ok(resp);
        }
        return Err(write_err);
    }
    read_frame(&mut stream, MAX_FRAME_LEN)
}
