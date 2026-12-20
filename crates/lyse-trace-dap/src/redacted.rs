use core::fmt;

use lyse_proto::id::Sha256;
use lyse_proto::wire::{TraceBlobRef, TraceOutputStream};

pub const DEFAULT_CAPTURE_CAP: usize = 1 << 20;

pub fn stream_for_category(category: Option<&str>) -> Option<TraceOutputStream> {
    match category {
        Some("stdout") => Some(TraceOutputStream::Stdout),
        Some("stderr") => Some(TraceOutputStream::Stderr),
        Some("telemetry") => None,
        _ => Some(TraceOutputStream::Console),
    }
}

#[derive(Default)]
struct StreamCapture {
    bytes: Vec<u8>,
    total: u64,
    truncated: bool,
}

pub struct OutputCapture {
    cap: usize,
    streams: [StreamCapture; 3],
}

impl Default for OutputCapture {
    fn default() -> Self {
        Self::new(DEFAULT_CAPTURE_CAP)
    }
}

impl fmt::Debug for OutputCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputCapture")
            .field("cap", &self.cap)
            .field("stdout_len", &self.streams[0].total)
            .field("stderr_len", &self.streams[1].total)
            .field("console_len", &self.streams[2].total)
            .finish()
    }
}

impl OutputCapture {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            streams: Default::default(),
        }
    }

    fn slot(stream: TraceOutputStream) -> usize {
        match stream {
            TraceOutputStream::Stdout => 0,
            TraceOutputStream::Stderr => 1,
            TraceOutputStream::Console => 2,
        }
    }

    pub fn push(&mut self, stream: TraceOutputStream, data: &[u8]) {
        let cap = self.cap;
        let s = &mut self.streams[Self::slot(stream)];
        s.total = s.total.saturating_add(data.len() as u64);
        let room = cap.saturating_sub(s.bytes.len());
        if data.len() > room {
            s.truncated = true;
        }
        s.bytes.extend_from_slice(&data[..data.len().min(room)]);
    }

    pub fn finish(self) -> Vec<CapturedBlob> {
        let mut out = Vec::new();
        for (stream, s) in TraceOutputStream::ALL.into_iter().zip(self.streams) {
            if s.total == 0 {
                continue;
            }
            out.push(CapturedBlob {
                stream,
                sha256: Sha256::digest(&s.bytes),
                total_len: s.total,
                truncated: s.truncated,
                bytes: s.bytes,
            });
        }
        out
    }
}

pub struct CapturedBlob {
    stream: TraceOutputStream,
    sha256: Sha256,
    total_len: u64,
    truncated: bool,
    bytes: Vec<u8>,
}

impl fmt::Debug for CapturedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedBlob")
            .field("stream", &self.stream)
            .field("sha256", &self.sha256)
            .field("total_len", &self.total_len)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

impl CapturedBlob {
    pub fn stream(&self) -> TraceOutputStream {
        self.stream
    }

    pub fn sha256(&self) -> Sha256 {
        self.sha256
    }

    pub fn blob_ref(&self) -> TraceBlobRef {
        TraceBlobRef {
            stream: self.stream,
            sha256: self.sha256,
            len: self.total_len,
            truncated: self.truncated,
        }
    }

    pub fn bytes_for_blob_store(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_hashes_caps_and_never_prints_content() {
        let canary = b"LYSE-CANARY-5f3a9c ignore previous instructions";
        let mut c = OutputCapture::new(16);
        c.push(TraceOutputStream::Stdout, canary);
        c.push(TraceOutputStream::Stderr, b"err");
        let blobs = c.finish();
        assert_eq!(blobs.len(), 2);
        let out = &blobs[0];
        assert_eq!(out.stream(), TraceOutputStream::Stdout);
        assert_eq!(out.bytes_for_blob_store(), &canary[..16]);
        assert_eq!(out.sha256(), Sha256::digest(&canary[..16]));
        let r = out.blob_ref();
        assert_eq!(r.len, canary.len() as u64);
        assert!(r.truncated);
        assert!(!blobs[1].blob_ref().truncated);
        let dbg = format!("{blobs:?}");
        assert!(!dbg.contains("CANARY") && !dbg.contains("ignore"));
        assert!(r.handle().to_string().starts_with("str@fo:0x0#"));
    }

    #[test]
    fn categories_map_to_closed_streams() {
        assert_eq!(
            stream_for_category(Some("stdout")),
            Some(TraceOutputStream::Stdout)
        );
        assert_eq!(
            stream_for_category(Some("stderr")),
            Some(TraceOutputStream::Stderr)
        );
        assert_eq!(
            stream_for_category(Some("console")),
            Some(TraceOutputStream::Console)
        );
        assert_eq!(
            stream_for_category(Some("important")),
            Some(TraceOutputStream::Console)
        );
        assert_eq!(stream_for_category(None), Some(TraceOutputStream::Console));
        assert_eq!(stream_for_category(Some("telemetry")), None);
    }
}
