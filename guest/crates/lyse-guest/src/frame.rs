//! Request framing on the host channel (INV-RED-1).
//!
//! Frames are `<u32_le payload_len><payload>` exactly as in
//! [`lyse_proto::wire`]. Unlike [`lyse_proto::wire::read_frame`], this reader
//! tells a clean close apart from an oversized or malformed frame, so the
//! supervisor can answer each with a typed [`ErrorCode`].

use std::io::{self, ErrorKind, Read, Write};

use lyse_proto::wire::{
    Decoder, ErrorCode, TypedError, WireCodec, WireError, WorkerRequest, WorkerResponse,
};

/// One read from the host channel.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// The host closed the channel, cleanly or in the middle of a frame.
    Closed,
    /// A decoded request.
    Request(Box<WorkerRequest>),
    /// A frame the guest refuses. `fatal` means the stream can no longer be
    /// kept in sync and must be closed after the error is sent.
    Rejected {
        /// The typed error to send back.
        error: TypedError,
        /// Close the channel after replying.
        fatal: bool,
    },
}

/// Numeric detail for a [`WireError`], used with `InvalidRequest` and as the
/// low bits of malformed worker output details.
pub const fn wire_error_detail(e: WireError) -> u64 {
    match e {
        WireError::UnexpectedEof => 1,
        WireError::TrailingBytes => 2,
        WireError::UnknownTag(t) => 0x300 | t as u64,
        WireError::InvalidEnum => 4,
        WireError::SizeLimitExceeded => 5,
        WireError::InvalidUtf8 => 6,
        WireError::InvalidToken => 7,
        WireError::InvalidClaim => 8,
        WireError::InvalidField => 9,
    }
}

/// Read until `buf` is full. Returns the number of bytes read, which is less
/// than `buf.len()` only at end of stream.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Read one request frame, enforcing `max_len` on the payload before
/// allocating it.
pub fn read_request<R: Read>(r: &mut R, max_len: usize) -> Incoming {
    let mut len_buf = [0u8; 4];
    match read_full(r, &mut len_buf) {
        Ok(4) => {}
        // Clean close, a torn length prefix, or a dead channel.
        _ => return Incoming::Closed,
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len || len > lyse_proto::wire::MAX_FRAME_LEN {
        return Incoming::Rejected {
            error: TypedError::new(ErrorCode::SizeLimitExceeded, len as u64),
            fatal: true,
        };
    }
    let mut payload = vec![0u8; len];
    match read_full(r, &mut payload) {
        Ok(n) if n == len => {}
        _ => return Incoming::Closed,
    }
    let mut dec = Decoder::new(&payload);
    match WorkerRequest::decode_body(&mut dec).and_then(|m| dec.finish().map(|()| m)) {
        Ok(req) => Incoming::Request(Box::new(req)),
        Err(e) => Incoming::Rejected {
            error: TypedError::new(ErrorCode::InvalidRequest, wire_error_detail(e)),
            fatal: false,
        },
    }
}

/// Write one response frame.
pub fn write_response<W: Write>(w: &mut W, resp: &WorkerResponse) -> io::Result<()> {
    lyse_proto::wire::write_frame(w, resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::id::SliceSha256;

    fn req() -> WorkerRequest {
        WorkerRequest::DecompileT2 {
            slice_sha256: SliceSha256::digest(b"s"),
            entry_va: 0x1000,
        }
    }

    #[test]
    fn reads_valid_frames_back_to_back() {
        let mut bytes = req().encode_frame().unwrap();
        bytes.extend(req().encode_frame().unwrap());
        let mut r = &bytes[..];
        assert_eq!(
            read_request(&mut r, 1024),
            Incoming::Request(Box::new(req()))
        );
        assert_eq!(
            read_request(&mut r, 1024),
            Incoming::Request(Box::new(req()))
        );
        assert_eq!(read_request(&mut r, 1024), Incoming::Closed);
    }

    #[test]
    fn oversized_is_fatal_without_reading_payload() {
        let bytes = 2000u32.to_le_bytes();
        let mut r = &bytes[..];
        assert_eq!(
            read_request(&mut r, 1024),
            Incoming::Rejected {
                error: TypedError::new(ErrorCode::SizeLimitExceeded, 2000),
                fatal: true
            }
        );
        let huge = u32::MAX.to_le_bytes();
        let mut r = &huge[..];
        assert!(matches!(
            read_request(&mut r, usize::MAX),
            Incoming::Rejected { fatal: true, .. }
        ));
    }

    #[test]
    fn malformed_is_typed_and_recoverable() {
        // Unknown tag.
        let mut bytes = vec![1, 0, 0, 0, 0x7f];
        // Trailing byte inside the frame.
        let mut t = req().encode_frame().unwrap();
        t.push(0);
        let l = (t.len() - 4) as u32;
        t[..4].copy_from_slice(&l.to_le_bytes());
        bytes.extend(&t);
        // Empty frame.
        bytes.extend([0, 0, 0, 0]);
        bytes.extend(req().encode_frame().unwrap());
        let mut r = &bytes[..];
        let rej = |d| Incoming::Rejected {
            error: TypedError::new(ErrorCode::InvalidRequest, d),
            fatal: false,
        };
        assert_eq!(read_request(&mut r, 1024), rej(0x37f));
        assert_eq!(read_request(&mut r, 1024), rej(2));
        assert_eq!(read_request(&mut r, 1024), rej(1));
        assert_eq!(
            read_request(&mut r, 1024),
            Incoming::Request(Box::new(req()))
        );
    }

    #[test]
    fn torn_frames_are_closed() {
        let full = req().encode_frame().unwrap();
        for cut in [1, 3, 5, full.len() - 1] {
            let mut r = &full[..cut];
            assert_eq!(read_request(&mut r, 1024), Incoming::Closed, "cut {cut}");
        }
    }
}
