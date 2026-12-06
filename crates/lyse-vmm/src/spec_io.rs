//! Hand-written binary codec and CLI-argument serializer for [`VmSpec`] (zero `serde`).
//!
//! Supports both `--spec-stdin` (length-prefixed binary frame piped from `lysed`
//! or `lyse-trustd`'s spawner) and explicit CLI flags (`--kernel`, `--kernel-fd`,
//! `--rootfs`, `--rootfs-fd`, `--sample`, `--sample-fd`, etc.).

use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use lyse_proto::id::{BinarySha256, Sha256};

use crate::sandbox::{
    DiskAttachment, FileSource, KernelFormat, LaunchError, VmSpec, VmZone, VsockEndpoint,
};

const SPEC_MAGIC: &[u8; 8] = b"LYSEVM01";
const MAX_SPEC_BYTES: usize = 64 * 1024;
const MAX_FIELD_BYTES: usize = 16 * 1024;

/// Serialize a [`VmSpec`] into a validated binary frame (`LYSEVM01` || u32_le len || body).
pub fn encode_spec_frame(spec: &VmSpec) -> Result<Vec<u8>, LaunchError> {
    spec.validate()?;
    let mut body = Vec::with_capacity(256);

    body.push(spec.zone.as_u8());
    put_opt_sha256(&mut body, spec.binary_sha256.map(|b| *b.as_sha256()));
    body.push(spec.vcpus);
    body.extend_from_slice(&spec.ram_mib.to_le_bytes());
    put_file_source(&mut body, &spec.kernel)?;
    body.extend_from_slice(&(spec.kernel_format as u32).to_le_bytes());
    match &spec.initramfs {
        Some(src) => {
            body.push(1);
            put_file_source(&mut body, src)?;
        }
        None => body.push(0),
    }
    put_bytes(&mut body, spec.cmdline.as_bytes())?;
    put_opt_disk(&mut body, spec.rootfs.as_ref())?;
    put_opt_disk(&mut body, spec.sample.as_ref())?;
    body.extend_from_slice(&spec.vsock.port.to_le_bytes());
    put_bytes(&mut body, spec.vsock.unix_socket.as_os_str().as_bytes())?;
    body.push(u8::from(spec.vsock.listen));
    body.extend_from_slice(&spec.scratch_quota_mib.to_le_bytes());

    // Flags byte: bit 0 is debug_console_stdout (debug builds only, INV-RED-5).
    #[cfg(debug_assertions)]
    let flags: u8 = u8::from(spec.debug_console_stdout);
    #[cfg(not(debug_assertions))]
    let flags: u8 = 0;
    body.push(flags);

    if body.len() > MAX_SPEC_BYTES {
        return Err(LaunchError::InvalidSpec(
            "encoded VmSpec exceeds 64 KiB cap".to_string(),
        ));
    }

    let mut frame = Vec::with_capacity(SPEC_MAGIC.len() + 4 + body.len());
    frame.extend_from_slice(SPEC_MAGIC);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode and validate a [`VmSpec`] from a binary frame.
pub fn decode_spec_frame(frame: &[u8]) -> Result<VmSpec, LaunchError> {
    let rest = frame
        .strip_prefix(SPEC_MAGIC)
        .ok_or_else(|| LaunchError::InvalidSpec("invalid VmSpec magic prefix".to_string()))?;
    if rest.len() < 4 {
        return Err(LaunchError::InvalidSpec(
            "truncated VmSpec length header".to_string(),
        ));
    }
    let body_len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    if body_len > MAX_SPEC_BYTES {
        return Err(LaunchError::InvalidSpec(
            "VmSpec length exceeds 64 KiB cap".to_string(),
        ));
    }
    let body = &rest[4..];
    if body.len() != body_len {
        return Err(LaunchError::InvalidSpec(format!(
            "VmSpec length mismatch: header={body_len}, actual={}",
            body.len()
        )));
    }
    decode_body(body)
}

/// Read a binary-framed [`VmSpec`] from any [`Read`] stream (such as stdin).
pub fn read_spec_frame<R: Read>(r: &mut R) -> Result<VmSpec, LaunchError> {
    let mut hdr = [0u8; 12];
    r.read_exact(&mut hdr)?;
    if &hdr[..8] != SPEC_MAGIC {
        return Err(LaunchError::InvalidSpec(
            "invalid VmSpec magic on stream".to_string(),
        ));
    }
    let len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if len > MAX_SPEC_BYTES {
        return Err(LaunchError::InvalidSpec(
            "VmSpec stream frame exceeds 64 KiB cap".to_string(),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    decode_body(&body)
}

/// Write a binary-framed [`VmSpec`] to any [`Write`] stream.
pub fn write_spec_frame<W: Write>(w: &mut W, spec: &VmSpec) -> Result<(), LaunchError> {
    let bytes = encode_spec_frame(spec)?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

/// Convert a [`VmSpec`] into CLI arguments for `lyse-vmm --run-vm ...`.
pub fn spec_to_cli_args(spec: &VmSpec) -> Vec<String> {
    let mut args = vec![
        "--run-vm".to_string(),
        "--zone".to_string(),
        spec.zone.to_string(),
        "--vcpus".to_string(),
        spec.vcpus.to_string(),
        "--ram-mib".to_string(),
        spec.ram_mib.to_string(),
        "--kernel-format".to_string(),
        spec.kernel_format.to_string(),
        "--vsock-port".to_string(),
        spec.vsock.port.to_string(),
        "--vsock-sock".to_string(),
        spec.vsock.unix_socket.to_string_lossy().into_owned(),
        "--scratch-quota-mib".to_string(),
        spec.scratch_quota_mib.to_string(),
    ];

    if spec.vsock.listen {
        args.push("--vsock-listen".to_string());
    }
    if let Some(bin_sha) = spec.binary_sha256 {
        args.push("--binary-sha256".to_string());
        args.push(bin_sha.to_string());
    }
    push_file_source_args(&mut args, "--kernel", "--kernel-fd", &spec.kernel);
    if let Some(ref initramfs) = spec.initramfs {
        push_file_source_args(&mut args, "--initramfs", "--initramfs-fd", initramfs);
    }
    if !spec.cmdline.is_empty() {
        args.push("--cmdline".to_string());
        args.push(spec.cmdline.clone());
    }
    if let Some(ref rootfs) = spec.rootfs {
        push_file_source_args(&mut args, "--rootfs", "--rootfs-fd", &rootfs.source);
        args.push("--rootfs-id".to_string());
        args.push(rootfs.block_id.clone());
        if let Some(sha) = rootfs.expected_sha256 {
            args.push("--rootfs-sha256".to_string());
            args.push(sha.to_string());
        }
    }
    if let Some(ref sample) = spec.sample {
        push_file_source_args(&mut args, "--sample", "--sample-fd", &sample.source);
        args.push("--sample-id".to_string());
        args.push(sample.block_id.clone());
        if let Some(sha) = sample.expected_sha256 {
            args.push("--sample-sha256".to_string());
            args.push(sha.to_string());
        }
    }
    #[cfg(debug_assertions)]
    if spec.debug_console_stdout {
        args.push("--debug-console-stdout".to_string());
    }
    args
}

fn push_file_source_args(
    args: &mut Vec<String>,
    path_flag: &str,
    fd_flag: &str,
    src: &FileSource,
) {
    match src {
        FileSource::Path(p) => {
            args.push(path_flag.to_string());
            args.push(p.to_string_lossy().into_owned());
        }
        FileSource::InheritedFd(fd) => {
            args.push(fd_flag.to_string());
            args.push(fd.to_string());
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LaunchError> {
    if bytes.len() > MAX_FIELD_BYTES {
        return Err(LaunchError::InvalidSpec(
            "VmSpec field exceeds max length".to_string(),
        ));
    }
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_opt_sha256(out: &mut Vec<u8>, sha: Option<Sha256>) {
    match sha {
        Some(h) => {
            out.push(1);
            out.extend_from_slice(h.as_bytes());
        }
        None => out.push(0),
    }
}

fn put_file_source(out: &mut Vec<u8>, src: &FileSource) -> Result<(), LaunchError> {
    match src {
        FileSource::Path(p) => {
            out.push(1);
            put_bytes(out, p.as_os_str().as_bytes())
        }
        FileSource::InheritedFd(fd) => {
            out.push(2);
            out.extend_from_slice(&fd.to_le_bytes());
            Ok(())
        }
    }
}

fn put_opt_disk(out: &mut Vec<u8>, disk: Option<&DiskAttachment>) -> Result<(), LaunchError> {
    match disk {
        Some(d) => {
            out.push(1);
            put_bytes(out, d.block_id.as_bytes())?;
            put_file_source(out, &d.source)?;
            put_opt_sha256(out, d.expected_sha256);
            Ok(())
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LaunchError> {
        if self.0.len() < n {
            return Err(LaunchError::InvalidSpec(
                "unexpected EOF decoding VmSpec".to_string(),
            ));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, LaunchError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, LaunchError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(LaunchError::InvalidSpec(format!(
                "invalid bool byte in VmSpec: {other}"
            ))),
        }
    }

    fn u32(&mut self) -> Result<u32, LaunchError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32(&mut self) -> Result<i32, LaunchError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self) -> Result<&'a [u8], LaunchError> {
        let len = self.u32()? as usize;
        if len > MAX_FIELD_BYTES {
            return Err(LaunchError::InvalidSpec(
                "VmSpec field exceeds cap".to_string(),
            ));
        }
        self.take(len)
    }

    fn opt_sha256(&mut self) -> Result<Option<Sha256>, LaunchError> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let raw: [u8; 32] = self
                    .take(32)?
                    .try_into()
                    .map_err(|_| LaunchError::InvalidSpec("invalid sha256 length".to_string()))?;
                Ok(Some(Sha256::from_bytes(raw)))
            }
            other => Err(LaunchError::InvalidSpec(format!(
                "invalid option tag for sha256: {other}"
            ))),
        }
    }

    fn file_source(&mut self) -> Result<FileSource, LaunchError> {
        use std::ffi::OsStr;
        match self.u8()? {
            1 => {
                let bytes = self.bytes()?;
                Ok(FileSource::Path(PathBuf::from(OsStr::from_bytes(bytes))))
            }
            2 => Ok(FileSource::InheritedFd(self.i32()?)),
            other => Err(LaunchError::InvalidSpec(format!(
                "invalid FileSource tag: {other}"
            ))),
        }
    }

    fn opt_disk(&mut self) -> Result<Option<DiskAttachment>, LaunchError> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let id_bytes = self.bytes()?;
                let block_id = core::str::from_utf8(id_bytes)
                    .map_err(|_| LaunchError::InvalidSpec("non-UTF-8 block_id".to_string()))?
                    .to_string();
                let source = self.file_source()?;
                let expected_sha256 = self.opt_sha256()?;
                Ok(Some(DiskAttachment {
                    block_id,
                    source,
                    expected_sha256,
                }))
            }
            other => Err(LaunchError::InvalidSpec(format!(
                "invalid disk option tag: {other}"
            ))),
        }
    }
}

fn decode_body(body: &[u8]) -> Result<VmSpec, LaunchError> {
    use std::ffi::OsStr;

    let mut r = Reader(body);
    let zone = VmZone::from_u8(r.u8()?)
        .ok_or_else(|| LaunchError::InvalidSpec("invalid VmZone".to_string()))?;
    let binary_sha256 = r.opt_sha256()?.map(BinarySha256);
    let vcpus = r.u8()?;
    let ram_mib = r.u32()?;
    let kernel = r.file_source()?;
    let kernel_format = KernelFormat::from_u32(r.u32()?)
        .ok_or_else(|| LaunchError::InvalidSpec("invalid KernelFormat".to_string()))?;
    let initramfs = match r.u8()? {
        0 => None,
        1 => Some(r.file_source()?),
        other => {
            return Err(LaunchError::InvalidSpec(format!(
                "invalid initramfs option tag: {other}"
            )));
        }
    };
    let cmdline = core::str::from_utf8(r.bytes()?)
        .map_err(|_| LaunchError::InvalidSpec("non-UTF-8 cmdline".to_string()))?
        .to_string();
    let rootfs = r.opt_disk()?;
    let sample = r.opt_disk()?;
    let vsock_port = r.u32()?;
    let vsock_sock = PathBuf::from(OsStr::from_bytes(r.bytes()?));
    let vsock_listen = r.bool()?;
    let scratch_quota_mib = r.u32()?;
    let flags = r.u8()?;

    if !r.0.is_empty() {
        return Err(LaunchError::InvalidSpec(
            "trailing bytes in VmSpec frame".to_string(),
        ));
    }

    #[cfg(not(debug_assertions))]
    if flags != 0 {
        return Err(LaunchError::InvalidSpec(
            "debug console forwarding flag is forbidden in release builds (INV-RED-5)".to_string(),
        ));
    }

    let spec = VmSpec {
        zone,
        binary_sha256,
        vcpus,
        ram_mib,
        kernel,
        kernel_format,
        initramfs,
        cmdline,
        rootfs,
        sample,
        vsock: VsockEndpoint {
            port: vsock_port,
            unix_socket: vsock_sock,
            listen: vsock_listen,
        },
        scratch_quota_mib,
        #[cfg(debug_assertions)]
        debug_console_stdout: (flags & 1) != 0,
    };
    spec.validate()?;
    Ok(spec)
}

#[allow(dead_code)]
fn _io_err_unused(_: io::Error) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::DEFAULT_SCRATCH_QUOTA_MIB;

    #[test]
    fn spec_frame_roundtrip_with_paths_and_inherited_fds() {
        let spec = VmSpec {
            zone: VmZone::Zone2B,
            binary_sha256: Some(BinarySha256::digest(b"target-sample")),
            vcpus: 2,
            ram_mib: 512,
            kernel: FileSource::InheritedFd(5),
            kernel_format: KernelFormat::Raw,
            initramfs: Some(FileSource::Path(PathBuf::from("/nix/store/initramfs"))),
            cmdline: "quiet panic=-1".to_string(),
            rootfs: Some(DiskAttachment {
                block_id: "vda".to_string(),
                source: FileSource::InheritedFd(6),
                expected_sha256: Some(Sha256::digest(b"verifier-image")),
            }),
            sample: Some(DiskAttachment {
                block_id: "vdb".to_string(),
                source: FileSource::InheritedFd(7),
                expected_sha256: Some(Sha256::digest(b"target-sample")),
            }),
            vsock: VsockEndpoint::new(5000, "/var/db/lyse/trust/vsock-1.sock"),
            scratch_quota_mib: DEFAULT_SCRATCH_QUOTA_MIB,
            #[cfg(debug_assertions)]
            debug_console_stdout: true,
        };

        let encoded = encode_spec_frame(&spec).unwrap();
        let decoded = decode_spec_frame(&encoded).unwrap();
        assert_eq!(decoded, spec);

        let mut cursor = io::Cursor::new(&encoded);
        let streamed = read_spec_frame(&mut cursor).unwrap();
        assert_eq!(streamed, spec);

        let cli = spec_to_cli_args(&spec);
        assert!(cli.contains(&"--kernel-fd".to_string()));
        assert!(cli.contains(&"5".to_string()));
        assert!(cli.contains(&"--rootfs-fd".to_string()));
        assert!(cli.contains(&"6".to_string()));
        assert!(cli.contains(&"--sample-fd".to_string()));
        assert!(cli.contains(&"7".to_string()));
    }

    #[test]
    fn rejects_trailing_bytes_and_bad_magic() {
        let spec = VmSpec {
            zone: VmZone::Zone2A,
            binary_sha256: None,
            vcpus: 1,
            ram_mib: 256,
            kernel: FileSource::Path(PathBuf::from("/kernel")),
            kernel_format: KernelFormat::Raw,
            initramfs: Some(FileSource::Path(PathBuf::from("/initramfs"))),
            cmdline: String::new(),
            rootfs: None,
            sample: None,
            vsock: VsockEndpoint::new(5000, "/tmp/v.sock"),
            scratch_quota_mib: 1024,
            #[cfg(debug_assertions)]
            debug_console_stdout: false,
        };

        let mut frame = encode_spec_frame(&spec).unwrap();
        frame.push(0x99);
        assert!(decode_spec_frame(&frame).is_err());

        frame[0] = b'X';
        assert!(decode_spec_frame(&frame).is_err());
    }
}
