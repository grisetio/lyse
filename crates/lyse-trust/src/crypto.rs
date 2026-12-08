//! Cryptographic primitives, OS CSPRNG, key storage, checkpoint signing,
//! attestation signing/verification, and opaque streaming file hashing for Zone 1A.
//!
//! `unsafe` is strictly restricted to OS CSPRNG syscalls (`getentropy` / `getrandom`),
//! group/user database lookups, and plain `fsync(2)` on Apple targets
//! ([`sync_file_data`]) for rebuildable published snapshots.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lyse_proto::attest::{AttestError, AttestationPayload};
use lyse_proto::hash::{HmacSha256, Sha256Hasher, hex_decode_lower_fixed, hex_encode};
use lyse_proto::id::Sha256;

/// Domain prefix for `CHECKPOINT` file encoding and Ed25519 signature (INV-DB-4).
pub const CHECKPOINT_DOMAIN: &[u8] = b"lyse-checkpoint-v1";

/// Encoded byte length of a `CHECKPOINT` file:
/// `18 (domain) + 8 (seq) + 32 (head_hash) + 64 (ed25519 sig) = 122`.
pub const CHECKPOINT_BYTES_LEN: usize = 18 + 8 + 32 + 64;

/// Domain prefix for human-held key confirmation of a proposal (INV-AUTH-3).
pub const HUMAN_CONFIRM_DOMAIN: &[u8] = b"lyse-human-confirm-v1";

/// Domain prefix for human-held key retraction of a claim (INV-AUTH-3).
pub const HUMAN_RETRACT_DOMAIN: &[u8] = b"lyse-human-retract-v1";

/// Magic header for passphrase-protected human Ed25519 key files.
const HUMAN_KEY_ENC_MAGIC: &[u8; 9] = b"LYSEHKEY1";
const HUMAN_KEY_KDF_ITERS: u32 = 100_000;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors from cryptographic or key-file parsing operations.
#[derive(Debug)]
pub enum CryptoError {
    Io(io::Error),
    InvalidKeyLength,
    InvalidPublicKey,
    InvalidCheckpointFormat,
    InvalidCheckpointSignature,
    InvalidPassphraseOrCorruptKey,
    PlaintextKeyRefused,
    KeyAlreadyExists,
    Attest(AttestError),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidKeyLength => f.write_str("invalid key file length"),
            Self::InvalidPublicKey => f.write_str("invalid Ed25519 public key"),
            Self::InvalidCheckpointFormat => f.write_str("invalid CHECKPOINT binary format"),
            Self::InvalidCheckpointSignature => f.write_str("invalid CHECKPOINT Ed25519 signature"),
            Self::InvalidPassphraseOrCorruptKey => {
                f.write_str("wrong passphrase or corrupt human key file")
            }
            Self::PlaintextKeyRefused => f.write_str(
                "plaintext human key file refused; passphrase encryption required (INV-AUTH-3)",
            ),
            Self::KeyAlreadyExists => f.write_str("signing key already exists"),
            Self::Attest(e) => write!(f, "attestation error: {e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<io::Error> for CryptoError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<AttestError> for CryptoError {
    fn from(e: AttestError) -> Self {
        Self::Attest(e)
    }
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
#[cfg(target_os = "macos")]
pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    // macOS `getentropy(2)` accepts at most 256 bytes per call.
    for chunk in buf.chunks_mut(256) {
        // SAFETY: `chunk` is a valid mutable slice of length <= 256.
        let rc = unsafe { libc::getentropy(chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
#[cfg(target_os = "linux")]
pub fn fill_random(mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid mutable slice; `getrandom` writes up to `buf.len()` bytes.
        let rc = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        buf = &mut buf[rc as usize..];
    }
    Ok(())
}

/// Generate a fixed-size array of OS CSPRNG random bytes.
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Host Zone 1A secret material (`trust/signing.key` and `trust/host.secret`, INV-1A-3).
#[derive(Clone)]
pub struct HostSecrets {
    signing_key: SigningKey,
    host_secret: [u8; 32],
    key_id: [u8; 16],
}

impl fmt::Debug for HostSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostSecrets")
            .field("key_id", &hex_encode(&self.key_id))
            .finish_non_exhaustive()
    }
}

impl HostSecrets {
    /// Generate fresh Ed25519 signing key and 32-byte host secret from OS CSPRNG.
    pub fn generate() -> io::Result<Self> {
        let sk_bytes = random_bytes::<32>()?;
        let host_secret = random_bytes::<32>()?;
        Ok(Self::from_raw(sk_bytes, host_secret))
    }

    /// Construct from raw key bytes (intended for deterministic tests or disk load).
    pub fn from_raw(signing_key_bytes: [u8; 32], host_secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&signing_key_bytes);
        let key_id = compute_key_id(&signing_key.verifying_key());
        Self {
            signing_key,
            host_secret,
            key_id,
        }
    }

    /// Persist `signing.key` (`0400`), `host.secret` (`0400`) under `trust_dir` (`0700`),
    /// and write pinned public key (`0444`) to `trust_pub_path`.
    pub fn save(
        &self,
        trust_dir: &Path,
        trust_pub_path: &Path,
        force: bool,
    ) -> Result<(), CryptoError> {
        ensure_dir_mode(trust_dir, 0o700)?;
        let sk_path = trust_dir.join("signing.key");
        let secret_path = trust_dir.join("host.secret");

        if !force && (sk_path.exists() || secret_path.exists()) {
            return Err(CryptoError::KeyAlreadyExists);
        }

        write_file_atomic(&sk_path, &self.signing_key.to_bytes(), 0o400)?;
        write_file_atomic(&secret_path, &self.host_secret, 0o400)?;
        write_trust_pub(trust_pub_path, &self.signing_key.verifying_key())?;
        Ok(())
    }

    /// Load `signing.key` and `host.secret` from `trust_dir`.
    pub fn load(trust_dir: &Path) -> Result<Self, CryptoError> {
        let sk_raw = fs::read(trust_dir.join("signing.key"))?;
        let secret_raw = fs::read(trust_dir.join("host.secret"))?;
        let sk_arr: [u8; 32] = sk_raw
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let secret_arr: [u8; 32] = secret_raw
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self::from_raw(sk_arr, secret_arr))
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn key_id(&self) -> [u8; 16] {
        self.key_id
    }

    pub fn host_secret(&self) -> &[u8; 32] {
        &self.host_secret
    }

    /// Encode and sign an [`AttestationPayload`] (`lyse-attest-v1` + 20 fields, §7.1).
    pub fn sign_attestation(
        &self,
        payload: &AttestationPayload,
    ) -> Result<(Vec<u8>, [u8; 64]), CryptoError> {
        let bytes = payload.encode_signing_bytes()?;
        let sig: Signature = self.signing_key.sign(&bytes);
        Ok((bytes, sig.to_bytes()))
    }

    /// Sign a `CHECKPOINT` record over `b"lyse-checkpoint-v1" || seq_le || head_hash` (INV-DB-4).
    pub fn sign_checkpoint(&self, seq: u64, head_hash: &Sha256) -> CheckpointRecord {
        let msg = checkpoint_signing_message(seq, head_hash);
        let sig: Signature = self.signing_key.sign(&msg);
        CheckpointRecord {
            seq,
            head_hash: *head_hash,
            signature: sig.to_bytes(),
        }
    }
}

/// Compute canonical 16-byte `key_id` = first 16 bytes of `SHA-256(pubkey)` (§7.1).
pub fn compute_key_id(vk: &VerifyingKey) -> [u8; 16] {
    Sha256::digest(&vk.to_bytes()).key_id()
}

/// Verify an Ed25519 attestation signature and decode the payload (INV-ATT-4).
pub fn verify_attestation(
    vk: &VerifyingKey,
    payload_bytes: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<AttestationPayload, CryptoError> {
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(payload_bytes, &sig)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok(AttestationPayload::decode_signing_bytes(payload_bytes)?)
}

/// Write pinned public key file (`0444`, canonical 64-char lowercase hex + newline).
pub fn write_trust_pub(path: &Path, vk: &VerifyingKey) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let content = format!("{}\n", hex_encode(&vk.to_bytes()));
    write_file_atomic(path, content.as_bytes(), 0o444)
}

/// Read pinned public key file (accepts 64-char lowercase hex or raw 32 bytes).
pub fn read_trust_pub(path: &Path) -> Result<VerifyingKey, CryptoError> {
    let raw = fs::read(path)?;
    let bytes: [u8; 32] = if raw.len() == 32 {
        raw.try_into().map_err(|_| CryptoError::InvalidKeyLength)?
    } else {
        let s = core::str::from_utf8(&raw)
            .map_err(|_| CryptoError::InvalidPublicKey)?
            .trim();
        hex_decode_lower_fixed::<32>(s).ok_or(CryptoError::InvalidPublicKey)?
    };
    VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)
}

fn checkpoint_signing_message(seq: u64, head_hash: &Sha256) -> [u8; 18 + 8 + 32] {
    let mut msg = [0u8; 18 + 8 + 32];
    msg[..18].copy_from_slice(CHECKPOINT_DOMAIN);
    msg[18..26].copy_from_slice(&seq.to_le_bytes());
    msg[26..58].copy_from_slice(head_hash.as_bytes());
    msg
}

/// Signed rollback-protection checkpoint stored at `<state>/trust/CHECKPOINT` (INV-DB-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub seq: u64,
    pub head_hash: Sha256,
    pub signature: [u8; 64],
}

impl CheckpointRecord {
    pub fn encode(&self) -> [u8; CHECKPOINT_BYTES_LEN] {
        let mut out = [0u8; CHECKPOINT_BYTES_LEN];
        out[..18].copy_from_slice(CHECKPOINT_DOMAIN);
        out[18..26].copy_from_slice(&self.seq.to_le_bytes());
        out[26..58].copy_from_slice(self.head_hash.as_bytes());
        out[58..122].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != CHECKPOINT_BYTES_LEN {
            return Err(CryptoError::InvalidCheckpointFormat);
        }
        if &bytes[..18] != CHECKPOINT_DOMAIN {
            return Err(CryptoError::InvalidCheckpointFormat);
        }
        let seq = u64::from_le_bytes(
            bytes[18..26]
                .try_into()
                .map_err(|_| CryptoError::InvalidCheckpointFormat)?,
        );
        let head_hash = Sha256::from_bytes(
            bytes[26..58]
                .try_into()
                .map_err(|_| CryptoError::InvalidCheckpointFormat)?,
        );
        let signature: [u8; 64] = bytes[58..122]
            .try_into()
            .map_err(|_| CryptoError::InvalidCheckpointFormat)?;
        Ok(Self {
            seq,
            head_hash,
            signature,
        })
    }

    pub fn verify(&self, vk: &VerifyingKey) -> bool {
        let msg = checkpoint_signing_message(self.seq, &self.head_hash);
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&msg, &sig).is_ok()
    }

    pub fn write_atomic(&self, path: &Path) -> io::Result<()> {
        write_file_atomic(path, &self.encode(), 0o600)
    }

    pub fn read_file(path: &Path) -> Result<Self, CryptoError> {
        let bytes = fs::read(path)?;
        Self::decode(&bytes)
    }
}

/// Build the canonical signing bytes for human confirmation of a proposal (INV-AUTH-3).
pub fn human_confirm_message(proposal_id: u64, claim_hash: &Sha256) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HUMAN_CONFIRM_DOMAIN.len() + 8 + 32);
    msg.extend_from_slice(HUMAN_CONFIRM_DOMAIN);
    msg.extend_from_slice(&proposal_id.to_le_bytes());
    msg.extend_from_slice(claim_hash.as_bytes());
    msg
}

/// Sign a proposal confirmation with a human-held Ed25519 key (INV-AUTH-3).
pub fn sign_human_confirm(sk: &SigningKey, proposal_id: u64, claim_hash: &Sha256) -> [u8; 64] {
    let msg = human_confirm_message(proposal_id, claim_hash);
    sk.sign(&msg).to_bytes()
}

/// Verify a human proposal confirmation signature against an enrolled human public key.
pub fn verify_human_confirm(
    vk: &VerifyingKey,
    proposal_id: u64,
    claim_hash: &Sha256,
    sig_bytes: &[u8; 64],
) -> bool {
    let msg = human_confirm_message(proposal_id, claim_hash);
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(&msg, &sig).is_ok()
}

/// Build the canonical signing bytes for human retraction of a claim (INV-AUTH-3).
pub fn human_retract_message(claim_id: u64, claim_hash: &Sha256) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HUMAN_RETRACT_DOMAIN.len() + 8 + 32);
    msg.extend_from_slice(HUMAN_RETRACT_DOMAIN);
    msg.extend_from_slice(&claim_id.to_le_bytes());
    msg.extend_from_slice(claim_hash.as_bytes());
    msg
}

/// Sign a claim retraction with a human-held Ed25519 key (INV-AUTH-3).
pub fn sign_human_retract(sk: &SigningKey, claim_id: u64, claim_hash: &Sha256) -> [u8; 64] {
    let msg = human_retract_message(claim_id, claim_hash);
    sk.sign(&msg).to_bytes()
}

/// Verify a human claim retraction signature.
pub fn verify_human_retract(
    vk: &VerifyingKey,
    claim_id: u64,
    claim_hash: &Sha256,
    sig_bytes: &[u8; 64],
) -> bool {
    let msg = human_retract_message(claim_id, claim_hash);
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(&msg, &sig).is_ok()
}

/// PBKDF2-HMAC-SHA256 (RFC 2898) producing 64 derived key bytes.
fn pbkdf2_hmac_sha256_64(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 64] {
    let mut out = [0u8; 64];
    for block_idx in 1u32..=2u32 {
        let mut mac = HmacSha256::new(password);
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize();
        let mut t = u;
        for _ in 1..iterations {
            let mut m = HmacSha256::new(password);
            m.update(&u);
            u = m.finalize();
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let start = ((block_idx - 1) * 32) as usize;
        out[start..start + 32].copy_from_slice(&t);
    }
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Save a human Ed25519 signing key (`0400`), ALWAYS encrypted with a non-empty passphrase
/// (`INV-AUTH-3`). Plaintext key generation (`None` or empty passphrase) is unconditionally refused.
pub fn save_human_key(path: &Path, sk: &SigningKey, passphrase: Option<&[u8]>) -> io::Result<()> {
    let pass = match passphrase {
        Some(p) if !p.is_empty() => p,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "human signing key requires a non-empty passphrase (INV-AUTH-3)",
            ));
        }
    };
    let mut raw = sk.to_bytes();
    let salt = random_bytes::<16>()?;
    let mut derived = pbkdf2_hmac_sha256_64(pass, &salt, HUMAN_KEY_KDF_ITERS);
    let enc_key = &derived[..32];
    let mac_key = &derived[32..64];
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = raw[i] ^ enc_key[i];
    }
    let mut buf = Vec::with_capacity(9 + 16 + 4 + 32 + 32);
    buf.extend_from_slice(HUMAN_KEY_ENC_MAGIC);
    buf.extend_from_slice(&salt);
    buf.extend_from_slice(&HUMAN_KEY_KDF_ITERS.to_le_bytes());
    buf.extend_from_slice(&ct);
    let mut mac = HmacSha256::new(mac_key);
    mac.update(&buf);
    buf.extend_from_slice(&mac.finalize());

    raw.fill(0);
    derived.fill(0);
    write_file_atomic(path, &buf, 0o400)
}

/// Load a passphrase-encrypted human Ed25519 signing key from disk (`INV-AUTH-3`).
///
/// Plaintext 32-byte key files and missing/empty passphrases are unconditionally refused.
pub fn load_human_key(path: &Path, passphrase: Option<&[u8]>) -> Result<SigningKey, CryptoError> {
    let data = fs::read(path)?;
    if data.len() == 32 {
        return Err(CryptoError::PlaintextKeyRefused);
    }
    if data.len() == 9 + 16 + 4 + 32 + 32 && &data[..9] == HUMAN_KEY_ENC_MAGIC {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(CryptoError::InvalidPassphraseOrCorruptKey)?;
        let salt = &data[9..25];
        let iters = u32::from_le_bytes(
            data[25..29]
                .try_into()
                .map_err(|_| CryptoError::InvalidPassphraseOrCorruptKey)?,
        );
        if iters == 0 || iters > 2_000_000 {
            return Err(CryptoError::InvalidPassphraseOrCorruptKey);
        }
        let ct = &data[29..61];
        let stored_mac: [u8; 32] = data[61..93]
            .try_into()
            .map_err(|_| CryptoError::InvalidPassphraseOrCorruptKey)?;
        let mut derived = pbkdf2_hmac_sha256_64(pass, salt, iters);
        let enc_key = &derived[..32];
        let mac_key = &derived[32..64];
        let mut mac = HmacSha256::new(mac_key);
        mac.update(&data[..61]);
        let expected_mac = mac.finalize();
        if !ct_eq_32(&stored_mac, &expected_mac) {
            derived.fill(0);
            return Err(CryptoError::InvalidPassphraseOrCorruptKey);
        }
        let mut raw = [0u8; 32];
        for i in 0..32 {
            raw[i] = ct[i] ^ enc_key[i];
        }
        let sk = SigningKey::from_bytes(&raw);
        raw.fill(0);
        derived.fill(0);
        return Ok(sk);
    }
    Err(CryptoError::InvalidKeyLength)
}

/// Check whether a `getgrnam_r` / `getpwuid_r` return status indicates that
/// the requested group or user genuinely does not exist (as opposed to an
/// unexpected lookup error or `ERANGE` at buffer cap).
const fn is_genuine_not_found(rc: libc::c_int, res_is_null: bool) -> bool {
    res_is_null && (rc == 0 || rc == libc::ENOENT || rc == libc::ESRCH)
}

/// Check whether `uid` belongs to the OS group `group_name` (either as primary GID
/// or as a supplementary group member), using thread-safe `getgrnam_r`/`getpwuid_r`.
///
/// Fails closed (`true`) on any unexpected lookup error or `ERANGE` at the 1 MiB cap
/// (S20), returning `false` ONLY when the group/user genuinely does not exist or the
/// user is confirmed not to be a member.
pub fn is_uid_in_group(uid: u32, group_name: &str) -> bool {
    is_uid_in_group_with_cap(uid, group_name, 4096, 1024 * 1024)
}

fn is_uid_in_group_with_cap(
    uid: u32,
    group_name: &str,
    init_buf_len: usize,
    max_buf_len: usize,
) -> bool {
    let Ok(c_group) = std::ffi::CString::new(group_name) else {
        // Invalid group name cannot be verified as absent; fail closed.
        return true;
    };

    // 1. Look up group record via `getgrnam_r` and copy out `gr_gid` + member usernames.
    let mut gr_buf_len: usize = init_buf_len.max(1);
    let (target_gid, members): (libc::gid_t, Vec<Vec<u8>>) = loop {
        let mut grp: libc::group = unsafe { core::mem::zeroed() };
        let mut buf = vec![0u8; gr_buf_len];
        let mut res: *mut libc::group = core::ptr::null_mut();
        // SAFETY: `c_group` is NUL-terminated; `grp`, `buf`, and `res` are valid writable buffers.
        let rc = unsafe {
            libc::getgrnam_r(
                c_group.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && gr_buf_len < max_buf_len {
            gr_buf_len = gr_buf_len.saturating_mul(2).min(max_buf_len);
            continue;
        }
        if is_genuine_not_found(rc, res.is_null()) {
            return false;
        }
        if rc != 0 || res.is_null() {
            // S20: Unexpected error or `ERANGE` at cap -> fail closed.
            return true;
        }
        let mut names = Vec::new();
        if !grp.gr_mem.is_null() {
            let mut cursor = grp.gr_mem;
            // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated C strings inside `buf`.
            unsafe {
                while !(*cursor).is_null() {
                    let s = std::ffi::CStr::from_ptr(*cursor);
                    names.push(s.to_bytes().to_vec());
                    cursor = cursor.add(1);
                }
            }
        }
        break (grp.gr_gid, names);
    };

    // 2. Look up user record for `uid` via `getpwuid_r` and compare primary GID + username.
    let mut pw_buf_len: usize = init_buf_len.max(1);
    loop {
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut buf = vec![0u8; pw_buf_len];
        let mut res: *mut libc::passwd = core::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `res` are valid writable buffers.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && pw_buf_len < max_buf_len {
            pw_buf_len = pw_buf_len.saturating_mul(2).min(max_buf_len);
            continue;
        }
        if is_genuine_not_found(rc, res.is_null()) {
            return false;
        }
        if rc != 0 || res.is_null() {
            // S20: Unexpected error or `ERANGE` at cap -> fail closed.
            return true;
        }
        if pwd.pw_gid == target_gid {
            return true;
        }
        if !pwd.pw_name.is_null() {
            // SAFETY: `pw_name` is a valid NUL-terminated C string inside `buf`.
            let uname = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name).to_bytes() };
            if members.iter().any(|m| m.as_slice() == uname) {
                return true;
            }
        }
        return false;
    }
}

/// Check whether `uid` belongs to the `lyse-users` agent group on this host (`INV-AUTH-3`).
pub fn is_uid_in_lyse_users(uid: u32) -> bool {
    is_uid_in_group(uid, "lyse-users")
}

/// Check whether `uid` has `target_gid` as either its primary GID or a supplementary group
/// (`S24`, `INV-2B-4`). Fails closed (`true`) on unexpected lookup errors or `ERANGE` at cap.
pub fn is_uid_in_gid(uid: u32, target_gid: u32) -> bool {
    let init_buf_len: usize = 4096;
    let max_buf_len: usize = 1024 * 1024;

    // 1. Resolve `target_gid` group record to obtain its supplementary member usernames.
    let mut gr_buf_len: usize = init_buf_len;
    let members: Vec<Vec<u8>> = loop {
        let mut grp: libc::group = unsafe { core::mem::zeroed() };
        let mut buf = vec![0u8; gr_buf_len];
        let mut res: *mut libc::group = core::ptr::null_mut();
        // SAFETY: `grp`, `buf`, and `res` are valid writable buffers.
        let rc = unsafe {
            libc::getgrgid_r(
                target_gid as libc::gid_t,
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && gr_buf_len < max_buf_len {
            gr_buf_len = gr_buf_len.saturating_mul(2).min(max_buf_len);
            continue;
        }
        if is_genuine_not_found(rc, res.is_null()) {
            // Even if no `/etc/group` entry exists for `target_gid`, still check `pw_gid` below.
            break Vec::new();
        }
        if rc != 0 || res.is_null() {
            return true;
        }
        let mut names = Vec::new();
        if !grp.gr_mem.is_null() {
            // SAFETY: `gr_mem` is a NULL-terminated array of NUL-terminated C strings inside `buf`.
            unsafe {
                let mut cursor = grp.gr_mem;
                while !(*cursor).is_null() {
                    let s = std::ffi::CStr::from_ptr(*cursor);
                    names.push(s.to_bytes().to_vec());
                    cursor = cursor.add(1);
                }
            }
        }
        break names;
    };

    // 2. Resolve `uid` passwd record and check both primary GID and supplementary membership.
    let mut pw_buf_len: usize = init_buf_len;
    loop {
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut buf = vec![0u8; pw_buf_len];
        let mut res: *mut libc::passwd = core::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `res` are valid writable buffers.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && pw_buf_len < max_buf_len {
            pw_buf_len = pw_buf_len.saturating_mul(2).min(max_buf_len);
            continue;
        }
        if is_genuine_not_found(rc, res.is_null()) {
            return false;
        }
        if rc != 0 || res.is_null() {
            return true;
        }
        if pwd.pw_gid == target_gid as libc::gid_t {
            return true;
        }
        if !pwd.pw_name.is_null() {
            // SAFETY: `pw_name` is a valid NUL-terminated C string inside `buf`.
            let uname = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name).to_bytes() };
            if members.iter().any(|m| m.as_slice() == uname) {
                return true;
            }
        }
        return false;
    }
}

/// Refuse `verify_gid` at startup if it is a primary or supplementary group of any forbidden
/// UID (agent, daemon, operator) or of any member of the host `lyse-users` group (`S24`, `INV-2B-4`).
pub fn validate_verify_gid_exclusive(verify_gid: u32, forbidden_uids: &[u32]) -> io::Result<()> {
    for &uid in forbidden_uids {
        if is_uid_in_gid(uid, verify_gid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing --verify-gid {verify_gid}: shared with non-verifier UID {uid} (INV-2B-4)"
                ),
            ));
        }
    }
    // Also reject if any member of the host `lyse-users` group shares `verify_gid`.
    if let Ok(c_name) = std::ffi::CString::new("lyse-users") {
        let mut gr_buf_len: usize = 4096;
        let max_buf_len: usize = 1024 * 1024;
        loop {
            let mut grp: libc::group = unsafe { core::mem::zeroed() };
            let mut buf = vec![0u8; gr_buf_len];
            let mut res: *mut libc::group = core::ptr::null_mut();
            let rc = unsafe {
                libc::getgrnam_r(
                    c_name.as_ptr(),
                    &mut grp,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut res,
                )
            };
            if rc == libc::EINTR {
                continue;
            }
            if rc == libc::ERANGE && gr_buf_len < max_buf_len {
                gr_buf_len = gr_buf_len.saturating_mul(2).min(max_buf_len);
                continue;
            }
            if is_genuine_not_found(rc, res.is_null()) {
                break;
            }
            if rc != 0 || res.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing --verify-gid {verify_gid}: failed to inspect lyse-users group (INV-2B-4)"
                    ),
                ));
            }
            if grp.gr_gid == verify_gid as libc::gid_t {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing --verify-gid {verify_gid}: matches lyse-users group GID (INV-2B-4)"
                    ),
                ));
            }
            if !grp.gr_mem.is_null() {
                let mut cursor = grp.gr_mem;
                while unsafe { !(*cursor).is_null() } {
                    let member_ptr = unsafe { *cursor };
                    let mut pw_buf = vec![0u8; 4096];
                    let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
                    let mut pw_res: *mut libc::passwd = core::ptr::null_mut();
                    let pw_rc = unsafe {
                        libc::getpwnam_r(
                            member_ptr,
                            &mut pwd,
                            pw_buf.as_mut_ptr().cast::<libc::c_char>(),
                            pw_buf.len(),
                            &mut pw_res,
                        )
                    };
                    if pw_rc == 0 && !pw_res.is_null() {
                        if is_uid_in_gid(pwd.pw_uid, verify_gid) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "refusing --verify-gid {verify_gid}: shared with lyse-users member UID {} (INV-2B-4)",
                                    pwd.pw_uid
                                ),
                            ));
                        }
                    } else if !is_genuine_not_found(pw_rc, pw_res.is_null()) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing --verify-gid {verify_gid}: failed to resolve lyse-users member record (INV-2B-4)"
                            ),
                        ));
                    }
                    cursor = unsafe { cursor.add(1) };
                }
            }
            break;
        }
    }
    Ok(())
}

/// Resolve the primary GID for an OS user ID via thread-safe `getpwuid_r` (S15).
pub fn lookup_user_primary_gid(uid: u32) -> io::Result<u32> {
    let mut pw_buf_len: usize = 4096;
    let max_buf_len: usize = 1024 * 1024;
    loop {
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut buf = vec![0u8; pw_buf_len];
        let mut res: *mut libc::passwd = core::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `res` are valid writable buffers.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut res,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && pw_buf_len < max_buf_len {
            pw_buf_len = pw_buf_len.saturating_mul(2).min(max_buf_len);
            continue;
        }
        if is_genuine_not_found(rc, res.is_null()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("user UID {uid} not found in passwd database"),
            ));
        }
        if rc != 0 || res.is_null() {
            return Err(io::Error::from_raw_os_error(if rc != 0 {
                rc
            } else {
                libc::EIO
            }));
        }
        return Ok(pwd.pw_gid as u32);
    }
}

/// Set optional group ownership (`chown` with unchanged UID) and exact Unix mode on `path` (S15).
pub fn set_group_and_mode(path: &Path, gid: Option<u32>, mode: u32) -> io::Result<()> {
    if let Some(target_gid) = gid {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
        // SAFETY: `c_path` is NUL-terminated; `libc::uid_t::MAX` (`(uid_t)-1`) leaves owner UID unchanged.
        let rc =
            unsafe { libc::chown(c_path.as_ptr(), libc::uid_t::MAX, target_gid as libc::gid_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Create `dir` (and parents), set optional group ownership, and enforce exact Unix mode (S15).
pub fn ensure_dir_group_mode(dir: &Path, gid: Option<u32>, mode: u32) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    set_group_and_mode(dir, gid, mode)
}

/// Create `dir` (and parents) and enforce exact Unix permission mode.
pub fn ensure_dir_mode(dir: &Path, mode: u32) -> io::Result<()> {
    ensure_dir_group_mode(dir, None, mode)
}

/// Write `data` atomically to `path` via temp file + `fsync` + `chmod` + `rename` + parent `fsync`.
pub fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{n}", std::process::id()));

    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        sync_dir(parent)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Plain data sync of `f`, for rebuildable files such as the published
/// `trust-pub/claims.db` snapshot (`INV-DB-1`). Durable Zone 1A state
/// (`trust/claims.db`, `trust/CHECKPOINT`, `INV-DB-4`) keeps `sync_all()`.
///
/// Apple: `fsync(2)` (about 0.04 ms on APFS); Rust's `File::sync_data()` is
/// `F_FULLFSYNC` there (about 4.7 ms). Elsewhere: `File::sync_data()` (`fdatasync(2)`).
pub fn sync_file_data(f: &File) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        loop {
            // SAFETY: `fsync` on a valid open descriptor owned by `f` for this call.
            let rc = unsafe { libc::fsync(f.as_raw_fd()) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        f.sync_data()
    }
}

/// Best-effort plain directory sync ([`sync_file_data`]) after a rename of a
/// rebuildable file.
pub fn sync_dir_data(dir: &Path) -> io::Result<()> {
    if let Ok(d) = File::open(dir) {
        let _ = sync_file_data(&d);
    }
    Ok(())
}

/// Fsync a directory so renames inside it are durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Compute streaming SHA-256 over an opaque file (INV-1A-1, INV-2B-3).
pub fn sha256_file(path: &Path) -> io::Result<Sha256> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Sha256(hasher.finalize()))
}

/// Copy `src` to `dst` as an opaque byte stream (never parsing target bytes, INV-1A-1, INV-2B-3),
/// computing SHA-256 over the copied bytes, fsyncing, setting `mode`, and renaming atomically.
pub fn copy_opaque_and_hash(
    src: &Path,
    dst: &Path,
    mode: u32,
    max_bytes: u64,
) -> io::Result<(u64, Sha256)> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = dst.file_name().and_then(|s| s.to_str()).unwrap_or("sample");
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{n}", std::process::id()));

    let res = (|| -> io::Result<(u64, Sha256)> {
        let mut reader = File::open(src)?;
        let mut writer = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        let mut hasher = Sha256Hasher::new();
        let mut buf = [0u8; 65_536];
        let mut total = 0u64;
        loop {
            let read_n = reader.read(&mut buf)?;
            if read_n == 0 {
                break;
            }
            total = total.saturating_add(read_n as u64);
            if total > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sample exceeds maximum byte cap",
                ));
            }
            hasher.update(&buf[..read_n]);
            writer.write_all(&buf[..read_n])?;
        }
        writer.sync_all()?;
        writer.set_permissions(fs::Permissions::from_mode(mode))?;
        drop(writer);
        fs::rename(&tmp_path, dst)?;
        sync_dir(parent)?;
        Ok((total, Sha256(hasher.finalize())))
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s20_is_uid_in_group_fails_closed_on_erange_at_cap_and_invalid_name() {
        let cur_uid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getegid() };

        // Invalid group name containing NUL -> fail closed (`true`).
        assert!(is_uid_in_group(cur_uid, "bad\0group"));

        // Non-existent group -> genuinely not found (`false`).
        assert!(!is_uid_in_group(
            cur_uid,
            "lyse-nonexistent-group-s20-99999"
        ));

        // Real existing group with a tiny 4-byte cap -> hits ERANGE at cap -> fails closed (`true`)
        // even for a synthetic UID that does not belong to the group.
        let gr_ptr = unsafe { libc::getgrgid(cur_gid) };
        if !gr_ptr.is_null() {
            let gname = unsafe { std::ffi::CStr::from_ptr((*gr_ptr).gr_name) }
                .to_str()
                .unwrap();
            assert!(
                is_uid_in_group_with_cap(999_991, gname, 4, 4),
                "ERANGE at cap on existing group must fail closed (true)"
            );
            // With normal buffer, non-existent synthetic UID genuinely does not exist (`false`).
            assert!(!is_uid_in_group(999_991, gname));
        }
    }
}
