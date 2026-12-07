#![forbid(unsafe_code)]

//! Pure-Rust SquashFS v4.0 (`hsqs` little-endian / `sqsh` big-endian)
//! superblock, metadata block, inode, directory, and file SHA-256 reader.

use std::io::Read;

use flate2::read::ZlibDecoder;
use lyse_proto::handle::{Handle, HandleKind, HandleLoc};
use lyse_proto::hash::{Sha256Hasher, sha256};
use lyse_proto::wire::{ErrorCode, TypedError};

use crate::FirmwareLimits;
use crate::path_guard::{
    validate_entry_component, validate_relative_path, validate_symlink_target,
};

const MAGIC_HSQS: &[u8; 4] = b"hsqs";
const MAGIC_SQSH: &[u8; 4] = b"sqsh";
const METADATA_BLOCK_MAX_UNCOMPRESSED: usize = 8192;

/// SquashFS compression algorithm ID from superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquashFsCompression {
    Gzip,
    Lzma,
    Lzo,
    Xz,
    Lz4,
    Zstd,
    Unknown(u16),
}

impl SquashFsCompression {
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::Gzip,
            2 => Self::Lzma,
            3 => Self::Lzo,
            4 => Self::Xz,
            5 => Self::Lz4,
            6 => Self::Zstd,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Lzma => "lzma",
            Self::Lzo => "lzo",
            Self::Xz => "xz",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// SquashFS member kind enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquashFsEntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl SquashFsEntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "dir",
            Self::File => "file",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// Parsed SquashFS v4.0 96-byte superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SquashFsSuperblock {
    pub big_endian: bool,
    pub inode_count: u32,
    pub mod_time: u32,
    pub block_size: u32,
    pub fragment_count: u32,
    pub compression: SquashFsCompression,
    pub block_log: u16,
    pub flags: u16,
    pub id_count: u16,
    pub version_major: u16,
    pub version_minor: u16,
    pub root_inode_ref: u64,
    pub bytes_used: u64,
    pub inode_table_start: u64,
    pub directory_table_start: u64,
    pub fragment_table_start: u64,
}

/// Redacted SquashFS member fact (path and symlink target are handles only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquashFsMemberFact {
    pub kind: SquashFsEntryKind,
    pub inode_number: u32,
    pub path_handle: Handle,
    pub symlink_target_handle: Option<Handle>,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Closed SquashFS analysis report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquashFsReport {
    pub superblock: SquashFsSuperblock,
    pub members: Vec<SquashFsMemberFact>,
}

/// Returns true if `data` starts with `hsqs` or `sqsh`.
pub fn is_squashfs_magic(data: &[u8]) -> bool {
    data.len() >= 4 && (&data[0..4] == MAGIC_HSQS || &data[0..4] == MAGIC_SQSH)
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, data: &[u8], off: usize) -> Option<u16> {
        let b = data.get(off..off + 2)?;
        Some(if self.big {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        })
    }

    fn u32(self, data: &[u8], off: usize) -> Option<u32> {
        let b = data.get(off..off + 4)?;
        Some(if self.big {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        })
    }

    fn u64(self, data: &[u8], off: usize) -> Option<u64> {
        let b = data.get(off..off + 8)?;
        Some(if self.big {
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        })
    }
}

fn decompress_block(
    comp: SquashFsCompression,
    raw: &[u8],
    uncompressed: bool,
    limit: usize,
) -> Result<Vec<u8>, TypedError> {
    if uncompressed {
        if raw.len() > limit {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 910));
        }
        return Ok(raw.to_vec());
    }
    match comp {
        SquashFsCompression::Gzip => {
            let mut dec = ZlibDecoder::new(raw);
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = dec
                    .read(&mut buf)
                    .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 911))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > limit {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 910));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        }
        SquashFsCompression::Zstd => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(raw)
                .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 911))?;
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = dec
                    .read(&mut buf)
                    .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 911))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > limit {
                    return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 910));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        }
        _ => Err(TypedError::new(ErrorCode::Unsupported, 912)),
    }
}

/// Read a SquashFS metadata block at `file_off` and return `(decoded_bytes, next_file_off)`.
fn read_metadata_block(
    data: &[u8],
    file_off: usize,
    endian: Endian,
    comp: SquashFsCompression,
) -> Result<(Vec<u8>, usize), TypedError> {
    let hdr = endian
        .u16(data, file_off)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 913))?;
    let is_uncompressed = (hdr & 0x8000) != 0;
    let payload_len = usize::from(hdr & 0x7fff);
    let start = file_off + 2;
    let end = start
        .checked_add(payload_len)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 913))?;
    let raw = data
        .get(start..end)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 913))?;
    let decoded = decompress_block(comp, raw, is_uncompressed, METADATA_BLOCK_MAX_UNCOMPRESSED)?;
    Ok((decoded, end))
}

/// Read `len` logical bytes from a SquashFS metadata table starting at `(table_base + block_off, inner_off)`.
fn read_metadata_slice(
    data: &[u8],
    table_base: usize,
    block_off: usize,
    inner_off: usize,
    len: usize,
    endian: Endian,
    comp: SquashFsCompression,
) -> Result<Vec<u8>, TypedError> {
    let mut out = Vec::with_capacity(len.min(16_384));
    let mut cur_file_off = table_base
        .checked_add(block_off)
        .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 914))?;
    let mut skip = inner_off;

    while out.len() < len {
        let (block, next_off) = read_metadata_block(data, cur_file_off, endian, comp)?;
        if skip >= block.len() {
            skip -= block.len();
            cur_file_off = next_off;
            continue;
        }
        let avail = &block[skip..];
        let need = len - out.len();
        let take = avail.len().min(need);
        out.extend_from_slice(&avail[..take]);
        skip = 0;
        cur_file_off = next_off;
    }
    Ok(out)
}

#[derive(Debug)]
enum ParsedInode {
    Dir {
        inode_number: u32,
        dir_block_start: u32,
        dir_block_offset: u16,
        file_size: u32,
    },
    File {
        inode_number: u32,
        blocks_start: u64,
        file_size: u64,
        block_sizes: Vec<u32>,
    },
    Symlink {
        inode_number: u32,
        target: Vec<u8>,
    },
    Other {
        inode_number: u32,
    },
}

fn parse_inode(
    data: &[u8],
    sb: &SquashFsSuperblock,
    endian: Endian,
    inode_ref: u64,
    limits: &FirmwareLimits,
) -> Result<ParsedInode, TypedError> {
    let block_off = usize::try_from(inode_ref >> 16)
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 915))?;
    let inner_off = (inode_ref & 0xffff) as usize;
    let table_base = usize::try_from(sb.inode_table_start)
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 915))?;

    let common = read_metadata_slice(data, table_base, block_off, inner_off, 16, endian, sb.compression)?;
    let inode_type = endian.u16(&common, 0).unwrap_or(0);
    let inode_number = endian.u32(&common, 12).unwrap_or(0);

    match inode_type {
        1 => {
            // Basic Directory (32 bytes total)
            let raw = read_metadata_slice(data, table_base, block_off, inner_off, 32, endian, sb.compression)?;
            Ok(ParsedInode::Dir {
                inode_number,
                dir_block_start: endian.u32(&raw, 16).unwrap_or(0),
                file_size: u32::from(endian.u16(&raw, 24).unwrap_or(0)),
                dir_block_offset: endian.u16(&raw, 26).unwrap_or(0),
            })
        }
        8 => {
            // Extended Directory (40 bytes fixed header)
            let raw = read_metadata_slice(data, table_base, block_off, inner_off, 40, endian, sb.compression)?;
            Ok(ParsedInode::Dir {
                inode_number,
                file_size: endian.u32(&raw, 20).unwrap_or(0),
                dir_block_start: endian.u32(&raw, 24).unwrap_or(0),
                dir_block_offset: endian.u16(&raw, 36).unwrap_or(0),
            })
        }
        2 => {
            // Basic File (32 bytes + block_sizes[n])
            let hdr = read_metadata_slice(data, table_base, block_off, inner_off, 32, endian, sb.compression)?;
            let blocks_start = u64::from(endian.u32(&hdr, 16).unwrap_or(0));
            let frag_idx = endian.u32(&hdr, 20).unwrap_or(u32::MAX);
            let file_size = u64::from(endian.u32(&hdr, 28).unwrap_or(0));
            if file_size as usize > limits.max_member_bytes {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 916));
            }
            let bs = u64::from(sb.block_size.max(1));
            let num_blocks = if frag_idx == u32::MAX {
                file_size.div_ceil(bs) as usize
            } else {
                (file_size / bs) as usize
            };
            let full = read_metadata_slice(
                data,
                table_base,
                block_off,
                inner_off,
                32 + num_blocks * 4,
                endian,
                sb.compression,
            )?;
            let mut block_sizes = Vec::with_capacity(num_blocks);
            for i in 0..num_blocks {
                block_sizes.push(endian.u32(&full, 32 + i * 4).unwrap_or(0));
            }
            Ok(ParsedInode::File {
                inode_number,
                blocks_start,
                file_size,
                block_sizes,
            })
        }
        9 => {
            // Extended File (56 bytes + block_sizes[n])
            let hdr = read_metadata_slice(data, table_base, block_off, inner_off, 56, endian, sb.compression)?;
            let blocks_start = endian.u64(&hdr, 16).unwrap_or(0);
            let file_size = endian.u64(&hdr, 24).unwrap_or(0);
            let frag_idx = endian.u32(&hdr, 44).unwrap_or(u32::MAX);
            if file_size as usize > limits.max_member_bytes {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 916));
            }
            let bs = u64::from(sb.block_size.max(1));
            let num_blocks = if frag_idx == u32::MAX {
                file_size.div_ceil(bs) as usize
            } else {
                (file_size / bs) as usize
            };
            let full = read_metadata_slice(
                data,
                table_base,
                block_off,
                inner_off,
                56 + num_blocks * 4,
                endian,
                sb.compression,
            )?;
            let mut block_sizes = Vec::with_capacity(num_blocks);
            for i in 0..num_blocks {
                block_sizes.push(endian.u32(&full, 56 + i * 4).unwrap_or(0));
            }
            Ok(ParsedInode::File {
                inode_number,
                blocks_start,
                file_size,
                block_sizes,
            })
        }
        3 => {
            // Basic Symlink (24 bytes + target_size)
            let hdr = read_metadata_slice(data, table_base, block_off, inner_off, 24, endian, sb.compression)?;
            let target_size = endian.u32(&hdr, 20).unwrap_or(0) as usize;
            if target_size > 4096 {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 917));
            }
            let full = read_metadata_slice(
                data,
                table_base,
                block_off,
                inner_off,
                24 + target_size,
                endian,
                sb.compression,
            )?;
            Ok(ParsedInode::Symlink {
                inode_number,
                target: full[24..].to_vec(),
            })
        }
        _ => Ok(ParsedInode::Other { inode_number }),
    }
}

fn hash_file_blocks(
    data: &[u8],
    sb: &SquashFsSuperblock,
    blocks_start: u64,
    file_size: u64,
    block_sizes: &[u32],
    limits: &FirmwareLimits,
    total_bytes: &mut usize,
) -> Result<[u8; 32], TypedError> {
    let mut hasher = Sha256Hasher::new();
    let mut cur = usize::try_from(blocks_start)
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 918))?;
    let mut remaining = file_size as usize;
    for &raw_sz in block_sizes {
        let is_uncomp = (raw_sz & (1 << 24)) != 0;
        let comp_len = (raw_sz & 0x00ff_ffff) as usize;
        if comp_len == 0 {
            // Sparse zero block
            let zero_len = remaining.min(sb.block_size as usize);
            *total_bytes = total_bytes.saturating_add(zero_len);
            if *total_bytes > limits.max_total_bytes {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 919));
            }
            hasher.update(&vec![0u8; zero_len]);
            remaining = remaining.saturating_sub(zero_len);
            continue;
        }
        let end = cur
            .checked_add(comp_len)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 918))?;
        let slice = data
            .get(cur..end)
            .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 918))?;
        let decoded = decompress_block(sb.compression, slice, is_uncomp, sb.block_size as usize)?;
        let take = decoded.len().min(remaining);
        *total_bytes = total_bytes.saturating_add(take);
        if *total_bytes > limits.max_total_bytes {
            return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 919));
        }
        hasher.update(&decoded[..take]);
        remaining = remaining.saturating_sub(take);
        cur = end;
    }
    Ok(hasher.finalize())
}

/// Parse a SquashFS v4.0 image with strict quotas, path-traversal prevention,
/// SHA-256 member hashes, and handle-only member paths.
pub fn parse_squashfs(data: &[u8], limits: &FirmwareLimits) -> Result<SquashFsReport, TypedError> {
    if data.len() < 96 || !is_squashfs_magic(data) {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 900));
    }
    let big_endian = &data[0..4] == MAGIC_SQSH;
    let endian = Endian { big: big_endian };

    let sb = SquashFsSuperblock {
        big_endian,
        inode_count: endian.u32(data, 4).unwrap_or(0),
        mod_time: endian.u32(data, 8).unwrap_or(0),
        block_size: endian.u32(data, 12).unwrap_or(0),
        fragment_count: endian.u32(data, 16).unwrap_or(0),
        compression: SquashFsCompression::from_u16(endian.u16(data, 20).unwrap_or(0)),
        block_log: endian.u16(data, 22).unwrap_or(0),
        flags: endian.u16(data, 24).unwrap_or(0),
        id_count: endian.u16(data, 26).unwrap_or(0),
        version_major: endian.u16(data, 28).unwrap_or(0),
        version_minor: endian.u16(data, 30).unwrap_or(0),
        root_inode_ref: endian.u64(data, 32).unwrap_or(0),
        bytes_used: endian.u64(data, 40).unwrap_or(0),
        inode_table_start: endian.u64(data, 64).unwrap_or(0),
        directory_table_start: endian.u64(data, 72).unwrap_or(0),
        fragment_table_start: endian.u64(data, 80).unwrap_or(0),
    };

    if sb.version_major != 4 || sb.block_size == 0 || sb.block_size > (1 << 20) {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 902));
    }
    if sb.inode_table_start as usize >= data.len() || sb.directory_table_start as usize >= data.len()
    {
        return Err(TypedError::new(ErrorCode::ValidationFailed, 903));
    }

    let mut members = Vec::new();
    let mut total_bytes = 0usize;
    let root = parse_inode(data, &sb, endian, sb.root_inode_ref, limits)?;
    if let ParsedInode::Dir {
        dir_block_start,
        dir_block_offset,
        file_size,
        ..
    } = root
    {
        walk_directory(
            data,
            &sb,
            endian,
            dir_block_start,
            dir_block_offset,
            file_size,
            &[],
            0,
            limits,
            &mut total_bytes,
            &mut members,
        )?;
    }

    Ok(SquashFsReport {
        superblock: sb,
        members,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_directory(
    data: &[u8],
    sb: &SquashFsSuperblock,
    endian: Endian,
    dir_block_start: u32,
    dir_block_offset: u16,
    file_size: u32,
    prefix: &[u8],
    depth: usize,
    limits: &FirmwareLimits,
    total_bytes: &mut usize,
    members: &mut Vec<SquashFsMemberFact>,
) -> Result<(), TypedError> {
    if depth > limits.max_depth {
        return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 920));
    }
    // SquashFS directory file_size includes 3 bytes for `.` / `..` virtual accounting.
    let byte_len = file_size.saturating_sub(3) as usize;
    if byte_len == 0 {
        return Ok(());
    }
    let dir_base = usize::try_from(sb.directory_table_start)
        .map_err(|_| TypedError::new(ErrorCode::ValidationFailed, 921))?;
    let dir_bytes = read_metadata_slice(
        data,
        dir_base,
        dir_block_start as usize,
        usize::from(dir_block_offset),
        byte_len,
        endian,
        sb.compression,
    )?;

    let mut pos = 0usize;
    while pos + 12 <= dir_bytes.len() {
        let count_minus_one = endian.u32(&dir_bytes, pos).unwrap_or(0) as usize;
        let start_block = endian.u32(&dir_bytes, pos + 4).unwrap_or(0);
        let _base_inode_num = endian.u32(&dir_bytes, pos + 8).unwrap_or(0);
        pos += 12;

        for _ in 0..=count_minus_one {
            if members.len() >= limits.max_files {
                return Err(TypedError::new(ErrorCode::SizeLimitExceeded, 922));
            }
            if pos + 8 > dir_bytes.len() {
                return Err(TypedError::new(ErrorCode::ValidationFailed, 923));
            }
            let entry_offset = endian.u16(&dir_bytes, pos).unwrap_or(0);
            let name_size_minus_one = endian.u16(&dir_bytes, pos + 6).unwrap_or(0) as usize;
            let name_len = name_size_minus_one + 1;
            let name_start = pos + 8;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 923))?;
            let name = dir_bytes
                .get(name_start..name_end)
                .ok_or_else(|| TypedError::new(ErrorCode::ValidationFailed, 923))?;
            pos = name_end;

            validate_entry_component(name)?;
            let mut full_path = Vec::with_capacity(prefix.len() + 1 + name.len());
            if !prefix.is_empty() {
                full_path.extend_from_slice(prefix);
                full_path.push(b'/');
            }
            full_path.extend_from_slice(name);
            validate_relative_path(&full_path)?;

            let child_ref = (u64::from(start_block) << 16) | u64::from(entry_offset);
            let path_off = sb
                .directory_table_start
                .saturating_add(u64::from(dir_block_start))
                .saturating_add(name_start as u64);
            let path_handle =
                Handle::from_raw_bytes(HandleKind::Str, HandleLoc::FileOff(path_off), &full_path);

            let child = parse_inode(data, sb, endian, child_ref, limits)?;
            match child {
                ParsedInode::Dir {
                    inode_number,
                    dir_block_start: c_blk,
                    dir_block_offset: c_off,
                    file_size: c_sz,
                } => {
                    members.push(SquashFsMemberFact {
                        kind: SquashFsEntryKind::Directory,
                        inode_number,
                        path_handle,
                        symlink_target_handle: None,
                        size: u64::from(c_sz),
                        sha256: sha256(&[]),
                    });
                    walk_directory(
                        data,
                        sb,
                        endian,
                        c_blk,
                        c_off,
                        c_sz,
                        &full_path,
                        depth + 1,
                        limits,
                        total_bytes,
                        members,
                    )?;
                }
                ParsedInode::File {
                    inode_number,
                    blocks_start,
                    file_size: f_sz,
                    block_sizes,
                } => {
                    let digest = hash_file_blocks(
                        data,
                        sb,
                        blocks_start,
                        f_sz,
                        &block_sizes,
                        limits,
                        total_bytes,
                    )?;
                    members.push(SquashFsMemberFact {
                        kind: SquashFsEntryKind::File,
                        inode_number,
                        path_handle,
                        symlink_target_handle: None,
                        size: f_sz,
                        sha256: digest,
                    });
                }
                ParsedInode::Symlink {
                    inode_number,
                    target,
                } => {
                    validate_symlink_target(&target, depth)?;
                    let target_handle = Handle::from_raw_bytes(
                        HandleKind::Str,
                        HandleLoc::FileOff(path_off),
                        &target,
                    );
                    members.push(SquashFsMemberFact {
                        kind: SquashFsEntryKind::Symlink,
                        inode_number,
                        path_handle,
                        symlink_target_handle: Some(target_handle),
                        size: target.len() as u64,
                        sha256: sha256(&target),
                    });
                }
                ParsedInode::Other { inode_number } => {
                    members.push(SquashFsMemberFact {
                        kind: SquashFsEntryKind::Other,
                        inode_number,
                        path_handle,
                        symlink_target_handle: None,
                        size: 0,
                        sha256: sha256(&[]),
                    });
                }
            }
        }
    }

    Ok(())
}
