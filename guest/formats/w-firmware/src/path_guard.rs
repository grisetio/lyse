#![forbid(unsafe_code)]

//! Strict path-traversal validation for firmware container members and
//! optional out-of-process extractor outputs.

use lyse_proto::wire::{ErrorCode, TypedError};

pub const ERR_PATH_TRAVERSAL: u64 = 901;

/// Validate a single directory entry component (filename without separators).
pub fn validate_entry_component(name: &[u8]) -> Result<(), TypedError> {
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.contains(&0)
        || name.contains(&b'/')
        || name.contains(&b'\\')
        || name.iter().any(|&b| b < 0x20)
    {
        return Err(TypedError::new(ErrorCode::ValidationFailed, ERR_PATH_TRAVERSAL));
    }
    Ok(())
}

/// Validate a relative member path (e.g., `usr/bin/init`), rejecting absolute
/// paths, drive prefixes, `..` traversal components, backslashes, and NUL bytes.
pub fn validate_relative_path(path: &[u8]) -> Result<(), TypedError> {
    if path.is_empty()
        || path.starts_with(b"/")
        || path.starts_with(b"\\")
        || path.contains(&0)
        || path.contains(&b'\\')
    {
        return Err(TypedError::new(ErrorCode::ValidationFailed, ERR_PATH_TRAVERSAL));
    }
    if path.len() >= 2 && path[0].is_ascii_alphabetic() && path[1] == b':' {
        return Err(TypedError::new(ErrorCode::ValidationFailed, ERR_PATH_TRAVERSAL));
    }
    for comp in path.split(|&b| b == b'/') {
        validate_entry_component(comp)?;
    }
    Ok(())
}

/// Validate that a symlink target does not escape the container root given the
/// symlink's nesting depth (`parent_depth` = number of directory components above it).
pub fn validate_symlink_target(target: &[u8], parent_depth: usize) -> Result<(), TypedError> {
    if target.is_empty()
        || target.starts_with(b"/")
        || target.starts_with(b"\\")
        || target.contains(&0)
        || target.contains(&b'\\')
    {
        return Err(TypedError::new(ErrorCode::ValidationFailed, ERR_PATH_TRAVERSAL));
    }
    let mut depth = parent_depth as isize;
    for comp in target.split(|&b| b == b'/') {
        match comp {
            b"" | b"." => {}
            b".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(TypedError::new(
                        ErrorCode::ValidationFailed,
                        ERR_PATH_TRAVERSAL,
                    ));
                }
            }
            _ => {
                depth += 1;
            }
        }
    }
    Ok(())
}
