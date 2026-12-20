#![forbid(unsafe_code)]

pub mod bounds;
pub mod demangle;
pub mod flirt;
pub mod macho_cleanroom;
pub mod mech_check;
pub mod semantics;
pub mod slice;
pub mod t0;
pub mod t1;
pub mod worker;

#[cfg(test)]
mod tests;
