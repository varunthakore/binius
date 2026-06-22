//! Pacmem memory-checking components built on top of Binius.
//!
//! This crate is intentionally a thin layer over the existing Binius multilinear-extension and
//! sumcheck implementations. Pacmem-specific memory arguments will live here while continuing to
//! use `binius_math` for MLEs and `binius_core` for interactive polynomial protocols.

pub mod fields;
pub mod gkr;
pub mod mle;
pub mod product_check;
pub mod read_write_mset;
pub mod sumcheck;

pub use fields::*;
