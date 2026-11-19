//! GGBP-1 v3 aggregate-threshold balance proofs (experimental).
//!
//! `core` is the vendored reference implementation; `wallet` binds it to this wallet's outputs.

pub mod core;
pub mod wallet;

pub use wallet::{ggbp1_verify_response, WasmGgbp1Request};
