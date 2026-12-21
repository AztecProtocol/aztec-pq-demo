//! Shared Ring-0 harness and scenario builders for the offline Aztec PQ demo.
//!
//! Compiles cleanly for both native `x86_64` and `wasm32-unknown-unknown`.

pub mod common;
pub mod eth_sig;
pub mod harness;
pub mod token;
pub mod zkpassport;

pub use isa::Program;
pub use harness::{
    ProofMetrics, hex_encode, init_threads, prove_and_verify_prepared, prove_and_verify_with_program, verify_raw_tx,
};
