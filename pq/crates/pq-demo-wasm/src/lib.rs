//! Browser WASM bindings for the offline Aztec PQ demo (`wasm-bindgen` + `wasm-bindgen-rayon`).
//!
//! Exports worker initialization (`initThreadPool`, `initThreads`), diagnostics (`lastPanic`, `ping`),
//! and raw Ring-0 `StatementV3` verification (`verifyPqTx`). Scenario prove exports will be added
//! in Phases 2 and 4.

use std::sync::{Mutex, Once};

use wasm_bindgen::prelude::*;

pub use wasm_bindgen_rayon::init_thread_pool;

static LAST_PANIC: Mutex<String> = Mutex::new(String::new());

fn hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            if let Ok(mut g) = LAST_PANIC.lock() {
                *g = format!("{info}");
            }
        }));
    });
}

fn jerr(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

/// The last panic's message (a panic traps the module: report it after the trap).
#[wasm_bindgen(js_name = lastPanic)]
pub fn last_panic() -> String {
    LAST_PANIC.lock().map(|g| g.clone()).unwrap_or_default()
}

/// Fix the prover pool size and start it. Call once, after `initThreadPool(n)` (n > 1).
#[wasm_bindgen(js_name = initThreads)]
pub fn init_threads(n: usize) -> Result<usize, JsError> {
    hook();
    pq_demo_core::init_threads(n).map_err(jerr)
}

/// Lightweight health check.
#[wasm_bindgen]
pub fn ping() -> String {
    hook();
    "pong".to_string()
}

/// Verify raw `(statement_bytes, proof_bytes)` against the fixed Ring-0 `KERNEL_VK`
/// via `node_verifier::Registry::verify_tx` (`ClassPolicy::Zk` when `zk == true`,
/// `ClassPolicy::AnyProof` when `zk == false`).
///
/// Returns the lowercase hex-encoded verified statement digest.
#[wasm_bindgen(js_name = verifyPqTx)]
pub fn verify_pq_tx(statement_bytes: &[u8], proof_bytes: &[u8], zk: bool) -> Result<String, JsError> {
    hook();
    pq_demo_core::verify_raw_tx(statement_bytes, proof_bytes, zk).map_err(jerr)
}
