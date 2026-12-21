//! Reusable Ring-0 proving, verification, tamper-rejection, and thread-pool helpers
//! shared by native tests and the browser WASM module.

use std::sync::OnceLock;

use isa::{Program, Prover};
use node_verifier::v3::{G_LOG_NR, G_LOG_RV, G_NH_NR, G_NH_RV, G_NULL_NR, G_NULL_RV, Item};
use node_verifier::{ClassPolicy, Registry};
use serde::{Deserialize, Serialize};
use verifier::Proof;

/// Lowercase hexadecimal encoding of raw bytes (no `0x` prefix).
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Metrics and raw artifacts produced by proving and independently verifying a Ring-0 transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofMetrics {
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub cycles: usize,
    pub mem_used: usize,
    pub log_memory: usize,
    pub stack_log: usize,
    pub keccak_rows: u64,
    pub alu_rows: u64,
    pub mulmod_rows: u64,
    pub zk: bool,
    pub vk_id_hex: String,
    pub verified: bool,
    pub tampered_rejected: bool,
    #[serde(default)]
    pub digest_hex: String,
    pub nullifiers: Vec<String>,
    pub note_hashes: Vec<String>,
    pub logs_count: usize,
    pub statement_bytes: Vec<u8>,
    pub proof_raw_bytes: Vec<u8>,
}

struct CachedRegistry {
    registry: Registry,
    vk_id: [u8; 32],
}

fn build_registry(zk: bool) -> Result<CachedRegistry, String> {
    // `new_allowing_bake_env()` avoids `std::env::vars_os`, which panics on `wasm32-unknown-unknown`.
    let registry = Registry::new_allowing_bake_env().allowing_v3();
    let (registry, policy) = if zk {
        (registry, ClassPolicy::Zk)
    } else {
        (registry.allowing_any_proof(), ClassPolicy::AnyProof)
    };
    let vk_id = registry.insert(ring_kernel::build_kernel_program(), policy)?;
    Ok(CachedRegistry { registry, vk_id })
}

fn cached_registry(zk: bool) -> Result<&'static CachedRegistry, String> {
    static ZK_REG: OnceLock<Result<CachedRegistry, String>> = OnceLock::new();
    static ANY_REG: OnceLock<Result<CachedRegistry, String>> = OnceLock::new();
    let cell = if zk { &ZK_REG } else { &ANY_REG };
    match cell.get_or_init(|| build_registry(zk)) {
        Ok(reg) => Ok(reg),
        Err(err) => Err(err.clone()),
    }
}

/// Fix the prover thread pool size (`0` keeps the default) and start it.
/// Mirrors `zkvm_js_core::init_threads`; may only be configured once per process/worker.
pub fn init_threads(n: usize) -> Result<usize, String> {
    std::panic::catch_unwind(|| {
        experimental_lean_vm_core::ExperimentalProver::set_num_threads(n);
        experimental_lean_vm_core::ExperimentalProver::init();
    })
    .map_err(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| "thread pool init panicked".into())
    })?;
    Ok(parallel::num_threads())
}

fn extract_statement_effects(statement: &node_verifier::v3::TxPublicInputs) -> (Vec<String>, Vec<String>, usize) {
    let mut note_hashes = Vec::new();
    for g in [G_NH_NR, G_NH_RV] {
        if let Some(items) = statement.groups.get(g) {
            for item in items {
                if let Item::Value(v) = item {
                    note_hashes.push(hex_encode(v));
                }
            }
        }
    }

    let mut nullifiers = Vec::new();
    for g in [G_NULL_NR, G_NULL_RV] {
        if let Some(items) = statement.groups.get(g) {
            for item in items {
                if let Item::Value(v) = item {
                    nullifiers.push(hex_encode(v));
                }
            }
        }
    }

    let mut logs_count = 0usize;
    for g in [G_LOG_NR, G_LOG_RV] {
        if let Some(items) = statement.groups.get(g) {
            logs_count += items.iter().filter(|it| matches!(it, Item::Log(_))).count();
        }
    }

    (note_hashes, nullifiers, logs_count)
}

fn prove_and_verify_inner<E: std::fmt::Debug, F: FnMut(&str)>(
    prep: &ring_kernel::PreparedTransfer,
    log_inv_rate: usize,
    zk: bool,
    skip_tamper_checks: bool,
    mut on_stage: F,
    prove_once: impl FnOnce(usize) -> Result<(Proof, isa::Stats), E>,
) -> Result<ProofMetrics, String> {
    let cached = cached_registry(zk)?;

    on_stage("prove");
    let t_prove = web_time::Instant::now();
    let (proof, stats) = prove_once(log_inv_rate).map_err(|e| format!("prove failed: {e:?}"))?;
    let prove_ms = (t_prove.elapsed().as_secs_f64() * 1e4).round() / 10.0;
    on_stage("prove_done");

    let t_verify = web_time::Instant::now();
    let summary = if zk {
        ring_kernel::verify_private_transfer(prep, &proof)
    } else {
        ring_kernel::verify_private_transfer_any(prep, &proof)
    }
    .map_err(|e| format!("ring_kernel verify failed: {e}"))?;

    let proof_raw_bytes = proof.to_bytes();
    let verified_digest = cached
        .registry
        .verify_tx(&cached.vk_id, &prep.statement_bytes, &proof_raw_bytes)
        .map_err(|e| format!("node_verifier verify_tx failed: {e}"))?;
    if verified_digest != prep.digest {
        return Err("node_verifier::Registry::verify_tx digest mismatch".into());
    }
    let verify_ms = (t_verify.elapsed().as_secs_f64() * 1e4).round() / 10.0;

    let mut tampered_rejected = false;
    if !skip_tamper_checks {
        // Negative tamper check 1: flip 1 byte in statement bytes.
        let mut bad_stmt = prep.statement_bytes.clone();
        let last_stmt = bad_stmt
            .last_mut()
            .ok_or_else(|| "statement bytes unexpectedly empty".to_string())?;
        *last_stmt ^= 1;
        if cached
            .registry
            .verify_tx(&cached.vk_id, &bad_stmt, &proof_raw_bytes)
            .is_ok()
        {
            return Err("tampered statement was unexpectedly accepted".into());
        }

        // Negative tamper check 2: flip 1 byte in proof bytes.
        let mut bad_proof = proof_raw_bytes.clone();
        let last_proof = bad_proof
            .last_mut()
            .ok_or_else(|| "proof bytes unexpectedly empty".to_string())?;
        *last_proof ^= 1;
        if cached
            .registry
            .verify_tx(&cached.vk_id, &prep.statement_bytes, &bad_proof)
            .is_ok()
        {
            return Err("tampered proof was unexpectedly accepted".into());
        }
        tampered_rejected = true;
    }

    let rows = &summary.table_rows;
    let keccak_rows = rows[verifier::layout::OP_KECCAK];
    let mulmod_rows = rows[verifier::layout::OP_MULMOD];
    let alu_rows: u64 = rows[verifier::layout::RING_BASE + verifier::layout::N_RING..]
        [..verifier::layout::N_ALU]
        .iter()
        .sum();
    let (note_hashes, nullifiers, logs_count) = extract_statement_effects(&prep.statement);

    Ok(ProofMetrics {
        prove_ms,
        verify_ms,
        proof_bytes: proof_raw_bytes.len(),
        cycles: stats.cycles,
        mem_used: stats.memory_used,
        log_memory: summary.log_memory,
        stack_log: summary.stack_log,
        keccak_rows,
        alu_rows,
        mulmod_rows,
        zk,
        vk_id_hex: hex_encode(&cached.vk_id),
        verified: true,
        tampered_rejected,
        digest_hex: hex_encode(&verified_digest),
        nullifiers,
        note_hashes,
        logs_count,
        statement_bytes: prep.statement_bytes.clone(),
        proof_raw_bytes,
    })
}

/// Pre-initialize the cached `node_verifier::Registry` and `KERNEL_VK` for `zk`.
pub fn warm_registry(zk: bool) -> Result<String, String> {
    let cached = cached_registry(zk)?;
    Ok(hex_encode(&cached.vk_id))
}

/// Prove and verify a prepared canonical 4-contract Ring-0 private transfer under `KERNEL_VK`.
///
/// Enforces:
/// - `ZkPolicy::RequireZk` / `ClassPolicy::Zk` when `zk == true`, or `AnyProof` when `zk == false`.
/// - Verification by BOTH `ring_kernel::verify_private_transfer(_any)` AND `node_verifier::Registry::verify_tx`.
/// - Statement digest equality against `prep.digest`.
/// - Rejection of 1-byte tampered statement AND 1-byte tampered proof.
pub fn prove_and_verify_prepared(
    prep: &ring_kernel::PreparedTransfer,
    log_inv_rate: usize,
    zk: bool,
) -> Result<ProofMetrics, String> {
    prove_and_verify_inner(prep, log_inv_rate, zk, false, |_| {}, |rate| {
        if zk {
            ring_kernel::prove_private_transfer(prep, rate)
        } else {
            ring_kernel::prove_private_transfer_plain(prep, rate)
        }
    })
}

/// Prove and verify a prepared Ring-0 transaction using a custom Ring-1 [`Program`]
/// (built with `ring_kernel::kernel::kernel_program_for_units`) under the fixed `KERNEL_VK`.
pub fn prove_and_verify_with_program(
    prog: &Program,
    prep: &ring_kernel::PreparedTransfer,
    log_inv_rate: usize,
    zk: bool,
) -> Result<ProofMetrics, String> {
    prove_and_verify_with_program_progress(prog, prep, log_inv_rate, zk, false, |_| {})
}

/// Like [`prove_and_verify_with_program`], with an optional stage callback (`"prove"`, `"verify"`)
/// and control over running the two extra tamper-rejection re-verifications.
pub fn prove_and_verify_with_program_progress<F: FnMut(&str)>(
    prog: &Program,
    prep: &ring_kernel::PreparedTransfer,
    log_inv_rate: usize,
    zk: bool,
    skip_tamper_checks: bool,
    on_stage: F,
) -> Result<ProofMetrics, String> {
    prove_and_verify_inner(prep, log_inv_rate, zk, skip_tamper_checks, on_stage, |rate| {
        if zk {
            ring_kernel::prove_with_program(prog, prep, rate)
        } else {
            ring_kernel::prove_with_program_plain(prog, prep, rate)
        }
    })
}

/// Verify raw `(statement_bytes, proof_bytes)` against the fixed Ring-0 `KERNEL_VK` via
/// `node_verifier::Registry::verify_tx`.
///
/// Returns the lowercase hex-encoded verified statement digest on success.
pub fn verify_raw_tx(statement_bytes: &[u8], proof_bytes: &[u8], zk: bool) -> Result<String, String> {
    let cached = cached_registry(zk)?;
    let digest = cached
        .registry
        .verify_tx(&cached.vk_id, statement_bytes, proof_bytes)
        .map_err(|e| e.to_string())?;
    Ok(hex_encode(&digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_transfer_zk_and_non_zk_roundtrip_and_tamper() {
        let prep = ring_kernel::build_transfer_witness(&ring_kernel::sample_transfer_input());
        let expected_digest = hex_encode(&prep.digest);

        for zk in [true, false] {
            let m = prove_and_verify_prepared(&prep, 1, zk)
                .unwrap_or_else(|e| panic!("prove_and_verify_prepared(zk={zk}) failed: {e}"));
            assert!(m.verified);
            assert!(m.tampered_rejected);
            assert_eq!(m.zk, zk);
            assert_eq!(m.mulmod_rows, 0, "expected zero MULMOD rows for Ring-0 transfer");
            assert_eq!(m.proof_bytes, m.proof_raw_bytes.len());
            assert!(m.cycles > 0);
            assert!(m.keccak_rows > 0);
            assert!(!m.nullifiers.is_empty());
            assert!(!m.note_hashes.is_empty());
            assert!(m.logs_count > 0);
            assert_eq!(m.vk_id_hex.len(), 64);

            // Standalone raw verification matches the expected statement digest.
            let got_digest = verify_raw_tx(&m.statement_bytes, &m.proof_raw_bytes, zk)
                .unwrap_or_else(|e| panic!("verify_raw_tx(zk={zk}) failed: {e}"));
            assert_eq!(got_digest, expected_digest);

            // Cross-policy sanity: non-ZK proof must be rejected under `zk = true`.
            if !zk {
                assert!(
                    verify_raw_tx(&m.statement_bytes, &m.proof_raw_bytes, true).is_err(),
                    "non-ZK proof must be rejected by ClassPolicy::Zk"
                );
            }

            // Flip 1 byte in statement and 1 byte in proof against verify_raw_tx directly.
            let mut bad_stmt = m.statement_bytes.clone();
            *bad_stmt.last_mut().expect("non-empty statement") ^= 1;
            assert!(verify_raw_tx(&bad_stmt, &m.proof_raw_bytes, zk).is_err());

            let mut bad_proof = m.proof_raw_bytes.clone();
            *bad_proof.last_mut().expect("non-empty proof") ^= 1;
            assert!(verify_raw_tx(&m.statement_bytes, &bad_proof, zk).is_err());

            eprintln!(
                "sample_transfer zk={zk}: prove_ms={:.1} verify_ms={:.1} proof_bytes={} cycles={} mem_used={} log_memory={} stack_log={} keccak_rows={} alu_rows={} mulmod_rows={} nullifiers={} note_hashes={} logs={} vk_id={}",
                m.prove_ms,
                m.verify_ms,
                m.proof_bytes,
                m.cycles,
                m.mem_used,
                m.log_memory,
                m.stack_log,
                m.keccak_rows,
                m.alu_rows,
                m.mulmod_rows,
                m.nullifiers.len(),
                m.note_hashes.len(),
                m.logs_count,
                &m.vk_id_hex[..16],
            );
        }
    }
}
