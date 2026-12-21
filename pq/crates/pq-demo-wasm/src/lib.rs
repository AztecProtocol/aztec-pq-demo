//! Browser WASM bindings for the offline Aztec PQ demo (`wasm-bindgen` + `wasm-bindgen-rayon`).
//!
//! Exports worker initialization (`initThreadPool`, `initThreads`), diagnostics (`lastPanic`,
//! `ping`, `wasmMemoryBytes`, `defaultVectorsJson`), scenario provers (`proveTokenTransfer`,
//! `proveEthSigClaim`, `proveZkPassportClaim`), and standalone Ring-0 verification (`verifyPqTx`).

use std::sync::{Mutex, Once, OnceLock};

use js_sys::{Array, Object, Reflect, Uint8Array};
use pq_demo_core::ProofMetrics;
use pq_demo_core::eth_sig::{EthSigClaimParams, parse_hex_fixed, parse_hex_vec};
use pq_demo_core::token::TokenTransferParams;
use pq_demo_core::zkpassport::ZkPassportClaimInput;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

pub use wasm_bindgen_rayon::init_thread_pool;

const DEFAULT_VECTORS_JSON: &str = include_str!("../../../../fixtures/crypto-vectors/vectors.json");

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

fn set_prop(obj: &Object, key: &str, val: JsValue) {
    Reflect::set(obj, &JsValue::from_str(key), &val).expect("set property on plain JS object");
}

fn string_vec_to_js(items: &[String]) -> JsValue {
    let arr = Array::new();
    for s in items {
        arr.push(&JsValue::from_str(s));
    }
    arr.into()
}

fn json_to_js(val: &Value) -> Result<JsValue, JsError> {
    let s = serde_json::to_string(val).map_err(jerr)?;
    js_sys::JSON::parse(&s).map_err(|e| JsError::new(&format!("JSON.parse failed: {e:?}")))
}

fn wasm_memory_bytes_f64() -> f64 {
    let mem = wasm_bindgen::memory();
    if let Ok(buffer) = Reflect::get(&mem, &JsValue::from_str("buffer"))
        && let Ok(len) = Reflect::get(&buffer, &JsValue::from_str("byteLength"))
        && let Some(n) = len.as_f64()
    {
        return n;
    }
    #[cfg(target_arch = "wasm32")]
    {
        (core::arch::wasm32::memory_size(0) as f64) * 65536.0
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

fn enforce_zk_policy_rejection(metrics: &ProofMetrics, zk: bool) -> Result<bool, JsError> {
    if !zk {
        if pq_demo_core::verify_raw_tx(&metrics.statement_bytes, &metrics.proof_raw_bytes, true).is_ok() {
            return Err(jerr(
                "non-ZK proof was unexpectedly accepted under ClassPolicy::Zk",
            ));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn build_prove_result(metrics: &ProofMetrics, summary: Value, non_zk_rejected_by_zk: bool) -> Result<JsValue, JsError> {
    let peak_wasm_bytes = wasm_memory_bytes_f64();
    let obj = Object::new();

    set_prop(&obj, "proveMs", JsValue::from_f64(metrics.prove_ms));
    set_prop(&obj, "verifyMs", JsValue::from_f64(metrics.verify_ms));
    set_prop(&obj, "proofBytesLen", JsValue::from_f64(metrics.proof_bytes as f64));
    set_prop(&obj, "peakWasmBytes", JsValue::from_f64(peak_wasm_bytes));
    set_prop(&obj, "cycles", JsValue::from_f64(metrics.cycles as f64));
    set_prop(&obj, "memUsed", JsValue::from_f64(metrics.mem_used as f64));
    set_prop(&obj, "logMemory", JsValue::from_f64(metrics.log_memory as f64));
    set_prop(&obj, "stackLog", JsValue::from_f64(metrics.stack_log as f64));
    set_prop(&obj, "keccakRows", JsValue::from_f64(metrics.keccak_rows as f64));
    set_prop(&obj, "aluRows", JsValue::from_f64(metrics.alu_rows as f64));
    set_prop(&obj, "mulmodRows", JsValue::from_f64(metrics.mulmod_rows as f64));
    set_prop(&obj, "nullifiers", string_vec_to_js(&metrics.nullifiers));
    set_prop(&obj, "noteHashes", string_vec_to_js(&metrics.note_hashes));
    set_prop(&obj, "logsCount", JsValue::from_f64(metrics.logs_count as f64));
    set_prop(&obj, "vkId", JsValue::from_str(&metrics.vk_id_hex));
    set_prop(&obj, "zk", JsValue::from_bool(metrics.zk));
    set_prop(&obj, "verified", JsValue::from_bool(metrics.verified));
    set_prop(
        &obj,
        "tamperedRejected",
        JsValue::from_bool(metrics.tampered_rejected),
    );
    set_prop(
        &obj,
        "nonZkRejectedByZkPolicy",
        JsValue::from_bool(non_zk_rejected_by_zk),
    );
    set_prop(
        &obj,
        "digestHex",
        JsValue::from_str(&metrics.digest_hex),
    );
    set_prop(
        &obj,
        "statementBytes",
        Uint8Array::from(metrics.statement_bytes.as_slice()).into(),
    );
    set_prop(
        &obj,
        "proofBytes",
        Uint8Array::from(metrics.proof_raw_bytes.as_slice()).into(),
    );
    set_prop(&obj, "summary", json_to_js(&summary)?);

    Ok(obj.into())
}

fn parse_json_object_or_default(params_json: &str) -> Result<Option<Value>, JsError> {
    let trimmed = params_json.trim();
    if trimmed.is_empty() || trimmed == "{}" || trimmed == "null" {
        return Ok(None);
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| jerr(format!("invalid params JSON: {e}")))?;
    if !val.is_object() {
        return Err(jerr("params JSON must be an object"));
    }
    Ok(Some(val))
}

fn parse_token_params(params_json: &str) -> Result<TokenTransferParams, JsError> {
    let mut params = TokenTransferParams::default();
    if let Some(Value::Object(map)) = parse_json_object_or_default(params_json)? {
        if let Some(v) = map.get("initial_balance").or_else(|| map.get("initialBalance")) {
            params.initial_balance = v
                .as_u64()
                .ok_or_else(|| jerr("token initial_balance must be a u64"))?;
        }
        if let Some(v) = map.get("amount") {
            params.amount = v.as_u64().ok_or_else(|| jerr("token amount must be a u64"))?;
        }
        if let Some(v) = map.get("recipient_seed").or_else(|| map.get("recipientSeed")) {
            params.recipient_seed = v
                .as_u64()
                .ok_or_else(|| jerr("token recipient_seed must be a u64"))?;
        }
    }
    Ok(params)
}

fn parse_eth_sig_params(params_json: &str) -> Result<EthSigClaimParams, JsError> {
    let mut params = EthSigClaimParams::default();
    let Some(val) = parse_json_object_or_default(params_json)? else {
        return Ok(params);
    };

    // Fast path: raw serialized `EthSigClaimParams` (byte arrays).
    if let Ok(raw) = serde_json::from_value::<EthSigClaimParams>(val.clone()) {
        return Ok(raw);
    }

    // Flexible browser/UI path: hex strings + optional UTF-8 `message`.
    let map = val
        .as_object()
        .ok_or_else(|| jerr("eth_sig params JSON must be an object"))?;

    let opt_str = |keys: &[&str]| -> Option<&str> {
        keys.iter().find_map(|k| map.get(*k).and_then(|v| v.as_str()))
    };

    if let Some(s) = opt_str(&["pub_x_hex", "pubXHex", "pub_x", "pubX"]) {
        params.pub_x = parse_hex_fixed::<32>(s).map_err(jerr)?;
    }
    if let Some(s) = opt_str(&["pub_y_hex", "pubYHex", "pub_y", "pubY"]) {
        params.pub_y = parse_hex_fixed::<32>(s).map_err(jerr)?;
    }
    if let Some(s) = opt_str(&["sig_r_hex", "sigRHex", "sig_r", "sigR"]) {
        params.sig_r = parse_hex_fixed::<32>(s).map_err(jerr)?;
    }
    if let Some(s) = opt_str(&["sig_s_hex", "sigSHex", "sig_s", "sigS"]) {
        params.sig_s = parse_hex_fixed::<32>(s).map_err(jerr)?;
    }
    if let Some(s) = opt_str(&["sig_rs_hex", "sigRsHex", "signature", "sig"]) {
        let rs = parse_hex_vec(s).map_err(jerr)?;
        if rs.len() < 64 {
            return Err(jerr(format!("expected >=64-byte signature, got {} bytes", rs.len())));
        }
        params.sig_r.copy_from_slice(&rs[..32]);
        params.sig_s.copy_from_slice(&rs[32..64]);
    }
    if let Some(s) = opt_str(&[
        "expected_eth_address_hex",
        "eth_address_hex",
        "ethAddressHex",
        "eth_address",
        "ethAddress",
    ]) {
        params.expected_eth_address = parse_hex_fixed::<20>(s).map_err(jerr)?;
    }
    if let Some(s) = opt_str(&["message_hex", "messageHex"]) {
        params.message = parse_hex_vec(s).map_err(jerr)?;
    } else if let Some(s) = opt_str(&["message"]) {
        params.message = s.as_bytes().to_vec();
    }
    if let Some(v) = map.get("nonce") {
        params.nonce = v.as_u64().ok_or_else(|| jerr("eth_sig nonce must be a u64"))?;
    }
    if let Some(v) = map
        .get("flip_sphincs_sig_bit")
        .or_else(|| map.get("flipSphincsSigBit"))
    {
        params.flip_sphincs_sig_bit = v
            .as_bool()
            .ok_or_else(|| jerr("eth_sig flip_sphincs_sig_bit must be a bool"))?;
    }

    Ok(params)
}

fn parse_zkpassport_params(params_json: &str) -> Result<ZkPassportClaimInput, JsError> {
    let mut params = ZkPassportClaimInput::from_vectors_json_valid(DEFAULT_VECTORS_JSON).map_err(jerr)?;
    let Some(val) = parse_json_object_or_default(params_json)? else {
        return Ok(params);
    };

    // Fast path: full serialized `ZkPassportClaimInput`.
    if let Ok(raw) = serde_json::from_value::<ZkPassportClaimInput>(val.clone()) {
        return Ok(raw);
    }

    // Flexible partial override path (e.g. custom anchor_timestamp, tx_nonce, hex fields, variant).
    let map = val
        .as_object()
        .ok_or_else(|| jerr("zkpassport params JSON must be an object"))?;

    if let Some(variant) = map.get("variant").and_then(|v| v.as_str()) {
        let variants = ZkPassportClaimInput::variants_from_vectors_json(DEFAULT_VECTORS_JSON).map_err(jerr)?;
        params = match variant {
            "valid" => variants.valid,
            "underage" => variants.underage,
            "expired" => variants.expired,
            "tampered_dg1" | "tamperedDg1" => variants.tampered_dg1,
            "tampered_rsa_sig" | "tamperedRsaSig" => variants.tampered_rsa_sig,
            "bad_merkle_sibling" | "badMerkleSibling" => variants.bad_merkle_sibling,
            "bad_econtent_slice" | "badEcontentSlice" => variants.bad_econtent_slice,
            "bad_sphincs_sig" | "badSphincsSig" => variants.bad_sphincs_sig,
            other => return Err(jerr(format!("unknown zkpassport variant: {other}"))),
        };
    }

    if let Some(s) = map.get("dg1_hex").or_else(|| map.get("dg1Hex")).and_then(|v| v.as_str()) {
        params.dg1 = parse_hex_vec(s).map_err(jerr)?;
    }
    if let Some(s) = map
        .get("econtent_hex")
        .or_else(|| map.get("econtentHex"))
        .and_then(|v| v.as_str())
    {
        params.econtent = parse_hex_vec(s).map_err(jerr)?;
    }
    if let Some(s) = map
        .get("signed_attrs_hex")
        .or_else(|| map.get("signedAttrsHex"))
        .and_then(|v| v.as_str())
    {
        params.signed_attrs = parse_hex_vec(s).map_err(jerr)?;
    }
    if let Some(s) = map
        .get("rsa_n_hex")
        .or_else(|| map.get("rsaNHex"))
        .and_then(|v| v.as_str())
    {
        params.rsa_n_be = parse_hex_vec(s).map_err(jerr)?;
    }
    if let Some(s) = map
        .get("rsa_sig_hex")
        .or_else(|| map.get("rsaSigHex"))
        .and_then(|v| v.as_str())
    {
        params.rsa_sig_be = parse_hex_vec(s).map_err(jerr)?;
    }
    if let Some(v) = map
        .get("reference_date_yyyymmdd")
        .or_else(|| map.get("referenceDateYyyymmdd"))
    {
        params.reference_date_yyyymmdd = v
            .as_u64()
            .ok_or_else(|| jerr("zkpassport reference_date_yyyymmdd must be a u64"))?;
    }
    if let Some(v) = map.get("anchor_timestamp").or_else(|| map.get("anchorTimestamp")) {
        params.anchor_timestamp = v
            .as_u64()
            .ok_or_else(|| jerr("zkpassport anchor_timestamp must be a u64"))?;
    }
    if let Some(v) = map.get("min_age").or_else(|| map.get("minAge")) {
        params.min_age = v
            .as_u64()
            .ok_or_else(|| jerr("zkpassport min_age must be a u64"))?;
    }
    if let Some(v) = map.get("service_domain").or_else(|| map.get("serviceDomain")) {
        params.service_domain = v
            .as_str()
            .ok_or_else(|| jerr("zkpassport service_domain must be a string"))?
            .to_string();
    }
    if let Some(v) = map.get("service_scope").or_else(|| map.get("serviceScope")) {
        params.service_scope = v
            .as_str()
            .ok_or_else(|| jerr("zkpassport service_scope must be a string"))?
            .to_string();
    }
    if let Some(v) = map.get("tx_nonce").or_else(|| map.get("txNonce")) {
        params.tx_nonce = v
            .as_u64()
            .ok_or_else(|| jerr("zkpassport tx_nonce must be a u64"))?;
    }
    if let Some(v) = map
        .get("csca_leaf_index")
        .or_else(|| map.get("cscaLeafIndex"))
    {
        params.csca_leaf_index = v
            .as_u64()
            .ok_or_else(|| jerr("zkpassport csca_leaf_index must be a u64"))?;
    }
    if let Some(v) = map
        .get("flip_sphincs_sig_bit")
        .or_else(|| map.get("flipSphincsSigBit"))
    {
        params.flip_sphincs_sig_bit = v
            .as_bool()
            .ok_or_else(|| jerr("zkpassport flip_sphincs_sig_bit must be a bool"))?;
    }

    Ok(params)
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

/// Return the live WASM linear memory size in bytes.
#[wasm_bindgen(js_name = wasmMemoryBytes)]
pub fn wasm_memory_bytes() -> u32 {
    wasm_memory_bytes_f64().min(u32::MAX as f64) as u32
}

/// Return the embedded shared `fixtures/crypto-vectors/vectors.json` defaults.
#[wasm_bindgen(js_name = defaultVectorsJson)]
pub fn default_vectors_json() -> String {
    DEFAULT_VECTORS_JSON.to_string()
}

fn notify_stage(cb: &Option<js_sys::Function>, stage: &str) {
    if let Some(f) = cb {
        let _ = f.call1(&JsValue::NULL, &JsValue::from_str(stage));
    }
}

static DEFAULT_TOKEN_TX: OnceLock<Result<pq_demo_core::token::PreparedTokenTx, String>> =
    OnceLock::new();
static DEFAULT_ETH_SIG_TX: OnceLock<
    Result<
        (
            pq_demo_core::Program,
            ring_kernel::PreparedTransfer,
            pq_demo_core::eth_sig::EthSigClaimMeta,
        ),
        String,
    >,
> = OnceLock::new();
static DEFAULT_ZKPASSPORT_TX: OnceLock<
    Result<(pq_demo_core::zkpassport::ZkPassportClaimInput, ring_kernel::PreparedTransfer), String>,
> = OnceLock::new();

fn default_token_tx() -> Result<&'static pq_demo_core::token::PreparedTokenTx, String> {
    match DEFAULT_TOKEN_TX.get_or_init(|| {
        let params = TokenTransferParams {
            amount: 250,
            recipient_seed: 1,
            ..TokenTransferParams::default()
        };
        pq_demo_core::token::prepare_token_transfer_with_fault(
            &params,
            pq_demo_core::token::TokenFault::None,
        )
    }) {
        Ok(tx) => Ok(tx),
        Err(err) => Err(err.clone()),
    }
}

fn default_eth_sig_tx() -> Result<
    &'static (
        pq_demo_core::Program,
        ring_kernel::PreparedTransfer,
        pq_demo_core::eth_sig::EthSigClaimMeta,
    ),
    String,
> {
    match DEFAULT_ETH_SIG_TX.get_or_init(|| {
        let params = EthSigClaimParams::default();
        pq_demo_core::eth_sig::build_eth_sig_claim_tx(&params)
    }) {
        Ok(tx) => Ok(tx),
        Err(err) => Err(err.clone()),
    }
}

fn default_zkpassport_tx() -> Result<
    &'static (pq_demo_core::zkpassport::ZkPassportClaimInput, ring_kernel::PreparedTransfer),
    String,
> {
    match DEFAULT_ZKPASSPORT_TX.get_or_init(|| {
        let params = ZkPassportClaimInput::from_vectors_json_valid(DEFAULT_VECTORS_JSON)?;
        let prep = pq_demo_core::zkpassport::build_zkpassport_witness(&params)?;
        Ok((params, prep))
    }) {
        Ok(tx) => Ok(tx),
        Err(err) => Err(err.clone()),
    }
}

fn is_default_json(params_json: &str) -> bool {
    let t = params_json.trim();
    t.is_empty() || t == "{}" || t == "null"
}

/// Pre-initialize the fixed Ring-0 `KERNEL_VK` registry, compile the Token Ring-1 contract,
/// and pre-build the default Token witness so clicking **Prove PQ** enters proving with zero delay.
#[wasm_bindgen(js_name = warmupProver)]
pub fn warmup_prover() -> Result<String, JsError> {
    hook();
    let vk = pq_demo_core::harness::warm_registry(true).map_err(jerr)?;
    let _ = pq_demo_core::token::token_program();
    let _ = default_token_tx().map_err(jerr)?;
    Ok(vk)
}

/// Lazily pre-compile and prepare the witness for a specific scenario (`"token"`, `"eth_sig"`, `"zkpassport"`).
#[wasm_bindgen(js_name = warmupScenario)]
pub fn warmup_scenario(scenario: &str) -> Result<(), JsError> {
    hook();
    match scenario {
        "token" => {
            let _ = default_token_tx().map_err(jerr)?;
        }
        "eth_sig" => {
            let _ = default_eth_sig_tx().map_err(jerr)?;
        }
        "zkpassport" => {
            let _ = pq_demo_core::zkpassport::zkpassport_program();
            let _ = default_zkpassport_tx().map_err(jerr)?;
        }
        other => return Err(jerr(format!("unknown scenario: {other}"))),
    }
    Ok(())
}

/// Prove & verify Scenario 1 (PQ Private Token Transfer) under the fixed Ring-0 `KERNEL_VK`.
#[wasm_bindgen(js_name = proveTokenTransfer)]
pub fn prove_token_transfer(
    params_json: &str,
    zk: bool,
    on_stage: Option<js_sys::Function>,
) -> Result<JsValue, JsError> {
    hook();
    let params = parse_token_params(params_json)?;
    let default_params = TokenTransferParams {
        amount: 250,
        recipient_seed: 1,
        ..TokenTransferParams::default()
    };
    let owned_tx;
    let tx = if params == default_params {
        default_token_tx().map_err(jerr)?
    } else {
        owned_tx = pq_demo_core::token::prepare_token_transfer_with_fault(
            &params,
            pq_demo_core::token::TokenFault::None,
        )
        .map_err(jerr)?;
        &owned_tx
    };
    let metrics = pq_demo_core::harness::prove_and_verify_with_program_progress(
        &tx.program,
        &tx.prepared,
        1,
        zk,
        true,
        |s| notify_stage(&on_stage, s),
    )
    .map_err(jerr)?;
    if metrics.mulmod_rows != 0 {
        return Err(jerr(format!(
            "expected OP_MULMOD == 0 for PQ token transfer, got {}",
            metrics.mulmod_rows
        )));
    }
    let non_zk_rejected = enforce_zk_policy_rejection(&metrics, zk)?;
    let summary = json!({
        "scenario": "token_transfer",
        "initialBalance": tx.initial_balance,
        "amount": tx.amount,
        "change": tx.change,
        "recipientSeed": params.recipient_seed,
        "recipientNoteHash": tx.recipient_note_hash,
        "changeNoteHash": tx.change_note_hash,
        "spendNullifier": tx.spend_nullifier,
        "senderPkHex": tx.sender_pk_hex,
        "digestHex": metrics.digest_hex,
    });
    build_prove_result(&metrics, summary, non_zk_rejected)
}

/// Prove & verify Scenario 2 (Ethereum EIP-191 + secp256k1 Signature Claim) under the fixed Ring-0 `KERNEL_VK`.
#[wasm_bindgen(js_name = proveEthSigClaim)]
pub fn prove_eth_sig_claim(
    params_json: &str,
    zk: bool,
    on_stage: Option<js_sys::Function>,
) -> Result<JsValue, JsError> {
    hook();
    let use_cached = is_default_json(params_json);
    let owned_tx;
    let params = parse_eth_sig_params(params_json)?;
    let (prog, prep, meta) = if use_cached {
        let cached = default_eth_sig_tx().map_err(jerr)?;
        (&cached.0, &cached.1, &cached.2)
    } else {
        owned_tx = pq_demo_core::eth_sig::build_eth_sig_claim_tx(&params).map_err(jerr)?;
        (&owned_tx.0, &owned_tx.1, &owned_tx.2)
    };
    let metrics = pq_demo_core::harness::prove_and_verify_with_program_progress(
        prog,
        prep,
        1,
        zk,
        true,
        |s| notify_stage(&on_stage, s),
    )
    .map_err(jerr)?;
    let non_zk_rejected = enforce_zk_policy_rejection(&metrics, zk)?;
    let summary = json!({
        "scenario": "eth_sig_claim",
        "ethAddress": meta.eth_address_hex,
        "eip191DigestHex": meta.eip191_digest_hex,
        "nullifierHex": meta.nullifier_hex,
        "noteHashHex": meta.note_hash_hex,
        "nonce": params.nonce,
        "messageLen": params.message.len(),
        "digestHex": metrics.digest_hex,
    });
    build_prove_result(&metrics, summary, non_zk_rejected)
}

/// Prove & verify Scenario 3 (ICAO-9303 ZKPassport RSA-2048 Claim) under the fixed Ring-0 `KERNEL_VK`.
#[wasm_bindgen(js_name = proveZkPassportClaim)]
pub fn prove_zkpassport_claim(
    params_json: &str,
    zk: bool,
    on_stage: Option<js_sys::Function>,
) -> Result<JsValue, JsError> {
    hook();
    let use_cached = is_default_json(params_json);
    let owned_params;
    let owned_prep;
    let (params, prep) = if use_cached {
        let cached = default_zkpassport_tx().map_err(jerr)?;
        (&cached.0, &cached.1)
    } else {
        owned_params = parse_zkpassport_params(params_json)?;
        owned_prep = pq_demo_core::zkpassport::build_zkpassport_witness(&owned_params).map_err(jerr)?;
        (&owned_params, &owned_prep)
    };
    let digest_hex = pq_demo_core::harness::hex_encode(&prep.digest);
    let metrics = pq_demo_core::harness::prove_and_verify_with_program_progress(
        pq_demo_core::zkpassport::zkpassport_program(),
        prep,
        1,
        zk,
        true,
        |s| notify_stage(&on_stage, s),
    )
    .map_err(jerr)?;
    let non_zk_rejected = enforce_zk_policy_rejection(&metrics, zk)?;
    let summary = json!({
        "scenario": "zkpassport_claim",
        "digestHex": digest_hex,
        "cscaRoot": pq_demo_core::harness::hex_encode(&params.csca_merkle_root),
        "cscaLeafIndex": params.csca_leaf_index,
        "referenceDateYyyymmdd": params.reference_date_yyyymmdd,
        "anchorTimestamp": params.anchor_timestamp,
        "minAge": params.min_age,
        "serviceDomain": params.service_domain,
        "serviceScope": params.service_scope,
        "policyIdHex": pq_demo_core::harness::hex_encode(&params.policy_id),
        "txNonce": params.tx_nonce,
        "dg1HashHex": pq_demo_core::harness::hex_encode(&pq_demo_core::zkpassport::sha256_host(&params.dg1)),
        "econtentHashHex": pq_demo_core::harness::hex_encode(&pq_demo_core::zkpassport::sha256_host(&params.econtent)),
        "signedAttrsHashHex": pq_demo_core::harness::hex_encode(&pq_demo_core::zkpassport::sha256_host(&params.signed_attrs)),
    });
    build_prove_result(&metrics, summary, non_zk_rejected)
}

/// Verify raw `(statement_bytes, proof_bytes)` against the fixed Ring-0 `KERNEL_VK`
/// via `node_verifier::Registry::verify_tx` (`ClassPolicy::Zk` when `zk == true`,
/// `ClassPolicy::AnyProof` when `zk == false`).
///
/// Returns `{ verified: true, digestHex: "...", zk: bool }` or throws `JsError`.
#[wasm_bindgen(js_name = verifyPqTx)]
pub fn verify_pq_tx(statement_bytes: &[u8], proof_bytes: &[u8], zk: bool) -> Result<JsValue, JsError> {
    hook();
    let digest_hex = pq_demo_core::verify_raw_tx(statement_bytes, proof_bytes, zk).map_err(jerr)?;
    let obj = Object::new();
    set_prop(&obj, "verified", JsValue::from_bool(true));
    set_prop(&obj, "digestHex", JsValue::from_str(&digest_hex));
    set_prop(&obj, "zk", JsValue::from_bool(zk));
    Ok(obj.into())
}
