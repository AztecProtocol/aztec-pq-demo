//! Scenario 3: PQ Direct ICAO-9303 Passport Claim (`ZKPassportClaim`).
//!
//! Compiles and executes real Ring-1 `zkdsl` programs (`sha256.py` + `rsa2048.py` +
//! `zkpassport_claim.py`) alongside `mike_bench`'s `acct_signed` (verbatim `leansphincs.py`)
//! and `fpc_pay` (verbatim `integers.py` + `aes.py`) under the single fixed Ring-0 `KERNEL_VK`.
//!
//! Compiles cleanly for both native `x86_64` and `wasm32-unknown-unknown` (no `std::fs`).

use std::collections::HashMap;
use std::sync::LazyLock;

use isa::{PagedProgram, Program};
use leansphincs::{Profile, SigningKey};
use node_verifier::v3::{HEADER_FIELDS, Item, N_GROUPS};
use pq1::names;
use primitives::field::F128;
use ring_kernel::contracts::{compile_paged_contract, f128_cells_lit};
use ring_kernel::kernel::{PAGE_LOG, kernel_program_for_units};
use ring_kernel::mike_bench::dsl::{SEL_ACCT_SIGNED, SEL_FPC_PAY_FEE, mike_units};
use ring_kernel::replay::ReplayBuilder;
use ring_kernel::state::{Field, GENESIS_PROTOCOL, GENESIS_PUBLIC, StateWitness};
use ring_kernel::{
    ContractMetadata, EntryAbi, PreparedTransfer, TxEnvelope, build_tx_envelope_with_expiry,
    derive_protocol_nullifier, finish_prepared, fr_from_u64, fr_to_cells, keccak_cells_rust,
    keyed_hash, prepare_sparse_contracts_with_state,
};
use serde::{Deserialize, Serialize};
use verifier::proto::{H_FN, H_NOTE_HASH, HF_NOTE_HASH, HF_PUBLIC_DATA};

use crate::harness::{ProofMetrics, hex_encode, prove_and_verify_with_program};

pub const PY_SHA256: &str = include_str!("dsl/sha256.py");
pub const PY_RSA2048: &str = include_str!("dsl/rsa2048.py");
pub const PY_ZKPASSPORT_CLAIM: &str = include_str!("dsl/zkpassport_claim.py");

pub const SEL_ZKPASSPORT_CLAIM: [u8; 32] = {
    let mut s = [0u8; 32];
    s[0] = 0xD3;
    s
};

const DOM_ARGS: u64 = 1_936_159_329;
const DOM_ACCOUNT_SIGNED_MESSAGE: u64 = 1_836_278_625;
const DOM_ZKPASSPORT_NULL: u64 = 1_514_950_734;
const DOM_CRED_NOTE: u64 = 1_129_465_156;
const BALANCES_SLOT: u64 = 1;
const ZERO_FR: Field = [0u8; 32];

const ZKP_CHAIN_ID: u64 = 1;
const ZKP_VERSION: u64 = 1;
const ZKP_GAS_LIMITS: [u32; 2] = [12_500, 750_000];
const ZKP_MAX_FEES: [u128; 2] = [1_000_000_000_000, 5_000_000_000_000];
const ZKP_MAX_FEE: u128 =
    12_500u128 * 1_000_000_000_000u128 + 750_000u128 * 5_000_000_000_000u128;
const ZKP_FEE_NOTE_AMOUNT: u128 = 20_000_000_000_000_000_000;
/// 2026-12-20 12:00:00 UTC (matches `fixtures/crypto-vectors/vectors.json` `reference_date_yyyymmdd = 20261220`).
pub const ZKP_NOW: u64 = 1_797_768_000;
pub const ZKP_PINNED_MIN_AGE: u64 = 18;
pub const ZKP_PINNED_POLICY_ID: u64 = 1;
pub const ZKP_PINNED_SERVICE_DOMAIN: &str = "demo.aztec.network";
pub const ZKP_PINNED_SERVICE_SCOPE: &str = "age-18-credential";
const ZKP_DOM_LOG_TAG: &[u8] = b"aztec-pq-demo/zkpassport/log-tag/v1";
const ZKP_DOM_LOG_KEY: &[u8] = b"aztec-pq-demo/zkpassport/log-key/v1";
const ZKP_DOM_LOG_MAC: &[u8] = b"aztec-pq-demo/zkpassport/log-mac/v1";

/// Minimal prelude providing `u64_sub_b` (identical semantics to `mike_bench/dsl/integers.py`)
/// without coupling to `aztec-zkvm` filesystem paths.
pub const ZKP_INTEGERS_PRELUDE: &str = r#"
@inline
def u64_sub_b(a, b, br):
    d, c = alu_addc(a, b + 18446744073709551615, 1 + br)
    return d, 1 + c
"#;

/// Split a `zkdsl` module into `(constants, functions)` so all constants precede all `def`s.
pub fn split_zkdsl(src: &str) -> (&str, &str) {
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        if line.starts_with("def ") || line.starts_with("@inline") {
            return (&src[..offset], &src[offset..]);
        }
        offset += line.len();
    }
    (src, "")
}

/// Assemble multiple `zkdsl` modules with all top-level constants placed before all functions.
pub fn assemble_zkdsl(modules: &[&str]) -> String {
    let mut consts = String::new();
    let mut fns = String::new();
    for m in modules {
        let (c, f) = split_zkdsl(m);
        consts.push_str(c);
        consts.push('\n');
        fns.push_str(f);
        fns.push('\n');
    }
    format!("{consts}\n{fns}")
}

/// Full assembled `zkdsl` source for the `ZKPassportClaim` Ring-1 contract.
pub fn zkpassport_claim_src() -> String {
    assemble_zkdsl(&[ZKP_INTEGERS_PRELUDE, PY_SHA256, PY_RSA2048, PY_ZKPASSPORT_CLAIM])
}

/// Complete witness & public parameters for one ICAO-9303 `ZKPassportClaim` transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkPassportClaimInput {
    pub dg1: Vec<u8>,
    pub econtent: Vec<u8>,
    pub signed_attrs: Vec<u8>,
    pub econtent_dg1_hash_offset: usize,
    pub signed_attrs_econtent_hash_offset: usize,
    pub rsa_n_be: Vec<u8>,
    pub rsa_sig_be: Vec<u8>,
    pub csca_leaf_index: u64,
    pub csca_merkle_root: [u8; 32],
    pub csca_merkle_siblings: Vec<[u8; 32]>,
    pub reference_date_yyyymmdd: u64,
    pub anchor_timestamp: u64,
    pub min_age: u64,
    pub service_domain: String,
    pub service_scope: String,
    pub policy_id: [u8; 32],
    pub tx_nonce: u64,
    /// Negative-test hook: flip 1 bit in the `leanSPHINCS` account signature after signing.
    pub flip_sphincs_sig_bit: bool,
}

#[derive(Deserialize)]
struct VectorsFile {
    zkpassport_icao: ZkPassportVectorJson,
}

#[derive(Deserialize)]
struct ZkPassportVectorJson {
    reference_date_yyyymmdd: u64,
    min_age: u64,
    service_domain: String,
    service_scope: String,
    dsc_rsa_n_hex: String,
    csca_leaf_index: u64,
    csca_merkle_root_hex: String,
    csca_merkle_siblings_hex: Vec<String>,
    #[allow(dead_code)]
    domain_tag: String,
    valid: PassportEntryJson,
    negatives: PassportNegativesJson,
}

#[derive(Deserialize)]
struct PassportEntryJson {
    dg1_hex: String,
    econtent_hex: String,
    econtent_dg1_hash_offset: usize,
    signed_attrs_hex: String,
    signed_attrs_econtent_hash_offset: usize,
    rsa_signature_hex: String,
}

#[derive(Deserialize)]
struct PassportNegativesJson {
    underage: PassportEntryJson,
    expired: PassportEntryJson,
    tampered_dg1_hex: String,
    tampered_rsa_signature_hex: String,
    bad_merkle_sibling0_hex: String,
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| format!("invalid hex at {i}: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    hex_decode(s)?
        .try_into()
        .map_err(|_| "expected 32-byte hex string".to_string())
}

fn keccak_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = keccak256::Hasher::new();
    h.update(data);
    h.finalize()
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external deps, WASM-safe) used for host witness computation.
pub fn sha256_host(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64) * 8;
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Exact 2048-bit integer represented as 16 little-endian 128-bit limbs.
type U2048 = [u128; 16];

fn be256_to_u2048(bytes: &[u8]) -> Result<U2048, String> {
    if bytes.len() != 256 {
        return Err(format!("expected 256-byte big-endian RSA value, got {}", bytes.len()));
    }
    let mut out = [0u128; 16];
    for (i, limb) in out.iter_mut().enumerate() {
        let start = 256 - 16 * (i + 1);
        *limb = u128::from_be_bytes(bytes[start..start + 16].try_into().unwrap());
    }
    Ok(out)
}

fn u2048_to_f128_cells(v: &U2048) -> Vec<F128> {
    v.iter().map(|&l| F128::new(l as u64, (l >> 64) as u64)).collect()
}

/// Compute exact `(q, r)` such that `a * b == q * n + r` and `0 <= r < n` for 2048-bit integers.
fn mul_div_mod_2048(a: &U2048, b: &U2048, n: &U2048) -> (U2048, U2048) {
    let to_u64x32 = |x: &U2048| -> [u64; 32] {
        let mut out = [0u64; 32];
        for i in 0..16 {
            out[2 * i] = x[i] as u64;
            out[2 * i + 1] = (x[i] >> 64) as u64;
        }
        out
    };
    let from_u64x32 = |x: &[u64; 32]| -> U2048 {
        let mut out = [0u128; 16];
        for i in 0..16 {
            out[i] = u128::from(x[2 * i]) | (u128::from(x[2 * i + 1]) << 64);
        }
        out
    };
    let au = to_u64x32(a);
    let bu = to_u64x32(b);
    let nu = to_u64x32(n);

    // 2048 x 2048 -> 4096-bit product.
    let mut prod = [0u64; 64];
    for i in 0..32 {
        let mut carry = 0u128;
        for j in 0..32 {
            let cur = u128::from(prod[i + j]) + u128::from(au[i]) * u128::from(bu[j]) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + 32;
        while carry > 0 && k < 64 {
            let cur = u128::from(prod[k]) + carry;
            prod[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }

    // Binary long division of 4096-bit `prod` by 2048-bit `nu`.
    let mut rem = [0u64; 33];
    let mut quo = [0u64; 64];
    let ge_n = |r: &[u64; 33], d: &[u64; 32]| -> bool {
        if r[32] != 0 {
            return true;
        }
        for i in (0..32).rev() {
            if r[i] != d[i] {
                return r[i] > d[i];
            }
        }
        true
    };
    for bit_idx in (0..4096).rev() {
        // rem = (rem << 1) | bit
        let mut carry = (prod[bit_idx / 64] >> (bit_idx % 64)) & 1;
        for word in rem.iter_mut() {
            let nc = *word >> 63;
            *word = (*word << 1) | carry;
            carry = nc;
        }
        if ge_n(&rem, &nu) {
            let mut borrow = 0u64;
            for i in 0..32 {
                let (d1, b1) = rem[i].overflowing_sub(nu[i]);
                let (d2, b2) = d1.overflowing_sub(borrow);
                rem[i] = d2;
                borrow = u64::from(b1 || b2);
            }
            rem[32] = rem[32].wrapping_sub(borrow);
            quo[bit_idx / 64] |= 1u64 << (bit_idx % 64);
        }
    }
    let mut q32 = [0u64; 32];
    q32.copy_from_slice(&quo[..32]);
    let mut r32 = [0u64; 32];
    r32.copy_from_slice(&rem[..32]);
    (from_u64x32(&q32), from_u64x32(&r32))
}

fn rsa_exp_65537_witness(sig: &U2048, n: &U2048) -> (Vec<Vec<F128>>, Vec<Vec<F128>>) {
    let mut q_stream = Vec::with_capacity(17);
    let mut r_stream = Vec::with_capacity(17);
    let mut cur = *sig;
    for _ in 0..16 {
        let (q, r) = mul_div_mod_2048(&cur, &cur, n);
        q_stream.push(u2048_to_f128_cells(&q));
        r_stream.push(u2048_to_f128_cells(&r));
        cur = r;
    }
    let (q, r) = mul_div_mod_2048(&cur, sig, n);
    q_stream.push(u2048_to_f128_cells(&q));
    r_stream.push(u2048_to_f128_cells(&r));
    (q_stream, r_stream)
}

fn parse_entry(base: &ZkPassportVectorJson, e: &PassportEntryJson) -> Result<ZkPassportClaimInput, String> {
    let siblings = base
        .csca_merkle_siblings_hex
        .iter()
        .map(|s| hex_decode_32(s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ZkPassportClaimInput {
        dg1: hex_decode(&e.dg1_hex)?,
        econtent: hex_decode(&e.econtent_hex)?,
        signed_attrs: hex_decode(&e.signed_attrs_hex)?,
        econtent_dg1_hash_offset: e.econtent_dg1_hash_offset,
        signed_attrs_econtent_hash_offset: e.signed_attrs_econtent_hash_offset,
        rsa_n_be: hex_decode(&base.dsc_rsa_n_hex)?,
        rsa_sig_be: hex_decode(&e.rsa_signature_hex)?,
        csca_leaf_index: base.csca_leaf_index,
        csca_merkle_root: hex_decode_32(&base.csca_merkle_root_hex)?,
        csca_merkle_siblings: siblings,
        reference_date_yyyymmdd: base.reference_date_yyyymmdd,
        anchor_timestamp: ZKP_NOW,
        min_age: base.min_age,
        service_domain: base.service_domain.clone(),
        service_scope: base.service_scope.clone(),
        policy_id: fr_from_u64(ZKP_PINNED_POLICY_ID),
        tx_nonce: 1,
        flip_sphincs_sig_bit: false,
    })
}

/// All named variants parsed from `fixtures/crypto-vectors/vectors.json`.
pub struct ZkPassportVariants {
    pub valid: ZkPassportClaimInput,
    pub underage: ZkPassportClaimInput,
    pub expired: ZkPassportClaimInput,
    pub tampered_dg1: ZkPassportClaimInput,
    pub tampered_rsa_sig: ZkPassportClaimInput,
    pub bad_merkle_sibling: ZkPassportClaimInput,
    pub bad_econtent_slice: ZkPassportClaimInput,
    pub bad_sphincs_sig: ZkPassportClaimInput,
}

impl ZkPassportClaimInput {
    pub fn from_vectors_json_valid(json_str: &str) -> Result<Self, String> {
        Ok(Self::variants_from_vectors_json(json_str)?.valid)
    }

    pub fn variants_from_vectors_json(json_str: &str) -> Result<ZkPassportVariants, String> {
        let vf: VectorsFile = serde_json::from_str(json_str)
            .map_err(|e| format!("failed to parse vectors.json: {e}"))?;
        let base = &vf.zkpassport_icao;
        let valid = parse_entry(base, &base.valid)?;
        let underage = parse_entry(base, &base.negatives.underage)?;
        let expired = parse_entry(base, &base.negatives.expired)?;

        let mut tampered_dg1 = valid.clone();
        tampered_dg1.dg1 = hex_decode(&base.negatives.tampered_dg1_hex)?;

        let mut tampered_rsa_sig = valid.clone();
        tampered_rsa_sig.rsa_sig_be = hex_decode(&base.negatives.tampered_rsa_signature_hex)?;

        let mut bad_merkle_sibling = valid.clone();
        bad_merkle_sibling.csca_merkle_siblings[0] = hex_decode_32(&base.negatives.bad_merkle_sibling0_hex)?;

        let mut bad_econtent_slice = valid.clone();
        bad_econtent_slice.econtent[bad_econtent_slice.econtent_dg1_hash_offset] ^= 1;

        let mut bad_sphincs_sig = valid.clone();
        bad_sphincs_sig.flip_sphincs_sig_bit = true;

        Ok(ZkPassportVariants {
            valid,
            underage,
            expired,
            tampered_dg1,
            tampered_rsa_sig,
            bad_merkle_sibling,
            bad_econtent_slice,
            bad_sphincs_sig,
        })
    }
}

static ZKP_UNIT: LazyLock<PagedProgram> =
    LazyLock::new(|| compile_paged_contract("zkpassport_claim", &zkpassport_claim_src(), PAGE_LOG));

static ZKP_KERNEL_PROG: LazyLock<Program> = LazyLock::new(|| {
    let mu = mike_units();
    kernel_program_for_units(&[&mu.acct_signed, &mu.fpc_pay, zkpassport_claim_unit()])
});

pub fn zkpassport_claim_unit() -> &'static PagedProgram {
    &ZKP_UNIT
}

pub fn zkpassport_program() -> &'static Program {
    &ZKP_KERNEL_PROG
}

#[inline]
fn f(v: impl Into<u64>) -> F128 {
    F128::new(v.into(), 0)
}

#[inline]
fn f128_u128(v: u128) -> F128 {
    F128::new(v as u64, (v >> 64) as u64)
}

fn f128_from_le(b: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
    )
}

fn fr_from_u128(v: u128) -> Field {
    let mut out = ZERO_FR;
    out[..16].copy_from_slice(&v.to_le_bytes());
    out
}

fn label_hash(label: &str) -> Field {
    let mut h = keccak256::Hasher::new();
    h.update(b"aztec-pq-demo/zkpassport:");
    h.update(label.as_bytes());
    h.finalize()
}

fn sphincs_pk_fields(pk: &[u8]) -> [Field; 2] {
    let mut padded = [0u8; 48];
    padded[..pk.len().min(48)].copy_from_slice(&pk[..pk.len().min(48)]);
    let mut f0 = ZERO_FR;
    f0.copy_from_slice(&padded[..32]);
    let mut f1 = ZERO_FR;
    f1[..16].copy_from_slice(&padded[32..48]);
    [f0, f1]
}

fn build_fn_tree(leaves: &[(Field, Field)]) -> Vec<Vec<(Field, bool)>> {
    let n = 1usize << H_FN;
    let mut cur: Vec<Field> = (0..n)
        .map(|i| {
            leaves.get(i).map_or(ZERO_FR, |&(sel, pid)| {
                keyed_hash(names::PRIVATE_FUNCTION_LEAF, &[sel, pid])
            })
        })
        .collect();
    let mut paths = vec![Vec::with_capacity(H_FN as usize); leaves.len()];
    for lvl in 0..H_FN as usize {
        for (leaf_i, path) in paths.iter_mut().enumerate() {
            let sib_idx = (leaf_i >> lvl) ^ 1;
            let right_child = ((leaf_i >> lvl) & 1) == 1;
            path.push((cur[sib_idx], right_child));
        }
        cur = cur
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| keyed_hash(names::PRIVATE_FUNCTIONS_NODE, &[p[0], p[1]]))
            .collect();
    }
    paths
}

fn contract_meta_for(
    entry_abi: EntryAbi,
    selector: [u8; 32],
    function_path: Vec<([u8; 32], bool)>,
    salt: Field,
) -> ContractMetadata {
    ContractMetadata {
        entry_abi,
        selector,
        function_path,
        original_class_id: None,
        protocol_address: 0,
        artifact_hash: fr_from_u64(0xAA01),
        public_bytecode_commitment: fr_from_u64(0xBB01),
        salt,
        init_hash: fr_from_u64(0xCC01),
        deployer: ZERO_FR,
        immutables_hash: fr_from_u64(0xDD01),
        keys: [ZERO_FR; 6],
    }
}

struct SimpleSparseNoteTree {
    defaults: Vec<Field>,
    levels: Vec<HashMap<u64, Field>>,
}

impl SimpleSparseNoteTree {
    fn new(height: usize) -> Self {
        let mut defaults = Vec::with_capacity(height + 1);
        defaults.push(ZERO_FR);
        for lvl in 0..height {
            defaults.push(keyed_hash(names::NOTE_HASH_NODE, &[defaults[lvl], defaults[lvl]]));
        }
        Self {
            defaults,
            levels: vec![HashMap::new(); height + 1],
        }
    }

    fn set(&mut self, index: u64, value: Field) {
        self.levels[0].insert(index, value);
        let mut idx = index;
        for lvl in 0..self.defaults.len() - 1 {
            let parent = idx >> 1;
            let l = *self.levels[lvl].get(&(2 * parent)).unwrap_or(&self.defaults[lvl]);
            let r = *self.levels[lvl].get(&(2 * parent + 1)).unwrap_or(&self.defaults[lvl]);
            let h = keyed_hash(names::NOTE_HASH_NODE, &[l, r]);
            self.levels[lvl + 1].insert(parent, h);
            idx = parent;
        }
    }

    fn root(&self) -> Field {
        let h = self.defaults.len() - 1;
        *self.levels[h].get(&0).unwrap_or(&self.defaults[h])
    }

    fn witness(&self, leaf: Field, index: u64) -> Vec<F128> {
        let h = self.defaults.len() - 1;
        let mut out = Vec::with_capacity(2 + 2 * h);
        out.push(f(index));
        out.push(F128::ZERO);
        let mut cur = leaf;
        for lvl in 0..h {
            let sib = *self.levels[lvl]
                .get(&((index >> lvl) ^ 1))
                .unwrap_or(&self.defaults[lvl]);
            out.extend_from_slice(&fr_to_cells(&sib));
            let (l, r) = if ((index >> lvl) & 1) == 0 {
                (cur, sib)
            } else {
                (sib, cur)
            };
            cur = keyed_hash(names::NOTE_HASH_NODE, &[l, r]);
        }
        assert_eq!(cur, self.root());
        out
    }
}

fn token_note_inner(o: &Field, amt: u128, r0: &Field, r1: &Field) -> Field {
    let s = keyed_hash(names::PUBLIC_STORAGE_MAP_SLOT, &[fr_from_u64(BALANCES_SLOT), *o]);
    let d = keyed_hash(names::NOTE_HASH_INNER, &[s, *o, fr_from_u128(amt), *r0]);
    keyed_hash(names::NOTE_HASH_INNER, &[d, *r1])
}

fn cells_to_bytes_le(cells: &[F128]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cells.len() * 16);
    for c in cells {
        let [lo, hi] = c.to_limbs();
        out.extend_from_slice(&lo.to_le_bytes());
        out.extend_from_slice(&hi.to_le_bytes());
    }
    out
}

fn pack_cells_canonical(tag: Field, raw_bytes: &[u8]) -> Vec<Field> {
    assert_eq!(raw_bytes.len() % 16, 0);
    let n_cells = raw_bytes.len() / 16;
    let pairs = n_cells.div_ceil(2);
    let ov_fields = pairs.div_ceil(31);
    let mut fields = Vec::with_capacity(1 + pairs + ov_fields);
    fields.push(tag);
    let mut tbs = Vec::with_capacity(pairs);
    for i in 0..pairs {
        let mut fld = ZERO_FR;
        fld[0..16].copy_from_slice(&raw_bytes[16 * (2 * i)..16 * (2 * i + 1)]);
        if 2 * i + 1 < n_cells {
            let c1 = &raw_bytes[16 * (2 * i + 1)..16 * (2 * i + 2)];
            tbs.push(c1[15]);
            fld[16..31].copy_from_slice(&c1[..15]);
            fld[31] = 0;
        } else {
            tbs.push(0);
        }
        fields.push(fld);
    }
    for chunk in tbs.chunks(31) {
        let mut ov = ZERO_FR;
        ov[..chunk.len()].copy_from_slice(chunk);
        fields.push(ov);
    }
    fields
}

fn host_encrypt_fpc_log(secret: Field, idx: u64, plaintext_cells: &[F128]) -> Vec<Field> {
    use ring_kernel::mike_bench::world::unpack_log_cells;
    let _ = unpack_log_cells;
    // Use pure ring_kernel aes-free note encryption? Wait: fpc_pay executes verbatim aes.py!
    // We don't have `aes`/`cbc` in Cargo.toml, so we compute AES-256-CBC directly in pure Rust!
    let t = keyed_hash(names::LOG_TAG, &[secret, fr_from_u64(idx)]);
    let k: [u8; 32] = keyed_hash(names::AES_KEY, &[secret, t]);
    let hiv: [u8; 16] = keyed_hash(names::AES_HEADER_IV, &[secret, t])[..16].try_into().unwrap();
    let biv: [u8; 16] = keyed_hash(names::AES_BODY_IV, &[secret, t])[..16].try_into().unwrap();
    let pt = cells_to_bytes_le(plaintext_cells);
    let body_ct = aes256_cbc_encrypt_pkcs7(&k, &biv, &pt);
    let hdr_len_be = u16::try_from(body_ct.len()).unwrap().to_be_bytes();
    let hdr_ct = aes256_cbc_encrypt_pkcs7(&k, &hiv, &hdr_len_be);
    let mut full = Vec::with_capacity(16 + body_ct.len());
    full.extend_from_slice(&hdr_ct);
    full.extend_from_slice(&body_ct);
    pack_cells_canonical(t, &full)
}

// Compact FIPS 197 AES-256-CBC (PKCS#7) so pq-demo-core requires zero extra crates in Cargo.toml.
mod aes256_pure {
    const SBOX: [u8; 256] = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ];
    const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

    fn xtime(x: u8) -> u8 {
        (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
    }

    pub fn key_expand(key: &[u8; 32]) -> [[u8; 16]; 15] {
        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in 8..60 {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t = [SBOX[t[1] as usize] ^ RCON[i / 8 - 1], SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
            } else if i % 8 == 4 {
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
            }
            for j in 0..4 {
                w[i][j] = w[i - 8][j] ^ t[j];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for j in 0..4 {
                rk[r][4 * j..4 * j + 4].copy_from_slice(&w[4 * r + j]);
            }
        }
        rk
    }

    pub fn enc_block(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= rk[0][i];
        }
        for r in 1..15 {
            for b in s.iter_mut() {
                *b = SBOX[*b as usize];
            }
            // ShiftRows
            let t = s;
            for c in 0..4 {
                s[4 * c] = t[4 * c];
                s[4 * c + 1] = t[4 * ((c + 1) % 4) + 1];
                s[4 * c + 2] = t[4 * ((c + 2) % 4) + 2];
                s[4 * c + 3] = t[4 * ((c + 3) % 4) + 3];
            }
            if r < 14 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    let x = a[0] ^ a[1] ^ a[2] ^ a[3];
                    s[4 * c] ^= x ^ xtime(a[0] ^ a[1]);
                    s[4 * c + 1] ^= x ^ xtime(a[1] ^ a[2]);
                    s[4 * c + 2] ^= x ^ xtime(a[2] ^ a[3]);
                    s[4 * c + 3] ^= x ^ xtime(a[3] ^ a[0]);
                }
            }
            for i in 0..16 {
                s[i] ^= rk[r][i];
            }
        }
        s
    }
}

fn aes256_cbc_encrypt_pkcs7(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let rk = aes256_pure::key_expand(key);
    let pad_len = 16 - (data.len() % 16);
    let mut padded = data.to_vec();
    padded.resize(data.len() + pad_len, pad_len as u8);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let ct = aes256_pure::enc_block(&rk, &blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

/// Build full Ring-0 witness + canonical v3 statement for a `ZKPassportClaim` transaction.
///
/// Contracts loaded under fixed `KERNEL_VK`:
/// - Slot 0: `acct_signed` (real `leanSPHINCS` / `SLH-DSA-Keccak256-128s`)
/// - Slot 1: `fpc_pay` (real wFJ fee payment + height-42 note membership + AES-256-CBC change log)
/// - Slot 2: `zkpassport_claim` (real SHA-256 + RSA-2048 PKCS#1 v1.5 + depth-16 CSCA Merkle + MRZ check)
pub fn build_zkpassport_witness(inp: &ZkPassportClaimInput) -> Result<PreparedTransfer, String> {
    if inp.dg1.len() != 93 || inp.econtent.len() != 61 || inp.signed_attrs.len() != 74 {
        return Err("unexpected ICAO fixture lengths (expected dg1=93, econtent=61, signed_attrs=74)".into());
    }
    if inp.csca_merkle_siblings.len() != 16 {
        return Err("expected 16 CSCA Merkle siblings".into());
    }

    let mu = mike_units();
    let zkp_u = zkpassport_claim_unit();

    // Deterministic Alice leanSPHINCS account keys.
    let alice_sk = SigningKey::from_seed(&[7u8; 32], Profile::Standard);
    let alice_pk = alice_sk.verifying_key().to_bytes().to_vec();
    let alice_k0 = keyed_hash(names::ACCOUNT_SPHINCS_PK, &sphincs_pk_fields(&alice_pk));
    let alice_nsk = label_hash("alice_nsk");

    let acct_paths = build_fn_tree(&[(SEL_ACCT_SIGNED, EntryAbi::Fixed.program_id(&mu.acct_signed))]);
    let fpc_paths = build_fn_tree(&[(SEL_FPC_PAY_FEE, EntryAbi::Buffer.program_id(&mu.fpc_pay))]);
    let zkp_paths = build_fn_tree(&[(SEL_ZKPASSPORT_CLAIM, EntryAbi::Buffer.program_id(zkp_u))]);

    let mut acct_meta = contract_meta_for(
        EntryAbi::Fixed,
        SEL_ACCT_SIGNED,
        acct_paths[0].clone(),
        label_hash("alice_salt"),
    );
    acct_meta.keys[4] = alice_k0;
    acct_meta.keys[0] = keyed_hash(names::NPK_M, &[alice_nsk]);
    let fpc_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_FPC_PAY_FEE,
        fpc_paths[0].clone(),
        label_hash("fpc_salt"),
    );
    let zkp_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_ZKPASSPORT_CLAIM,
        zkp_paths[0].clone(),
        label_hash("zkp_salt"),
    );

    let mut state = StateWitness::default();
    let loaded = prepare_sparse_contracts_with_state(
        &mut state,
        &GENESIS_PROTOCOL,
        &[
            (&mu.acct_signed, &acct_meta, vec![true; mu.acct_signed.page_tree.n_real_pages]),
            (&mu.fpc_pay, &fpc_meta, vec![true; mu.fpc_pay.page_tree.n_real_pages]),
            (zkp_u, &zkp_meta, vec![true; zkp_u.page_tree.n_real_pages]),
        ],
        |_| (GENESIS_PUBLIC.1.clone(), None),
    );
    let [acct_addr, fpc_addr, zkp_addr]: [[u8; 32]; 3] = loaded.addresses.as_slice().try_into().unwrap();

    // Seed Alice's wFJ fee note in settled height-42 note_hash_tree.
    let mut fee_r0 = label_hash("fee_r0");
    fee_r0[16..].fill(0);
    let mut fee_r1 = label_hash("fee_r1");
    fee_r1[16..].fill(0);
    let fee_nonce = label_hash("fee_nonce");
    let fee_inner = token_note_inner(&acct_addr, ZKP_FEE_NOTE_AMOUNT, &fee_r0, &fee_r1);
    let fee_siloed = keyed_hash(names::SILOED_NOTE_HASH, &[fpc_addr, fee_inner]);
    let fee_unique = keyed_hash(names::UNIQUE_NOTE_HASH, &[fee_nonce, fee_siloed]);
    let mut note_tree = SimpleSparseNoteTree::new(H_NOTE_HASH as usize);
    note_tree.set(0, fee_unique);

    let mut header = [ZERO_FR; HEADER_FIELDS];
    header[HF_NOTE_HASH] = note_tree.root();
    header[HF_PUBLIC_DATA] = GENESIS_PUBLIC.0;
    header[12] = fr_from_u64(ZKP_CHAIN_ID);
    header[13] = fr_from_u64(ZKP_VERSION);
    header[14] = fr_from_u64(100);
    header[16] = fr_from_u64(inp.anchor_timestamp);

    let chain_id = fr_from_u64(ZKP_CHAIN_ID);
    let version = fr_from_u64(ZKP_VERSION);
    let tx_salt = label_hash(&format!("tx_salt_{}", inp.tx_nonce));
    let protocol_contracts_hash = keyed_hash(names::PROTOCOL_CONTRACTS, &*GENESIS_PROTOCOL);
    let proto_nf = derive_protocol_nullifier(acct_addr, chain_id, version, tx_salt);

    // App args passed to `zkpassport_claim` (10 cells):
    // [dom0, dom1, scp0, scp1, ref_date, min_age, pol0, pol1, csca_rt0, csca_rt1]
    let dom_hash = keccak_bytes(inp.service_domain.as_bytes());
    let scp_hash = keccak_bytes(inp.service_scope.as_bytes());
    let mut app_args = Vec::with_capacity(10);
    app_args.extend_from_slice(&fr_to_cells(&dom_hash));
    app_args.extend_from_slice(&fr_to_cells(&scp_hash));
    app_args.push(f(inp.reference_date_yyyymmdd));
    app_args.push(f(inp.min_age));
    app_args.extend_from_slice(&fr_to_cells(&inp.policy_id));
    app_args.extend_from_slice(&fr_to_cells(&inp.csca_merkle_root));

    // Account args (19 cells) matching `mike_bench/dsl.rs::acct_signed`.
    let mut acct_args = Vec::with_capacity(19);
    acct_args.extend_from_slice(&fr_to_cells(&fpc_addr));
    acct_args.extend_from_slice(&fr_to_cells(&zkp_addr));
    acct_args.extend_from_slice(&fr_to_cells(&SEL_ZKPASSPORT_CLAIM));
    acct_args.push(f(isa::g_pow(u32::try_from(app_args.len()).unwrap())));
    acct_args.extend_from_slice(&app_args);
    while acct_args.len() < 19 {
        acct_args.push(F128::ZERO);
    }

    let mut replay = ReplayBuilder::new(proto_nf);
    let mut extra: Vec<(String, Vec<Vec<F128>>)> = Vec::new();
    let mut call_slots: Vec<u64> = Vec::new();

    // ---- 1. SETUP: FPC (`fpc_pay`) ----
    call_slots.push(1);
    let fpc_sk = keyed_hash(names::NSK_APP, &[alice_nsk, fpc_addr]);
    let fpc_nf_in = keyed_hash(names::NOTE_NULLIFIER, &[fee_unique, fpc_sk]);
    replay.emit_nullifier(fpc_addr, fpc_nf_in);

    let fpc_chg = ZKP_FEE_NOTE_AMOUNT - ZKP_MAX_FEE;
    let mut chg_r0 = label_hash("fpc_chg_r0");
    chg_r0[16..].fill(0);
    let mut chg_r1 = label_hash("fpc_chg_r1");
    chg_r1[16..].fill(0);
    let fpc_chg_inner = token_note_inner(&acct_addr, fpc_chg, &chg_r0, &chg_r1);
    let fpc_chg_unique = replay.emit_note(fpc_addr, fpc_chg_inner);

    let fpc_sec = label_hash("fpc_log_sec");
    let fpc_pt_cells = [
        fr_to_cells(&acct_addr)[0],
        fr_to_cells(&acct_addr)[1],
        f128_u128(fpc_chg),
        fr_to_cells(&chg_r0)[0],
        fr_to_cells(&chg_r1)[0],
    ];
    let fpc_log_fields = host_encrypt_fpc_log(fpc_sec, 0, &fpc_pt_cells);
    replay.emit_log(fpc_addr, &fpc_log_fields, &[], Some(fpc_chg_unique));

    extra.push(("acct_args".into(), vec![acct_args.clone()]));
    extra.push(("fpc_fee".into(), vec![vec![f128_u128(ZKP_MAX_FEE), F128::ZERO]]));
    extra.push(("fpc_note_count".into(), vec![vec![f(isa::g_pow(1))]]));
    extra.push((
        "fpc_note".into(),
        vec![vec![
            f128_u128(ZKP_FEE_NOTE_AMOUNT),
            fr_to_cells(&fee_r0)[0],
            fr_to_cells(&fee_r1)[0],
            F128::ZERO,
        ]],
    ));
    extra.push(("fpc_nonce".into(), vec![fr_to_cells(&fee_nonce).to_vec()]));
    extra.push(("fpc_sibs".into(), vec![note_tree.witness(fee_unique, 0)]));
    extra.push((
        "fpc_chg_rand".into(),
        vec![vec![fr_to_cells(&chg_r0)[0], fr_to_cells(&chg_r1)[0]]],
    ));
    extra.push((
        "self_log_secret".into(),
        vec![vec![
            fr_to_cells(&fpc_sec)[0],
            fr_to_cells(&fpc_sec)[1],
            f(0u64),
            F128::ZERO,
        ]],
    ));
    extra.push(("key_owner".into(), vec![vec![f(0u64)]]));
    let nsk_words: Vec<F128> = alice_nsk
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| f(u32::from_le_bytes(*c)))
        .collect();
    extra.push(("master_secret".into(), vec![nsk_words]));

    // ---- 2. END_SETUP ----
    replay.end_setup();

    // ---- 3. APP: `zkpassport_claim` ----
    call_slots.push(2);
    let rsa_n = be256_to_u2048(&inp.rsa_n_be)?;
    let rsa_sig = be256_to_u2048(&inp.rsa_sig_be)?;
    let (rsa_q_stream, rsa_r_stream) = rsa_exp_65537_witness(&rsa_sig, &rsa_n);

    let dg1_hash = sha256_host(&inp.dg1);
    let dg1_h_cells = fr_to_cells(&dg1_hash);
    let dom_cells = fr_to_cells(&dom_hash);
    let scp_cells = fr_to_cells(&scp_hash);
    let nf_inner = keccak_cells_rust(&[
        f(DOM_ZKPASSPORT_NULL),
        dg1_h_cells[0],
        dg1_h_cells[1],
        dom_cells[0],
        dom_cells[1],
        scp_cells[0],
        scp_cells[1],
    ]);
    replay.emit_nullifier(zkp_addr, nf_inner);

    let note_rnd = label_hash("zkp_note_rand");
    let note_rnd_c0 = fr_to_cells(&note_rnd)[0];
    let acct_cells = fr_to_cells(&acct_addr);
    let pol_cells = fr_to_cells(&inp.policy_id);
    let nh_inner = keccak_cells_rust(&[
        f(DOM_CRED_NOTE),
        acct_cells[0],
        acct_cells[1],
        pol_cells[0],
        pol_cells[1],
        dom_cells[0],
        dom_cells[1],
        scp_cells[0],
        scp_cells[1],
        note_rnd_c0,
    ]);
    let cred_unique = replay.emit_note(zkp_addr, nh_inner);

    let zkp_log_sec = label_hash("zkp_log_sec");
    let zkp_sec_c = fr_to_cells(&zkp_log_sec);
    let zkp_self_c = fr_to_cells(&zkp_addr);
    let dom_log_tag = fr_to_cells(&keccak_bytes(ZKP_DOM_LOG_TAG));
    let dom_log_key = fr_to_cells(&keccak_bytes(ZKP_DOM_LOG_KEY));
    let dom_log_mac = fr_to_cells(&keccak_bytes(ZKP_DOM_LOG_MAC));
    let tag_fr = keccak_cells_rust(&[
        dom_log_tag[0], dom_log_tag[1],
        zkp_sec_c[0], zkp_sec_c[1],
        zkp_self_c[0], zkp_self_c[1],
        f(0u64),
    ]);
    let key_fr = keccak_cells_rust(&[
        dom_log_key[0], dom_log_key[1],
        zkp_sec_c[0], zkp_sec_c[1],
        zkp_self_c[0], zkp_self_c[1],
        acct_cells[0], acct_cells[1],
    ]);
    let key_c = fr_to_cells(&key_fr);
    let ks0 = keccak_cells_rust(&[key_c[0], key_c[1], f(0u64)]);
    let ks1 = keccak_cells_rust(&[key_c[0], key_c[1], f(1u64)]);
    let ct01: [u8; 32] = std::array::from_fn(|i| inp.policy_id[i] ^ ks0[i]);
    let ct23: [u8; 32] = std::array::from_fn(|i| acct_addr[i] ^ ks1[i]);
    let ct01_c = fr_to_cells(&ct01);
    let ct23_c = fr_to_cells(&ct23);
    let mac = keccak_cells_rust(&[
        dom_log_mac[0], dom_log_mac[1],
        key_c[0], key_c[1],
        ct01_c[0], ct01_c[1],
        ct23_c[0], ct23_c[1],
    ]);
    let zkp_log_fields = vec![tag_fr, ct01, ct23, mac, dom_hash, scp_hash];
    replay.emit_log(zkp_addr, &zkp_log_fields, &[], Some(cred_unique));

    let sibs_cells: Vec<F128> = inp
        .csca_merkle_siblings
        .iter()
        .flat_map(fr_to_cells)
        .collect();

    let ref_y = inp.reference_date_yyyymmdd / 10_000;
    let ref_m = (inp.reference_date_yyyymmdd / 100) % 100;
    let ref_d = inp.reference_date_yyyymmdd % 100;

    extra.push(("zkp_ref_ymd".into(), vec![vec![f(ref_y), f(ref_m), f(ref_d)]]));
    extra.push(("zkp_dg1".into(), vec![inp.dg1.iter().map(|&b| f(u64::from(b))).collect()]));
    extra.push(("zkp_econtent".into(), vec![inp.econtent.iter().map(|&b| f(u64::from(b))).collect()]));
    extra.push(("zkp_signed_attrs".into(), vec![inp.signed_attrs.iter().map(|&b| f(u64::from(b))).collect()]));
    extra.push(("zkp_rsa_n".into(), vec![u2048_to_f128_cells(&rsa_n)]));
    extra.push(("zkp_rsa_sig".into(), vec![u2048_to_f128_cells(&rsa_sig)]));
    extra.push(("rsa_q".into(), rsa_q_stream));
    extra.push(("rsa_r".into(), rsa_r_stream));
    extra.push(("zkp_csca_idx".into(), vec![vec![f(inp.csca_leaf_index)]]));
    extra.push(("zkp_csca_sibs".into(), vec![sibs_cells]));
    extra.push(("zkp_note_rand".into(), vec![vec![note_rnd_c0]]));
    extra.push(("zkp_log_sec".into(), vec![vec![zkp_sec_c[0], zkp_sec_c[1], f(0u64)]]));

    let g0_5 = replay.groups(false);
    let replay_w = replay.finish(&mut state);
    let mut groups: Vec<Vec<Item>> = vec![Vec::new(); N_GROUPS];
    groups[..6].clone_from_slice(&g0_5);

    let tx_fields = ring_kernel::TxFields {
        tx_salt,
        chain_id,
        version,
        gas_limits: ZKP_GAS_LIMITS,
        teardown_gas_limits: [0, 0],
        max_fees_per_gas: ZKP_MAX_FEES,
        max_priority_fees_per_gas: [0, 0],
        protocol_contracts_hash,
    };
    let tx_env: TxEnvelope = build_tx_envelope_with_expiry(
        tx_fields,
        0,
        header,
        fpc_addr,
        (inp.anchor_timestamp + 3600, inp.anchor_timestamp + 3600),
        proto_nf,
        groups,
    );

    // Sign tx payload with Alice's real `leanSPHINCS` key.
    let mut ah_in = vec![F128::new(DOM_ARGS, 0)];
    ah_in.extend_from_slice(&acct_args[6..19]);
    let ah = keccak_cells_rust(&ah_in);
    let mut msg_in = vec![F128::new(DOM_ACCOUNT_SIGNED_MESSAGE, 0)];
    msg_in.extend_from_slice(&fr_to_cells(&tx_env.tx_ctx));
    msg_in.extend_from_slice(&fr_to_cells(&acct_addr));
    msg_in.extend_from_slice(&acct_args[0..6]);
    msg_in.extend_from_slice(&fr_to_cells(&ah));
    let digest = keccak_cells_rust(&msg_in);

    let mut to_sign = Vec::with_capacity(36);
    to_sign.extend_from_slice(b"acsm");
    to_sign.extend_from_slice(&digest);
    let to_sign_arr: [u8; 36] = to_sign.try_into().unwrap();
    let mut sig = alice_sk
        .sign(&to_sign_arr)
        .map_err(|e| format!("leanSPHINCS sign failed: {e:?}"))?;
    if inp.flip_sphincs_sig_bit {
        sig[0] ^= 1;
    }

    let mut pk_padded = [0u8; 48];
    pk_padded[..alice_pk.len()].copy_from_slice(&alice_pk);
    let pk_cells: Vec<F128> = pk_padded.as_chunks::<16>().0.iter().map(|c| f128_from_le(c)).collect();
    let mut sig_padded = vec![0u8; 353 * 16];
    sig_padded[..sig.len()].copy_from_slice(&sig);
    let sig_cells: Vec<F128> = sig_padded.as_chunks::<16>().0.iter().map(|c| f128_from_le(c)).collect();
    extra.push(("sphincs_pk".into(), vec![pk_cells]));
    extra.push(("sphincs_sig".into(), vec![sig_cells]));

    let mut streams = replay_w;
    streams.extend(extra);

    // `zkpassport_claim` (SHA-256 + RSA-2048 + CSCA Merkle) + `leanSPHINCS` + `fpc_pay`
    // uses `cycles ~= 1.48M`, `mem_used == 2^21` (2,097,152 cells -> `log_memory = 21`).
    let geom = loaded.geometry(21);
    let witness = loaded.into_witness(geom, &call_slots, &tx_env, state, streams);
    Ok(finish_prepared(witness, tx_env, [acct_addr, fpc_addr, zkp_addr, ZERO_FR], digest))
}

/// Execute the `ZKPassportClaim` Ring-0 transaction (fast soundness check without full proving).
/// Returns `(cycles, mem_used)` on success, or an error string if any Ring-1/Ring-0 check fails.
pub fn execute_zkpassport(inp: &ZkPassportClaimInput) -> Result<(usize, usize), String> {
    let prep = build_zkpassport_witness(inp)?;
    let prog = zkpassport_program();
    let exec = experimental_lean_vm_core::cpu::execute(
        prog,
        &prep.witness,
        prep.public_input,
    )
    .map_err(|e| format!("VM execution failed: {e:?}"))?;
    Ok((exec.cycles, exec.mem_used))
}

/// Result and scenario metadata returned by [`prove_zkpassport_claim`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkPassportClaimResult {
    pub metrics: ProofMetrics,
    pub digest_hex: String,
    pub csca_merkle_root_hex: String,
    pub csca_leaf_index: u64,
    pub reference_date_yyyymmdd: u64,
    pub anchor_timestamp: u64,
    pub min_age: u64,
    pub service_domain: String,
    pub service_scope: String,
    pub policy_id_hex: String,
    pub tx_nonce: u64,
    pub dg1_hash_hex: String,
    pub econtent_hash_hex: String,
    pub signed_attrs_hash_hex: String,
}

/// Prove and independently verify a `ZKPassportClaim` transaction under fixed `KERNEL_VK`
/// (both `ring_kernel` verifier AND `node_verifier::Registry::verify_tx`, plus 1-byte tamper checks).
pub fn prove_and_verify_zkpassport(
    inp: &ZkPassportClaimInput,
    log_inv_rate: usize,
    zk: bool,
) -> Result<ProofMetrics, String> {
    let prep = build_zkpassport_witness(inp)?;
    prove_and_verify_with_program(zkpassport_program(), &prep, log_inv_rate, zk)
}

/// Prove and independently verify Scenario 3 (`ZKPassportClaim`) under fixed `KERNEL_VK`,
/// returning both [`ProofMetrics`] and scenario metadata for UI display.
pub fn prove_zkpassport_claim(
    inp: &ZkPassportClaimInput,
    log_inv_rate: usize,
    zk: bool,
) -> Result<ZkPassportClaimResult, String> {
    let prep = build_zkpassport_witness(inp)?;
    let digest_hex = hex_encode(&prep.digest);
    let metrics = prove_and_verify_with_program(zkpassport_program(), &prep, log_inv_rate, zk)?;
    Ok(ZkPassportClaimResult {
        metrics,
        digest_hex,
        csca_merkle_root_hex: hex_encode(&inp.csca_merkle_root),
        csca_leaf_index: inp.csca_leaf_index,
        reference_date_yyyymmdd: inp.reference_date_yyyymmdd,
        anchor_timestamp: inp.anchor_timestamp,
        min_age: inp.min_age,
        service_domain: inp.service_domain.clone(),
        service_scope: inp.service_scope.clone(),
        policy_id_hex: hex_encode(&inp.policy_id),
        tx_nonce: inp.tx_nonce,
        dg1_hash_hex: hex_encode(&sha256_host(&inp.dg1)),
        econtent_hash_hex: hex_encode(&sha256_host(&inp.econtent)),
        signed_attrs_hash_hex: hex_encode(&sha256_host(&inp.signed_attrs)),
    })
}

// Keep unused helper reference clean in builds checking `f128_cells_lit`.
#[allow(dead_code)]
fn _unused_sel_check() -> (u128, u128) {
    f128_cells_lit(&SEL_ZKPASSPORT_CLAIM)
}
