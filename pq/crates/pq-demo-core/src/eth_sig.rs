//! Scenario 2: PQ Ethereum Signature Claim (`EthSigClaim`, EIP-191 + GLV secp256k1 ECDSA in Ring-1).
//!
//! Pairs self-contained `src/dsl/eth_sig_claim.py` (secp256k1 GLV endomorphism + 4-scalar 128-bit
//! Shamir + fused `2R + Pt`, zero AES-256-CBC, unconstrained off-circuit `pq-notes` log delivery)
//! with `acct_signed` (`leanSPHINCS`) and lightweight `common::sponsored_fpc_unit()` under the
//! single fixed Ring-0 `KERNEL_VK`.

use std::fmt::Write as _;
use std::sync::LazyLock;

use isa::{PagedProgram, Program};
use leansphincs::{Profile, SigningKey};
use node_verifier::v3::{HEADER_FIELDS, Item, N_GROUPS};
use pq1::names;
use primitives::field::F128;
use ring_kernel::contracts::{
    ECALL_EMIT_LOG, ECALL_EMIT_NOTE, ECALL_EMIT_NULLIFIER, ECALL_RETURN_BUFFER,
    compile_paged_contract, f128_cells_lit,
};
use ring_kernel::kernel::{PAGE_LOG, kernel_program_for_units};
use ring_kernel::mike_bench::dsl::{SEL_ACCT_SIGNED, SEL_FPC_PAY_FEE, mike_units};
use ring_kernel::mike_bench::world::{
    IndexedMerkleTree, MIKE_CHAIN_ID, MIKE_GAS_LIMITS, MIKE_MAX_FEES, MIKE_NOW, MIKE_VERSION,
    SparseMerkleTree, test_label_hash,
};
use ring_kernel::replay::ReplayBuilder;
use ring_kernel::state::{GENESIS_PROTOCOL, GENESIS_PUBLIC, StateWitness};
use ring_kernel::{
    ContractMetadata, EntryAbi, PreparedTransfer, WitnessStreams, build_tx_envelope_with_expiry,
    derive_protocol_nullifier, finish_prepared, fr_from_u64, fr_to_cells, keccak_cells_rust,
    keyed_hash, prepare_sparse_contracts_with_state, sample_transfer_input,
};
use serde::{Deserialize, Serialize};
use verifier::proto::{
    H_ARCHIVE, H_FN, H_L1_TO_L2, H_NOTE_HASH, H_NULLIFIER, H_PUBLIC_DATA, HF_ARCHIVE, HF_L1_TO_L2,
    HF_NOTE_HASH, HF_NULLIFIER, HF_PUBLIC_DATA,
};

use crate::common::{
    ZERO_FR, decrypt_pq_note_log, demand_page_witness, encrypt_pq_note_log,
    expected_pq_log_first_field, f, f128_from_le, f128_u128, log_fields_to_cells,
    sponsored_fpc_unit,
};
use crate::harness::{ProofMetrics, hex_encode, prove_and_verify_with_program};

const PY_ETH_SIG: &str = include_str!("dsl/eth_sig_claim.py");
const DEFAULT_VECTORS_JSON: &str = include_str!("../../../../fixtures/crypto-vectors/vectors.json");

const DOM_ARGS: u64 = 1_936_159_329;
const DOM_ACCOUNT_SIGNED_MESSAGE: u64 = 1_836_278_625;
const ETH_CLAIM_DOMAIN_TAG: &str = "aztec-pq-demo/eth-sig-claim/v1";
const CLAIM_NOTE_DOMAIN_TAG: &str = "aztec-pq-demo/eth-sig-claim-note/v1";

/// Selector for `eth_sig_claim` (`EntryAbi::Buffer`).
pub const SEL_ETH_SIG_CLAIM: [u8; 32] = {
    let mut s = [0u8; 32];
    s[0] = 0x31;
    s
};

/// secp256k1 field prime `P = 2^256 - 2^32 - 977` (LE 64-bit limbs).
const SECP_P: U256 = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// secp256k1 group order `N` (LE 64-bit limbs).
const SECP_N: U256 = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// Generator `G.x`, `G.y`.
const SECP_GX: U256 = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];
const SECP_GY: U256 = [
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
];
/// GLV endomorphism `BETA` (mod P) and `LAM` (mod N).
const SECP_BETA: U256 = [
    0xC139_6C28_7195_01EE,
    0x9CF0_4975_12F5_8995,
    0x6E64_479E_AC34_34E9,
    0x7AE9_6A2B_657C_0710,
];
const SECP_LAM: U256 = [
    0xDF02_967C_1B23_BD72,
    0x122E_22EA_2081_6678,
    0xA526_1C02_8812_645A,
    0x5363_AD4C_C05C_30E0,
];
const GLV_GX2: U256 = [
    0xA7BB_A044_00B8_8FCB,
    0x8728_4406_7F15_E98D,
    0xAB01_02B6_9690_2325,
    0xBCAC_E2E9_9DA0_1887,
];

/// Input parameters for Scenario 2 (`EthSigClaim`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EthSigClaimParams {
    pub pub_x: [u8; 32],
    pub pub_y: [u8; 32],
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
    pub expected_eth_address: [u8; 20],
    pub message: Vec<u8>,
    pub nonce: u64,
    /// When `true`, flips 1 bit in the `leanSPHINCS` account signature (negative test helper).
    #[serde(default)]
    pub flip_sphincs_sig_bit: bool,
}

impl Default for EthSigClaimParams {
    fn default() -> Self {
        Self::from_vectors_json(DEFAULT_VECTORS_JSON)
            .expect("embedded vectors.json eth_sig vector must parse")
    }
}

impl EthSigClaimParams {
    pub fn from_vectors_json(json: &str) -> Result<Self, String> {
        let root: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("invalid vectors JSON: {e}"))?;
        let v = root
            .get("eth_sig")
            .ok_or_else(|| "missing `eth_sig` object in vectors JSON".to_string())?;
        let str_field = |k: &str| -> Result<&str, String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("missing string field `eth_sig.{k}`"))
        };
        let pub_x = parse_hex_fixed::<32>(str_field("pub_x_hex")?)?;
        let pub_y = parse_hex_fixed::<32>(str_field("pub_y_hex")?)?;
        let sig_r = parse_hex_fixed::<32>(str_field("sig_r_hex")?)?;
        let sig_s = parse_hex_fixed::<32>(str_field("sig_s_hex")?)?;
        let expected_eth_address = parse_hex_fixed::<20>(str_field("eth_address_hex")?)?;
        let message = parse_hex_vec(str_field("message_hex")?)?;
        let nonce = v
            .get("nonce")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| "missing u64 field `eth_sig.nonce`".to_string())?;
        Ok(Self {
            pub_x,
            pub_y,
            sig_r,
            sig_s,
            expected_eth_address,
            message,
            nonce,
            flip_sphincs_sig_bit: false,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EthSigClaimResult {
    pub metrics: ProofMetrics,
    pub eth_address_hex: String,
    pub eip191_digest_hex: String,
    pub nullifier_hex: String,
    pub note_hash_hex: String,
}

#[derive(Clone, Debug)]
pub struct EthSigClaimMeta {
    pub eth_address_hex: String,
    pub eip191_digest_hex: String,
    pub nullifier_hex: String,
    pub note_hash_hex: String,
    pub total_pages: usize,
    pub active_pages: usize,
    pub claim_contract_addr: [u8; 32],
    pub claim_log_secret: [u8; 32],
    pub claim_log_idx: u64,
}

pub fn parse_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {s}"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let b = u8::from_str_radix(&hex[i..i + 2], 16)
            .map_err(|e| format!("bad hex byte in `{s}`: {e}"))?;
        out.push(b);
    }
    Ok(out)
}

pub fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let v = parse_hex_vec(s)?;
    v.try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

// ---- Minimal zero-dependency 256-bit / 512-bit unsigned arithmetic (LE limbs, wasm32-safe) ----

type U256 = [u64; 4];

const U256_ZERO: U256 = [0; 4];
const U256_ONE: U256 = [1, 0, 0, 0];

fn u256_from_be(b: &[u8; 32]) -> U256 {
    [
        u64::from_be_bytes(b[24..32].try_into().unwrap()),
        u64::from_be_bytes(b[16..24].try_into().unwrap()),
        u64::from_be_bytes(b[8..16].try_into().unwrap()),
        u64::from_be_bytes(b[0..8].try_into().unwrap()),
    ]
}

fn u256_to_cells(a: U256) -> [F128; 2] {
    [F128::new(a[0], a[1]), F128::new(a[2], a[3])]
}

fn u256_ge(a: U256, b: U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u256_bit(a: U256, idx: usize) -> bool {
    ((a[idx / 64] >> (idx % 64)) & 1) == 1
}

fn u256_is_zero(a: U256) -> bool {
    a == U256_ZERO
}

fn u256_sub_raw(a: U256, b: U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let diff = (a[i] as u128).wrapping_sub(b[i] as u128).wrapping_sub(borrow);
        out[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
    (out, borrow != 0)
}

fn u256_add_raw(a: U256, b: U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

fn u256_mod(mut a: U256, m: U256) -> U256 {
    while u256_ge(a, m) {
        a = u256_sub_raw(a, m).0;
    }
    a
}

fn u256_add_mod(a: U256, b: U256, m: U256) -> U256 {
    let (s, c) = u256_add_raw(a, b);
    if c || u256_ge(s, m) {
        u256_sub_raw(s, m).0
    } else {
        s
    }
}

fn u256_sub_mod(a: U256, b: U256, m: U256) -> U256 {
    let (d, br) = u256_sub_raw(a, b);
    if br { u256_add_raw(d, m).0 } else { d }
}

fn u256_mul_mod(a: U256, b: U256, m: U256) -> U256 {
    let mut res = U256_ZERO;
    let mut base = u256_mod(a, m);
    for i in 0..256 {
        if u256_bit(b, i) {
            res = u256_add_mod(res, base, m);
        }
        base = u256_add_mod(base, base, m);
    }
    res
}

fn u256_inv_mod(a: U256, m: U256) -> U256 {
    if u256_is_zero(a) {
        return U256_ZERO;
    }
    let exp = u256_sub_raw(m, [2, 0, 0, 0]).0;
    let mut res = U256_ONE;
    let mut base = u256_mod(a, m);
    for i in 0..256 {
        if u256_bit(exp, i) {
            res = u256_mul_mod(res, base, m);
        }
        base = u256_mul_mod(base, base, m);
    }
    res
}

/// Exact Babai rounding `(b * u + N/2) / N` where `0 <= b < 2^128` and `0 <= u < N`.
fn glv_mul_div_n(b: u128, u: U256) -> U256 {
    let bl = [b as u64, (b >> 64) as u64];
    let mut prod = [0u64; 6];
    for i in 0..2 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = u128::from(prod[i + j]) + u128::from(bl[i]) * u128::from(u[j]) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + 4;
        while carry > 0 && k < 6 {
            let cur = u128::from(prod[k]) + carry;
            prod[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    // Add N / 2
    let half_n: U256 = [
        0xDFE9_2F46_681B_20A0,
        0x5D57_6E73_57A4_501D,
        0xFFFF_FFFF_FFFF_FFFF,
        0x7FFF_FFFF_FFFF_FFFF,
    ];
    let mut carry = 0u128;
    for i in 0..4 {
        let cur = u128::from(prod[i]) + u128::from(half_n[i]) + carry;
        prod[i] = cur as u64;
        carry = cur >> 64;
    }
    for w in &mut prod[4..] {
        let cur = u128::from(*w) + carry;
        *w = cur as u64;
        carry = cur >> 64;
    }
    // Binary long division of 384-bit `prod` by 256-bit `SECP_N`.
    let mut rem = [0u64; 5];
    let mut quo = [0u64; 6];
    let ge_n = |r: &[u64; 5]| -> bool {
        if r[4] != 0 {
            return true;
        }
        for i in (0..4).rev() {
            if r[i] != SECP_N[i] {
                return r[i] > SECP_N[i];
            }
        }
        true
    };
    for bit_idx in (0..384).rev() {
        let mut c = (prod[bit_idx / 64] >> (bit_idx % 64)) & 1;
        for word in &mut rem {
            let nc = *word >> 63;
            *word = (*word << 1) | c;
            c = nc;
        }
        if ge_n(&rem) {
            let mut br = 0u64;
            for i in 0..4 {
                let (d1, b1) = rem[i].overflowing_sub(SECP_N[i]);
                let (d2, b2) = d1.overflowing_sub(br);
                rem[i] = d2;
                br = u64::from(b1 || b2);
            }
            rem[4] = rem[4].wrapping_sub(br);
            quo[bit_idx / 64] |= 1u64 << (bit_idx % 64);
        }
    }
    [quo[0], quo[1], quo[2], quo[3]]
}

/// Decompose scalar `u ∈ [0, N)` into signed `<128-bit` GLV halves:
/// `u ≡ (-1)^s1 * k1 + (-1)^s2 * k2 * LAM (mod N)` with `s1, s2 ∈ {0, 1}`, `k1, k2 < 2^128`.
fn glv_split_scalar(u: U256) -> (bool, u128, bool, u128) {
    const A1: u128 = 0x3086d221a7d46bcde86c90e49284eb15;
    const B1_NEG: u128 = 0xe4437ed6010e88286f547fa90abfe4c3; // b1 = -B1_NEG
    const A2: U256 = [0x57c1_108d_9d44_cfd8, 0x14ca_50f7_a8e2_f3f6, 1, 0];
    const B2: u128 = 0x3086d221a7d46bcde86c90e49284eb15;

    let c1 = glv_mul_div_n(B2, u);
    let c2 = glv_mul_div_n(B1_NEG, u); // -b1 = +B1_NEG

    // k1 = u - c1*a1 - c2*a2 (mod N, signed small)
    let c1a1 = u256_mul_mod(c1, [A1 as u64, (A1 >> 64) as u64, 0, 0], SECP_N);
    let c2a2 = u256_mul_mod(c2, A2, SECP_N);
    let k1_mod = u256_sub_mod(u256_sub_mod(u, c1a1, SECP_N), c2a2, SECP_N);

    // k2 = -c1*b1 - c2*b2 = c1*B1_NEG - c2*B2 (mod N, signed small)
    let c1b1 = u256_mul_mod(c1, [B1_NEG as u64, (B1_NEG >> 64) as u64, 0, 0], SECP_N);
    let c2b2 = u256_mul_mod(c2, [B2 as u64, (B2 >> 64) as u64, 0, 0], SECP_N);
    let k2_mod = u256_sub_mod(c1b1, c2b2, SECP_N);

    let signed_to_mag = |x: U256| -> (bool, u128) {
        if x[2] == 0 && x[3] == 0 {
            (false, u128::from(x[0]) | (u128::from(x[1]) << 64))
        } else {
            let neg = u256_sub_mod(U256_ZERO, x, SECP_N);
            assert!(neg[2] == 0 && neg[3] == 0, "GLV half-scalar exceeded 128 bits");
            (true, u128::from(neg[0]) | (u128::from(neg[1]) << 64))
        }
    };

    let (s1, k1) = signed_to_mag(k1_mod);
    let (s2, k2) = signed_to_mag(k2_mod);
    // Sanity check identity.
    let t1 = if s1 {
        u256_sub_mod(U256_ZERO, [k1 as u64, (k1 >> 64) as u64, 0, 0], SECP_N)
    } else {
        [k1 as u64, (k1 >> 64) as u64, 0, 0]
    };
    let k2l = u256_mul_mod([k2 as u64, (k2 >> 64) as u64, 0, 0], SECP_LAM, SECP_N);
    let t2 = if s2 { u256_sub_mod(U256_ZERO, k2l, SECP_N) } else { k2l };
    assert_eq!(u256_add_mod(t1, t2, SECP_N), u);
    (s1, k1, s2, k2)
}

type EcPoint = Option<(U256, U256)>;

fn ec_neg_pt(p: (U256, U256)) -> (U256, U256) {
    if u256_is_zero(p.1) {
        p
    } else {
        (p.0, u256_sub_mod(U256_ZERO, p.1, SECP_P))
    }
}

fn ec_dbl_with_hint(p: (U256, U256), hints: &mut Vec<Vec<F128>>) -> EcPoint {
    let (x, y) = p;
    if u256_is_zero(y) {
        return None;
    }
    let x_sq = u256_mul_mod(x, x, SECP_P);
    let num = u256_add_mod(u256_add_mod(x_sq, x_sq, SECP_P), x_sq, SECP_P);
    let den = u256_add_mod(y, y, SECP_P);
    let lam = u256_mul_mod(num, u256_inv_mod(den, SECP_P), SECP_P);
    hints.push(u256_to_cells(lam).to_vec());
    let two_x = u256_add_mod(x, x, SECP_P);
    let x3 = u256_sub_mod(u256_mul_mod(lam, lam, SECP_P), two_x, SECP_P);
    let y3 = u256_sub_mod(u256_mul_mod(lam, u256_sub_mod(x, x3, SECP_P), SECP_P), y, SECP_P);
    Some((x3, y3))
}

fn ec_add_nz_with_hint(p1: (U256, U256), p2: (U256, U256), hints: &mut Vec<Vec<F128>>) -> EcPoint {
    let (x1, y1) = p1;
    let (x2, y2) = p2;
    if x1 == x2 {
        if y1 == y2 {
            return ec_dbl_with_hint(p1, hints);
        }
        return None;
    }
    let dx = u256_sub_mod(x2, x1, SECP_P);
    let dy = u256_sub_mod(y2, y1, SECP_P);
    let lam = u256_mul_mod(dy, u256_inv_mod(dx, SECP_P), SECP_P);
    hints.push(u256_to_cells(lam).to_vec());
    let sx = u256_add_mod(x1, x2, SECP_P);
    let x3 = u256_sub_mod(u256_mul_mod(lam, lam, SECP_P), sx, SECP_P);
    let y3 = u256_sub_mod(u256_mul_mod(lam, u256_sub_mod(x1, x3, SECP_P), SECP_P), y1, SECP_P);
    Some((x3, y3))
}

fn ec_add_opt_with_hint(p1: EcPoint, p2: EcPoint, hints: &mut Vec<Vec<F128>>) -> EcPoint {
    match (p1, p2) {
        (None, b) => b,
        (a, None) => a,
        (Some(a), Some(b)) => ec_add_nz_with_hint(a, b, hints),
    }
}

/// Mirror `ec_dbl_add` in `eth_sig_claim.py` exactly (`2*P + Q`).
fn ec_dbl_add_with_hint(p: (U256, U256), q: (U256, U256), hints: &mut Vec<Vec<F128>>) -> EcPoint {
    let (x1, y1) = p;
    let (x2, y2) = q;
    let dx = u256_sub_mod(x2, x1, SECP_P);
    let dy = u256_sub_mod(y2, y1, SECP_P);
    let lam1 = u256_mul_mod(dy, u256_inv_mod(dx, SECP_P), SECP_P);
    hints.push(u256_to_cells(lam1).to_vec());
    let sx = u256_add_mod(x1, x2, SECP_P);
    let x3 = u256_sub_mod(u256_mul_mod(lam1, lam1, SECP_P), sx, SECP_P);
    if x3 == x1 {
        let y3 = u256_sub_mod(U256_ZERO, y1, SECP_P);
        return ec_add_nz_with_hint((x3, y3), p, hints);
    }
    let d13 = u256_sub_mod(x1, x3, SECP_P);
    let two_y1 = u256_add_mod(y1, y1, SECP_P);
    let ls = u256_mul_mod(two_y1, u256_inv_mod(d13, SECP_P), SECP_P);
    let lam2 = u256_sub_mod(ls, lam1, SECP_P);
    hints.push(u256_to_cells(lam2).to_vec());
    let s13 = u256_add_mod(x1, x3, SECP_P);
    let x4 = u256_sub_mod(u256_mul_mod(lam2, lam2, SECP_P), s13, SECP_P);
    let d14 = u256_sub_mod(x1, x4, SECP_P);
    let y4 = u256_sub_mod(u256_mul_mod(lam2, d14, SECP_P), y1, SECP_P);
    Some((x4, y4))
}

/// Mirror `shamir_glv_mul` in `eth_sig_claim.py` to generate exact `glv_split` and `ec_lam` hints.
fn compute_glv_witness(u1: U256, u2: U256, q: (U256, U256)) -> (Vec<F128>, Vec<Vec<F128>>) {
    let (s1, k1, s2, k2) = glv_split_scalar(u1);
    let (s3, k3, s4, k4) = glv_split_scalar(u2);
    let glv_split = vec![
        f(u64::from(s1)),
        f128_u128(k1),
        f(u64::from(s2)),
        f128_u128(k2),
        f(u64::from(s3)),
        f128_u128(k3),
        f(u64::from(s4)),
        f128_u128(k4),
    ];

    let g = (SECP_GX, SECP_GY);
    let phi_g = (GLV_GX2, SECP_GY);
    let phi_q = (u256_mul_mod(SECP_BETA, q.0, SECP_P), q.1);
    let p0 = if s1 { ec_neg_pt(g) } else { g };
    let p1 = if s2 { ec_neg_pt(phi_g) } else { phi_g };
    let p2 = if s3 { ec_neg_pt(q) } else { q };
    let p3 = if s4 { ec_neg_pt(phi_q) } else { phi_q };

    let mut hints = Vec::with_capacity(300);
    let mut tbl: [EcPoint; 16] = [None; 16];
    tbl[1] = Some(p0);
    tbl[2] = Some(p1);
    tbl[3] = ec_add_opt_with_hint(tbl[1], Some(p1), &mut hints);
    tbl[4] = Some(p2);
    for m in 1..4 {
        tbl[4 + m] = ec_add_opt_with_hint(tbl[m], Some(p2), &mut hints);
    }
    tbl[8] = Some(p3);
    for m in 1..8 {
        tbl[8 + m] = ec_add_opt_with_hint(tbl[m], Some(p3), &mut hints);
    }

    let mut acc: EcPoint = None;
    for bit in (0..128).rev() {
        let idx = (((k1 >> bit) & 1) as usize)
            | ((((k2 >> bit) & 1) as usize) << 1)
            | ((((k3 >> bit) & 1) as usize) << 2)
            | ((((k4 >> bit) & 1) as usize) << 3);
        let pt = tbl[idx];
        acc = match (acc, pt) {
            (None, p) => p,
            (Some(r), None) => ec_dbl_with_hint(r, &mut hints),
            (Some(r), Some(p)) => {
                if r.0 != p.0 {
                    ec_dbl_add_with_hint(r, p, &mut hints)
                } else {
                    let d = ec_dbl_with_hint(r, &mut hints);
                    ec_add_opt_with_hint(d, Some(p), &mut hints)
                }
            }
        };
    }
    (glv_split, hints)
}

fn eip191_digest(msg: &[u8]) -> [u8; 32] {
    let mut h = keccak256::Hasher::new();
    h.update(b"\x19Ethereum Signed Message:\n");
    h.update(msg.len().to_string().as_bytes());
    h.update(msg);
    h.finalize()
}

fn eth_claim_domain_key() -> [u8; 32] {
    let mut h = keccak256::Hasher::new();
    h.update(ETH_CLAIM_DOMAIN_TAG.as_bytes());
    h.finalize()
}

fn claim_note_domain_key() -> [u8; 32] {
    let mut h = keccak256::Hasher::new();
    h.update(CLAIM_NOTE_DOMAIN_TAG.as_bytes());
    h.finalize()
}

fn eth_addr_to_cells(addr: &[u8; 20]) -> [F128; 2] {
    let mut buf = [0u8; 32];
    buf[..20].copy_from_slice(addr);
    fr_to_cells(&buf)
}

fn eth_sig_unit_src() -> String {
    let (k_eth0, k_eth1) = f128_cells_lit(&eth_claim_domain_key());
    let (k_cn0, k_cn1) = f128_cells_lit(&claim_note_domain_key());
    let mut consts = String::new();
    let _ = writeln!(consts, "EC_TAG_EMIT_NULLIFIER = {ECALL_EMIT_NULLIFIER}");
    let _ = writeln!(consts, "EC_TAG_EMIT_NOTE = {ECALL_EMIT_NOTE}");
    let _ = writeln!(consts, "EC_TAG_EMIT_LOG = {ECALL_EMIT_LOG}");
    let _ = writeln!(consts, "EC_TAG_RETURN_BUFFER = {ECALL_RETURN_BUFFER}");
    let _ = writeln!(consts, "K_ETH_CLAIM_0 = {k_eth0}\nK_ETH_CLAIM_1 = {k_eth1}");
    let _ = writeln!(consts, "K_CLAIM_NOTE_0 = {k_cn0}\nK_CLAIM_NOTE_1 = {k_cn1}");
    format!("{consts}\n{PY_ETH_SIG}")
}

static ETH_SIG_UNIT: LazyLock<PagedProgram> =
    LazyLock::new(|| compile_paged_contract("eth_sig_claim_glv", &eth_sig_unit_src(), PAGE_LOG));

pub fn eth_sig_unit() -> &'static PagedProgram {
    &ETH_SIG_UNIT
}

fn build_fn_tree(leaves: &[([u8; 32], [u8; 32])]) -> Vec<Vec<([u8; 32], bool)>> {
    let n = 1usize << H_FN;
    let mut cur: Vec<[u8; 32]> = (0..n)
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
    salt: [u8; 32],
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

fn sphincs_pk_fields(pk: &[u8]) -> [[u8; 32]; 2] {
    let mut padded = [0u8; 48];
    padded[..pk.len().min(48)].copy_from_slice(&pk[..pk.len().min(48)]);
    let mut f0 = ZERO_FR;
    f0.copy_from_slice(&padded[..32]);
    let mut f1 = ZERO_FR;
    f1[..16].copy_from_slice(&padded[32..48]);
    [f0, f1]
}

/// Build, demand-page, and execute a complete `EthSigClaim` transaction under fixed `KERNEL_VK`:
/// `acct_signed (leanSPHINCS) -> sponsored_fpc -> eth_sig_claim_glv`.
pub fn build_eth_sig_claim_tx(
    params: &EthSigClaimParams,
) -> Result<(Program, PreparedTransfer, EthSigClaimMeta), String> {
    if params.message.is_empty() || params.message.len() > 64 {
        return Err(format!(
            "message length must be in 1..=64 bytes, got {}",
            params.message.len()
        ));
    }

    let us = mike_units();
    let fpc_unit = sponsored_fpc_unit();
    let claim_unit = eth_sig_unit();

    let alice_sk = SigningKey::from_seed(&[7u8; 32], Profile::Standard);
    let alice_pk = alice_sk.verifying_key().to_bytes().to_vec();
    let alice_k0 = keyed_hash(names::ACCOUNT_SPHINCS_PK, &sphincs_pk_fields(&alice_pk));
    let alice_nsk = test_label_hash("alice_nsk");
    let alice_ivs = test_label_hash("alice_ivs");

    let mut alice_paths = build_fn_tree(&[(SEL_ACCT_SIGNED, EntryAbi::Fixed.program_id(&us.acct_signed))]);
    let mut alice_meta = contract_meta_for(
        EntryAbi::Fixed,
        SEL_ACCT_SIGNED,
        alice_paths.remove(0),
        test_label_hash("alice_salt"),
    );
    alice_meta.keys[0] = keyed_hash(names::NPK_M, &[alice_nsk]);
    alice_meta.keys[4] = alice_k0;

    let mut fpc_paths = build_fn_tree(&[(SEL_FPC_PAY_FEE, EntryAbi::Buffer.program_id(fpc_unit))]);
    let fpc_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_FPC_PAY_FEE,
        fpc_paths.remove(0),
        test_label_hash("sponsored_fpc_salt"),
    );

    let mut claim_paths = build_fn_tree(&[(SEL_ETH_SIG_CLAIM, EntryAbi::Buffer.program_id(claim_unit))]);
    let claim_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_ETH_SIG_CLAIM,
        claim_paths.remove(0),
        test_label_hash("eth_sig_claim_glv_salt"),
    );

    let protocol_table = *GENESIS_PROTOCOL;
    let protocol_contracts_hash = keyed_hash(names::PROTOCOL_CONTRACTS, &protocol_table);

    let derive_addr = |u: &PagedProgram, m: &ContractMetadata| -> [u8; 32] {
        let mut st = StateWitness::default();
        prepare_sparse_contracts_with_state(
            &mut st,
            &protocol_table,
            &[(u, m, vec![true; u.page_tree.n_real_pages])],
            |_| (GENESIS_PUBLIC.1.clone(), None),
        )
        .addresses[0]
    };

    let alice_addr = derive_addr(&us.acct_signed, &alice_meta);
    let fpc_addr = derive_addr(fpc_unit, &fpc_meta);
    let claim_addr = derive_addr(claim_unit, &claim_meta);

    let note_tree = SparseMerkleTree::new(H_NOTE_HASH as usize, names::NOTE_HASH_NODE);
    let nullifier_tree = IndexedMerkleTree::new(
        H_NULLIFIER as usize,
        names::NULLIFIER_LEAF,
        names::NULLIFIER_NODE,
        false,
    );
    let public_data_tree = IndexedMerkleTree::new(
        H_PUBLIC_DATA as usize,
        names::PUBLIC_DATA_LEAF,
        names::PUBLIC_DATA_NODE,
        true,
    );
    let archive_tree = SparseMerkleTree::new(H_ARCHIVE as usize, names::ARCHIVE_NODE);
    let l1_to_l2_tree = SparseMerkleTree::new(H_L1_TO_L2 as usize, names::L1_TO_L2_NODE);

    let mut header = [ZERO_FR; HEADER_FIELDS];
    header[HF_ARCHIVE] = archive_tree.root();
    header[HF_L1_TO_L2] = l1_to_l2_tree.root();
    header[HF_L1_TO_L2 + 1] = fr_from_u64(l1_to_l2_tree.next_index);
    header[HF_NOTE_HASH] = note_tree.root();
    header[HF_NULLIFIER] = nullifier_tree.root();
    header[HF_PUBLIC_DATA] = public_data_tree.root();
    header[12] = fr_from_u64(MIKE_CHAIN_ID);
    header[13] = fr_from_u64(MIKE_VERSION);
    header[14] = fr_from_u64(100);
    header[16] = fr_from_u64(MIKE_NOW);

    let mut inp = sample_transfer_input();
    inp.chain_id = fr_from_u64(MIKE_CHAIN_ID);
    inp.version = fr_from_u64(MIKE_VERSION);
    inp.gas_limits = MIKE_GAS_LIMITS;
    inp.teardown_gas_limits = [0, 0];
    inp.max_fees_per_gas = MIKE_MAX_FEES;
    inp.max_priority_fees_per_gas = [0, 0];
    inp.protocol_contracts_hash = protocol_contracts_hash;
    inp.tx_salt = test_label_hash("eth_sig_claim_tx_salt");

    let proto_nf = derive_protocol_nullifier(
        alice_addr,
        fr_from_u64(MIKE_CHAIN_ID),
        fr_from_u64(MIKE_VERSION),
        inp.tx_salt,
    );
    let requested_expiry = MIKE_NOW + 7_200;

    let mut dummy_groups = vec![Vec::new(); N_GROUPS];
    dummy_groups[2] = vec![Item::Value(proto_nf)];
    let req_env = build_tx_envelope_with_expiry(
        &inp,
        0,
        header,
        fpc_addr,
        (requested_expiry, requested_expiry),
        proto_nf,
        dummy_groups,
    );
    let tx_ctx = req_env.tx_ctx;

    let ea_cells = eth_addr_to_cells(&params.expected_eth_address);
    let mut msg_padded = [0u8; 64];
    msg_padded[..params.message.len()].copy_from_slice(&params.message);
    let msg_cells: [F128; 4] = std::array::from_fn(|i| f128_from_le(&msg_padded[16 * i..16 * (i + 1)]));

    let mut acct_args = Vec::with_capacity(19);
    acct_args.extend_from_slice(&fr_to_cells(&fpc_addr));
    acct_args.extend_from_slice(&fr_to_cells(&claim_addr));
    acct_args.extend_from_slice(&fr_to_cells(&SEL_ETH_SIG_CLAIM));
    acct_args.push(f(isa::g_pow(8)));
    acct_args.push(ea_cells[0]);
    acct_args.push(ea_cells[1]);
    acct_args.push(f(params.nonce));
    acct_args.push(f(params.message.len() as u64));
    acct_args.extend_from_slice(&msg_cells);
    while acct_args.len() < 19 {
        acct_args.push(F128::ZERO);
    }

    let mut ah_in = vec![F128::new(DOM_ARGS, 0)];
    ah_in.extend_from_slice(&acct_args[6..19]);
    let ah = keccak_cells_rust(&ah_in);
    let mut msg_in = vec![F128::new(DOM_ACCOUNT_SIGNED_MESSAGE, 0)];
    msg_in.extend_from_slice(&fr_to_cells(&tx_ctx));
    msg_in.extend_from_slice(&fr_to_cells(&alice_addr));
    msg_in.extend_from_slice(&acct_args[0..6]);
    msg_in.extend_from_slice(&fr_to_cells(&ah));
    let acsm_digest = keccak_cells_rust(&msg_in);

    let mut to_sign = [0u8; 36];
    to_sign[..4].copy_from_slice(b"acsm");
    to_sign[4..].copy_from_slice(&acsm_digest);
    let mut sphincs_sig = alice_sk
        .sign(&to_sign)
        .map_err(|e| format!("leanSPHINCS signing failed: {e:?}"))?;
    if params.flip_sphincs_sig_bit {
        sphincs_sig[10] ^= 0x01;
    }

    let mut pk_padded = [0u8; 48];
    pk_padded[..alice_pk.len().min(48)].copy_from_slice(&alice_pk[..alice_pk.len().min(48)]);
    let pk_cells: Vec<F128> = pk_padded.as_chunks::<16>().0.iter().map(|c| f128_from_le(c)).collect();
    let mut sig_padded = vec![0u8; 353 * 16];
    sig_padded[..sphincs_sig.len()].copy_from_slice(&sphincs_sig);
    let sig_cells: Vec<F128> = sig_padded.as_chunks::<16>().0.iter().map(|c| f128_from_le(c)).collect();

    // ECDSA + GLV witness values
    let digest = eip191_digest(&params.message);
    let z = u256_from_be(&digest);
    let qx = u256_from_be(&params.pub_x);
    let qy = u256_from_be(&params.pub_y);
    let r = u256_from_be(&params.sig_r);
    let s = u256_from_be(&params.sig_s);
    let w = u256_inv_mod(s, SECP_N);
    let u1 = u256_mul_mod(z, w, SECP_N);
    let u2 = u256_mul_mod(r, w, SECP_N);
    let (glv_split, ec_lam_hints) = compute_glv_witness(u1, u2, (qx, qy));

    let mut eth_sig_wit = Vec::with_capacity(10);
    eth_sig_wit.extend_from_slice(&u256_to_cells(qx));
    eth_sig_wit.extend_from_slice(&u256_to_cells(qy));
    eth_sig_wit.extend_from_slice(&u256_to_cells(r));
    eth_sig_wit.extend_from_slice(&u256_to_cells(s));
    eth_sig_wit.extend_from_slice(&u256_to_cells(w));

    let mut extra: WitnessStreams = vec![
        ("acct_args".into(), vec![acct_args]),
        ("sphincs_pk".into(), vec![pk_cells]),
        ("sphincs_sig".into(), vec![sig_cells]),
        ("fpc_fee".into(), vec![vec![f128_u128(
            u128::from(MIKE_GAS_LIMITS[0]) * MIKE_MAX_FEES[0]
                + u128::from(MIKE_GAS_LIMITS[1]) * MIKE_MAX_FEES[1],
        ), F128::ZERO]]),
        ("eth_sig_wit".into(), vec![eth_sig_wit]),
        ("glv_split".into(), vec![glv_split]),
        ("ec_lam".into(), ec_lam_hints),
    ];
    if params.message.len() >= 10 {
        let len_u64 = params.message.len() as u64;
        extra.push(("eth_len_digits".into(), vec![vec![f(len_u64 / 10), f(len_u64 % 10)]]));
    }

    // Ring-0 replay: SponsoredFPC -> END_SETUP -> EthSigClaim
    let mut replay = ReplayBuilder::new(proto_nf);
    let call_slots = vec![1u64, 2u64];

    replay.end_setup();
    let nf_inner = keccak_cells_rust(&[
        fr_to_cells(&eth_claim_domain_key())[0],
        fr_to_cells(&eth_claim_domain_key())[1],
        ea_cells[0],
        ea_cells[1],
        fr_to_cells(&digest)[0],
        fr_to_cells(&digest)[1],
        f(params.nonce),
        F128::ZERO,
    ]);
    let siloed_nf = replay.emit_nullifier(claim_addr, nf_inner);

    let note_inner = keccak_cells_rust(&[
        fr_to_cells(&claim_note_domain_key())[0],
        fr_to_cells(&claim_note_domain_key())[1],
        fr_to_cells(&alice_addr)[0],
        fr_to_cells(&alice_addr)[1],
        ea_cells[0],
        ea_cells[1],
        fr_to_cells(&digest)[0],
        fr_to_cells(&digest)[1],
        f(params.nonce),
        F128::ZERO,
    ]);
    let claim_unique = replay.emit_note(claim_addr, note_inner);

    let claim_log_sec = keyed_hash(names::SELF_LOG_SECRET, &[alice_ivs, claim_addr]);
    let claim_log_idx = 0u64;
    let mut ea_fr = ZERO_FR;
    ea_fr[..20].copy_from_slice(&params.expected_eth_address);
    let claim_pt_fields = [alice_addr, ea_fr, digest, fr_from_u64(params.nonce)];
    let claim_log_fields = encrypt_pq_note_log(claim_addr, claim_log_sec, claim_log_idx, &claim_pt_fields);
    assert_eq!(claim_log_fields.len(), 6);
    replay.emit_log(claim_addr, &claim_log_fields, &[], Some(claim_unique));
    extra.push(("eth_pq_log".into(), vec![log_fields_to_cells(&claim_log_fields)]));

    let g0_5 = replay.groups(false);
    let mut state = StateWitness::default();
    let replay_w = replay.finish(&mut state);
    let mut groups: Vec<Vec<Item>> = vec![Vec::new(); N_GROUPS];
    groups[..6].clone_from_slice(&g0_5);

    let tx_env = build_tx_envelope_with_expiry(
        &inp,
        0,
        header,
        fpc_addr,
        (requested_expiry, requested_expiry),
        proto_nf,
        groups,
    );

    let unit_specs = [
        (&us.acct_signed, &alice_meta),
        (fpc_unit, &fpc_meta),
        (claim_unit, &claim_meta),
    ];
    let all_pages_units = [
        (&us.acct_signed, &alice_meta, vec![true; us.acct_signed.page_tree.n_real_pages]),
        (fpc_unit, &fpc_meta, vec![true; fpc_unit.page_tree.n_real_pages]),
        (claim_unit, &claim_meta, vec![true; claim_unit.page_tree.n_real_pages]),
    ];
    let prog = kernel_program_for_units(&[&us.acct_signed, fpc_unit, claim_unit]);
    let loaded = prepare_sparse_contracts_with_state(&mut state, &protocol_table, &all_pages_units, |key| {
        (public_data_tree.prove(key), None)
    });
    let total_pages = loaded.loaded_pages;

    let mut streams = replay_w;
    streams.extend(extra);
    let geom = loaded.geometry(19);
    let mut witness = loaded.into_witness(geom, &call_slots, &tx_env, state, streams);

    let (total_pages, active_pages) = demand_page_witness(
        &prog,
        &protocol_table,
        &unit_specs,
        &mut witness,
        geom.1,
        &tx_env.digest,
        total_pages,
        "Ring-1",
    )?;

    // Sanity check: decrypt the emitted ClaimNote log straight from the public v3 statement.
    let exp_first = expected_pq_log_first_field(claim_addr, claim_log_sec, claim_log_idx);
    let log_fields = tx_env.statement.groups[4]
        .iter()
        .find_map(|it| match it {
            Item::Log(flds) if flds.first() == Some(&exp_first) => Some(flds),
            _ => None,
        })
        .ok_or_else(|| "ClaimNote encrypted log missing from v3 statement".to_string())?;
    let pt = decrypt_pq_note_log(claim_addr, claim_log_sec, claim_log_idx, log_fields)
        .ok_or_else(|| "ClaimNote pq-notes decryption failed".to_string())?;
    if pt.len() != 4 || pt[0] != alice_addr || &pt[1][..20] != &params.expected_eth_address || pt[2] != digest {
        return Err("decrypted ClaimNote payload mismatch".into());
    }

    let prepared = finish_prepared(
        witness,
        tx_env,
        [alice_addr, fpc_addr, claim_addr, ZERO_FR],
        tx_ctx,
    );
    let meta = EthSigClaimMeta {
        eth_address_hex: format!("0x{}", hex_encode(&params.expected_eth_address)),
        eip191_digest_hex: format!("0x{}", hex_encode(&digest)),
        nullifier_hex: format!("0x{}", hex_encode(&siloed_nf)),
        note_hash_hex: format!("0x{}", hex_encode(&claim_unique)),
        total_pages,
        active_pages,
        claim_contract_addr: claim_addr,
        claim_log_secret: claim_log_sec,
        claim_log_idx,
    };
    Ok((prog, prepared, meta))
}

pub fn prove_eth_sig_claim(
    params: &EthSigClaimParams,
    log_inv_rate: usize,
    zk: bool,
) -> Result<EthSigClaimResult, String> {
    let (prog, prep, meta) = build_eth_sig_claim_tx(params)?;
    let metrics = prove_and_verify_with_program(&prog, &prep, log_inv_rate, zk)?;
    Ok(EthSigClaimResult {
        metrics,
        eth_address_hex: meta.eth_address_hex,
        eip191_digest_hex: meta.eip191_digest_hex,
        nullifier_hex: meta.nullifier_hex,
        note_hash_hex: meta.note_hash_hex,
    })
}
