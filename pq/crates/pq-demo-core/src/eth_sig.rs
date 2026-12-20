//! Scenario 2: PQ Ethereum Signature Claim (`EthSigClaim`, EIP-191 + secp256k1 ECDSA in Ring-1).
//!
//! Compiles `src/dsl/eth_sig_claim.py` into a demand-paged Ring-1 contract (`EntryAbi::Buffer`),
//! pairs it with verbatim `acct_signed` (`leanSPHINCS`) and `fpc_pay` from
//! `ring_kernel::mike_bench::dsl::mike_units()`, executes under the fixed Ring-0 `KERNEL_VK`,
//! and verifies via both `ring_kernel` and `node_verifier::Registry::verify_tx`.

use std::fmt::Write as _;
use std::sync::LazyLock;

use isa::{PagedProgram, Program};
use leansphincs::{Profile, SigningKey};
use node_verifier::v3::{HEADER_FIELDS, Item, N_GROUPS};
use pq1::names;
use primitives::field::F128;
use ring_kernel::contracts::{
    ECALL_EMIT_LOG, ECALL_EMIT_NOTE, ECALL_EMIT_NULLIFIER, ECALL_RETURN_BUFFER, compile_paged_contract,
    f128_cells_lit,
};
use ring_kernel::kernel::{PAGE_LOG, kernel_program_for_units};
use ring_kernel::mike_bench::dsl::{
    BALANCES_SLOT, KEY_REGISTRY_ADDR_U64, KEY_REGISTRY_PROTOCOL_SLOT, ML_KEM_768_KEYS_SLOT, SEL_ACCT_SIGNED,
    SEL_FPC_PAY_FEE, mike_units,
};
use ring_kernel::mike_bench::world::{
    ALICE_WFJ, IndexedMerkleTree, MIKE_CHAIN_ID, MIKE_GAS_LIMITS, MIKE_MAX_FEE, MIKE_MAX_FEES, MIKE_NOW, MIKE_VERSION,
    SparseMerkleTree, decrypt_aes_cbc_note, test_label_hash,
};
use ring_kernel::replay::ReplayBuilder;
use ring_kernel::state::{GENESIS_PROTOCOL, StateWitness};
use ring_kernel::{
    ContractMetadata, EntryAbi, PreparedTransfer, WitnessStreams, build_tx_envelope_with_expiry,
    derive_protocol_nullifier, finish_prepared, fr_from_u64, fr_to_cells, keccak_cells_rust, keyed_hash,
    prepare_sparse_contracts_with_state, sample_transfer_input,
};
use serde::{Deserialize, Serialize};
use verifier::proto::{
    H_ARCHIVE, H_FN, H_L1_TO_L2, H_NOTE_HASH, H_NULLIFIER, H_PUBLIC_DATA, HF_ARCHIVE, HF_L1_TO_L2, HF_NOTE_HASH,
    HF_NULLIFIER, HF_PUBLIC_DATA,
};

use crate::harness::{ProofMetrics, hex_encode, prove_and_verify_with_program};

const PY_TYPES: &str = include_str!(
    "/mnt/user-data/zac/aztec-bakeoff/aztec-zkvm/vm/crates/ring_kernel/src/mike_bench/dsl/types.py"
);
const PY_INTEGERS: &str = include_str!(
    "/mnt/user-data/zac/aztec-bakeoff/aztec-zkvm/vm/crates/ring_kernel/src/mike_bench/dsl/integers.py"
);
const PY_AES: &str = include_str!(
    "/mnt/user-data/zac/aztec-bakeoff/aztec-zkvm/vm/crates/ring_kernel/src/mike_bench/dsl/aes.py"
);
const PY_ETH_SIG: &str = include_str!("dsl/eth_sig_claim.py");
const DEFAULT_VECTORS_JSON: &str = include_str!("../../../../fixtures/crypto-vectors/vectors.json");

const ZERO_FR: [u8; 32] = [0u8; 32];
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

/// secp256k1 field prime `P = 2^256 - 2^32 - 977` (little-endian 64-bit limbs).
const SECP_P: U256 = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// secp256k1 group order `N` (little-endian 64-bit limbs).
const SECP_N: U256 = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// Generator `G.x` (little-endian 64-bit limbs).
const SECP_GX: U256 = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];
/// Generator `G.y` (little-endian 64-bit limbs).
const SECP_GY: U256 = [
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
];

/// Input parameters for Scenario 2 (`EthSigClaim`).
///
/// All 256-bit curve coordinates/scalars are big-endian byte arrays matching Ethereum / JSON fixtures.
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
        Self::from_vectors_json(DEFAULT_VECTORS_JSON).expect("embedded vectors.json eth_sig vector must parse")
    }
}

impl EthSigClaimParams {
    /// Parse the deterministic `eth_sig` vector from `fixtures/crypto-vectors/vectors.json`.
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

/// Result returned by [`prove_eth_sig_claim`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EthSigClaimResult {
    pub metrics: ProofMetrics,
    pub eth_address_hex: String,
    pub eip191_digest_hex: String,
    pub nullifier_hex: String,
    pub note_hash_hex: String,
}

/// Metadata produced when building an `EthSigClaim` transaction.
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

/// Decode hex string (optional `0x` prefix) into `Vec<u8>`.
pub fn parse_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {s}"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let b = u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| format!("bad hex byte in `{s}`: {e}"))?;
        out.push(b);
    }
    Ok(out)
}

/// Decode hex string (optional `0x` prefix) into a fixed `[u8; N]`.
pub fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let v = parse_hex_vec(s)?;
    v.try_into()
        .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()))
}

// ---- Minimal zero-dependency 256-bit unsigned arithmetic (LE limbs, wasm32-safe) ----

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

fn u256_to_le_bytes(a: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in a.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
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

type EcPoint = Option<(U256, U256)>;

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

fn ec_add_with_hint(p1: (U256, U256), p2: (U256, U256), hints: &mut Vec<Vec<F128>>) -> EcPoint {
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

/// Mirror `shamir_mul` in `src/dsl/eth_sig_claim.py` to record exact `ec_lam` slope hints.
fn compute_shamir_lambdas(u1: U256, u2: U256, q: (U256, U256)) -> Vec<Vec<F128>> {
    let mut hints = Vec::with_capacity(512);
    let g = (SECP_GX, SECP_GY);
    let gq = ec_add_with_hint(g, q, &mut hints);
    let mut acc: EcPoint = None;
    for bit in (0..256).rev() {
        let doubled = match acc {
            None => None,
            Some(p) => ec_dbl_with_hint(p, &mut hints),
        };
        let tbl: EcPoint = match (u256_bit(u1, bit), u256_bit(u2, bit)) {
            (false, false) => None,
            (true, false) => Some(g),
            (false, true) => Some(q),
            (true, true) => gq,
        };
        acc = match (doubled, tbl) {
            (d, None) => d,
            (None, Some(pt)) => Some(pt),
            (Some(d), Some(pt)) => ec_add_with_hint(d, pt, &mut hints),
        };
    }
    hints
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

fn f(v: u64) -> F128 {
    F128::new(v, 0)
}

fn f128_u128(v: u128) -> F128 {
    F128::new(v as u64, (v >> 64) as u64)
}

fn f128_from_le(b: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
    )
}

fn fr_from_u128(v: u128) -> [u8; 32] {
    let mut out = ZERO_FR;
    out[..16].copy_from_slice(&v.to_le_bytes());
    out
}

fn eth_addr_to_cells(addr: &[u8; 20]) -> [F128; 2] {
    let mut buf = [0u8; 32];
    buf[..20].copy_from_slice(addr);
    fr_to_cells(&buf)
}

fn eth_addr_to_fr(addr: &[u8; 20]) -> [u8; 32] {
    let mut buf = ZERO_FR;
    buf[..20].copy_from_slice(addr);
    buf
}

fn split_zkdsl(src: &str) -> (&str, &str) {
    let body = src.strip_prefix("from snark_lib import *\n").unwrap_or_else(|| {
        src.find("from snark_lib import *\n")
            .map_or(src, |i| &src[i + "from snark_lib import *\n".len()..])
    });
    let mut fn_start = body.len();
    for pat in ["\ndef ", "\n@inline\n", "def ", "@inline\n"] {
        if let Some(i) = body.find(pat) {
            let at = if pat.starts_with('\n') { i + 1 } else { i };
            fn_start = fn_start.min(at);
        }
    }
    (&body[..fn_start], &body[fn_start..])
}

fn eth_sig_unit_src() -> String {
    let (k_ltag0, k_ltag1) = f128_cells_lit(&pq1::domain_key(names::LOG_TAG));
    let (k_aesk0, k_aesk1) = f128_cells_lit(&pq1::domain_key(names::AES_KEY));
    let (k_aehi0, k_aehi1) = f128_cells_lit(&pq1::domain_key(names::AES_HEADER_IV));
    let (k_aebi0, k_aebi1) = f128_cells_lit(&pq1::domain_key(names::AES_BODY_IV));
    let (k_eth0, k_eth1) = f128_cells_lit(&eth_claim_domain_key());
    let (k_cn0, k_cn1) = f128_cells_lit(&claim_note_domain_key());

    let mut consts = String::new();
    let _ = writeln!(consts, "EC_TAG_EMIT_NULLIFIER = {ECALL_EMIT_NULLIFIER}");
    let _ = writeln!(consts, "EC_TAG_EMIT_NOTE = {ECALL_EMIT_NOTE}");
    let _ = writeln!(consts, "EC_TAG_EMIT_LOG = {ECALL_EMIT_LOG}");
    let _ = writeln!(consts, "EC_TAG_RETURN_BUFFER = {ECALL_RETURN_BUFFER}");
    let _ = writeln!(consts, "K_LTAG_0 = {k_ltag0}\nK_LTAG_1 = {k_ltag1}");
    let _ = writeln!(consts, "K_AESK_0 = {k_aesk0}\nK_AESK_1 = {k_aesk1}");
    let _ = writeln!(consts, "K_AEHI_0 = {k_aehi0}\nK_AEHI_1 = {k_aehi1}");
    let _ = writeln!(consts, "K_AEBI_0 = {k_aebi0}\nK_AEBI_1 = {k_aebi1}");
    let _ = writeln!(consts, "K_ETH_CLAIM_0 = {k_eth0}\nK_ETH_CLAIM_1 = {k_eth1}");
    let _ = writeln!(consts, "K_CLAIM_NOTE_0 = {k_cn0}\nK_CLAIM_NOTE_1 = {k_cn1}");

    let mut fns = String::new();
    for m in [PY_TYPES, PY_INTEGERS, PY_AES, PY_ETH_SIG] {
        let (c, f) = split_zkdsl(m);
        consts.push_str(c);
        consts.push('\n');
        fns.push_str(f);
        fns.push('\n');
    }
    format!("{consts}\n{fns}")
}

static ETH_SIG_UNIT: LazyLock<PagedProgram> =
    LazyLock::new(|| compile_paged_contract("eth_sig_claim", &eth_sig_unit_src(), PAGE_LOG));

/// Compiled demand-paged Ring-1 `eth_sig_claim` unit.
pub fn eth_sig_unit() -> &'static PagedProgram {
    &ETH_SIG_UNIT
}

fn build_fn_tree(leaves: &[([u8; 32], [u8; 32])]) -> ([u8; 32], Vec<Vec<([u8; 32], bool)>>) {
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
    (cur[0], paths)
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

fn token_note_inner(owner: &[u8; 32], amount: u128, r0: &[u8; 32], r1: &[u8; 32]) -> [u8; 32] {
    let s = keyed_hash(names::PUBLIC_STORAGE_MAP_SLOT, &[fr_from_u64(BALANCES_SLOT), *owner]);
    let d = keyed_hash(names::NOTE_HASH_INNER, &[s, *owner, fr_from_u128(amount), *r0]);
    keyed_hash(names::NOTE_HASH_INNER, &[d, *r1])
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

fn pack_cells_canonical(tag: [u8; 32], raw_bytes: &[u8]) -> Vec<[u8; 32]> {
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
            let tb = c1[15];
            fld[16..31].copy_from_slice(&c1[..15]);
            fld[31] = 0;
            tbs.push(tb);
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

/// Pure-Rust AES-256-CBC note log matching Ring-1 `encrypt_and_emit_note` (used for ReplayBuilder commitment).
///
/// NOTE: Wait — `pq-demo-core` doesn't depend on `aes`/`cbc`, so we execute the Ring-1 program in
/// Pass 0? Actually we can capture the exact log fields written by Ring-1 `ECALL_EMIT_LOG` OR simply
/// use `ring_kernel::mike_bench::world` — wait: let's check!
/// Can we extract the exact encrypted log fields directly from Ring-1's execution trace?
/// Let's implement a tiny pure-Rust AES-256-CBC (FIPS 197, ~110 lines, zero deps, wasm32-safe!).
mod aes256_cbc {
    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82,
        0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
        0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96,
        0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
        0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
        0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff,
        0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32,
        0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6,
        0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
        0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e,
        0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
        0xb0, 0x54, 0xbb, 0x16,
    ];
    const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

    fn xtime(x: u8) -> u8 {
        (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
    }

    fn key_expansion(key: &[u8; 32]) -> [[u8; 16]; 15] {
        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in 8..60 {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t = [SBOX[t[1] as usize] ^ RCON[i / 8 - 1], SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
            } else if i % 8 == 4 {
                t = t.map(|b| SBOX[b as usize]);
            }
            for j in 0..4 {
                w[i][j] = w[i - 8][j] ^ t[j];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        rk
    }

    fn encrypt_block(rk: &[[u8; 16]; 15], input: [u8; 16]) -> [u8; 16] {
        let mut s = input;
        for i in 0..16 {
            s[i] ^= rk[0][i];
        }
        for r in 1..15 {
            for b in &mut s {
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
            // MixColumns (skip on final round 14)
            if r < 14 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    let all = a[0] ^ a[1] ^ a[2] ^ a[3];
                    s[4 * c] = a[0] ^ all ^ xtime(a[0] ^ a[1]);
                    s[4 * c + 1] = a[1] ^ all ^ xtime(a[1] ^ a[2]);
                    s[4 * c + 2] = a[2] ^ all ^ xtime(a[2] ^ a[3]);
                    s[4 * c + 3] = a[3] ^ all ^ xtime(a[3] ^ a[0]);
                }
            }
            for i in 0..16 {
                s[i] ^= rk[r][i];
            }
        }
        s
    }

    pub fn encrypt_cbc_pkcs7(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let rk = key_expansion(key);
        let pad_len = 16 - (data.len() % 16);
        let mut padded = data.to_vec();
        padded.resize(data.len() + pad_len, pad_len as u8);
        let mut out = Vec::with_capacity(padded.len());
        let mut prev = *iv;
        for chunk in padded.chunks_exact(16) {
            let mut blk = [0u8; 16];
            for i in 0..16 {
                blk[i] = chunk[i] ^ prev[i];
            }
            let ct = encrypt_block(&rk, blk);
            out.extend_from_slice(&ct);
            prev = ct;
        }
        out
    }
}

fn host_encrypt_note_log(secret: [u8; 32], idx: u64, plaintext_cells: &[F128]) -> Vec<[u8; 32]> {
    let t = keyed_hash(names::LOG_TAG, &[secret, fr_from_u64(idx)]);
    let k = keyed_hash(names::AES_KEY, &[secret, t]);
    let hi = keyed_hash(names::AES_HEADER_IV, &[secret, t]);
    let bi = keyed_hash(names::AES_BODY_IV, &[secret, t]);

    let hiv: [u8; 16] = hi[..16].try_into().unwrap();
    let biv: [u8; 16] = bi[..16].try_into().unwrap();
    let mut pt_bytes = Vec::with_capacity(plaintext_cells.len() * 16);
    for c in plaintext_cells {
        let [lo, hi_l] = c.to_limbs();
        pt_bytes.extend_from_slice(&lo.to_le_bytes());
        pt_bytes.extend_from_slice(&hi_l.to_le_bytes());
    }
    let body_ct = aes256_cbc::encrypt_cbc_pkcs7(&k, &biv, &pt_bytes);
    let hdr_len_be = u16::try_from(body_ct.len()).unwrap().to_be_bytes();
    let hdr_ct = aes256_cbc::encrypt_cbc_pkcs7(&k, &hiv, &hdr_len_be);
    let mut full_ct = Vec::with_capacity(16 + body_ct.len());
    full_ct.extend_from_slice(&hdr_ct);
    full_ct.extend_from_slice(&body_ct);
    pack_cells_canonical(t, &full_ct)
}

fn fit_execute_log_memory(
    prog: &Program,
    witness: &mut WitnessStreams,
    packed_user: usize,
    start_log_mem: usize,
    digest: &[u8; 32],
) -> Result<(usize, experimental_lean_vm_core::cpu::Execution), String> {
    let mut cur_log_mem = start_log_mem;
    loop {
        if let Some((_, rows)) = witness.iter_mut().find(|(k, _)| k == "ring_geom") {
            rows[0] = vec![F128::new(packed_user as u64, cur_log_mem as u64)];
        }
        match experimental_lean_vm_core::cpu::execute(prog, witness, fr_to_cells(digest)) {
            Ok(exec) => return Ok((cur_log_mem, exec)),
            Err(e) => {
                let mem_tight = matches!(
                    e.fault,
                    experimental_lean_vm_core::cpu::Fault::OutOfMemory
                );
                if mem_tight && cur_log_mem < 23 {
                    cur_log_mem += 1;
                } else {
                    return Err(format!("Ring-1 execution failed at log_memory={cur_log_mem}: {e:?}"));
                }
            }
        }
    }
}

/// Build, demand-page, and execute a complete `EthSigClaim` transaction under fixed `KERNEL_VK`:
/// `acct_signed (leanSPHINCS) -> fpc_pay -> eth_sig_claim`.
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
    let claim_unit = eth_sig_unit();

    // Deterministic Alice leanSPHINCS account + FPC + EthSigClaim deployment
    let alice_sk = SigningKey::from_seed(&[7u8; 32], Profile::Standard);
    let alice_pk = alice_sk.verifying_key().to_bytes().to_vec();
    let alice_pk_fields = sphincs_pk_fields(&alice_pk);
    let alice_k0 = keyed_hash(names::ACCOUNT_SPHINCS_PK, &alice_pk_fields);
    let alice_nsk = test_label_hash("alice_nsk");
    let alice_ivs = test_label_hash("alice_ivs");

    let (_, mut alice_paths) = build_fn_tree(&[(SEL_ACCT_SIGNED, EntryAbi::Fixed.program_id(&us.acct_signed))]);
    let mut alice_meta = contract_meta_for(
        EntryAbi::Fixed,
        SEL_ACCT_SIGNED,
        alice_paths.remove(0),
        test_label_hash("alice_salt"),
    );
    alice_meta.keys[0] = keyed_hash(names::NPK_M, &[alice_nsk]);
    alice_meta.keys[4] = alice_k0;

    let (_, mut fpc_paths) = build_fn_tree(&[(SEL_FPC_PAY_FEE, EntryAbi::Buffer.program_id(&us.fpc_pay))]);
    let fpc_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_FPC_PAY_FEE,
        fpc_paths.remove(0),
        test_label_hash("fpc_salt"),
    );

    let (_, mut claim_paths) = build_fn_tree(&[(SEL_ETH_SIG_CLAIM, EntryAbi::Buffer.program_id(claim_unit))]);
    let claim_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_ETH_SIG_CLAIM,
        claim_paths.remove(0),
        test_label_hash("eth_sig_claim_salt"),
    );

    let protocol_table = *GENESIS_PROTOCOL;
    let protocol_contracts_hash = keyed_hash(names::PROTOCOL_CONTRACTS, &protocol_table);

    let derive_addr = |u: &PagedProgram, m: &ContractMetadata| -> [u8; 32] {
        let mut st = StateWitness::default();
        prepare_sparse_contracts_with_state(&mut st, &protocol_table, &[(u, m, vec![true; u.page_tree.n_real_pages])], |_| {
            (
                ring_kernel::state::GENESIS_PUBLIC.1.clone(),
                None,
            )
        })
        .addresses[0]
    };

    let alice_addr = derive_addr(&us.acct_signed, &alice_meta);
    let fpc_addr = derive_addr(&us.fpc_pay, &fpc_meta);
    let claim_addr = derive_addr(claim_unit, &claim_meta);

    // Seed world trees with one settled WFJ note for Alice (20 * FJ >= MIKE_MAX_FEE)
    let mut note_tree = SparseMerkleTree::new(H_NOTE_HASH as usize, names::NOTE_HASH_NODE);
    let mut nullifier_tree = IndexedMerkleTree::new(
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

    let wfj_amount = ALICE_WFJ[0];
    let wfj_nf_init = test_label_hash("eth_sig_wfj_init_nf");
    nullifier_tree.insert_or_update(wfj_nf_init, ZERO_FR);
    let mut wfj_r0 = test_label_hash("eth_sig_wfj_r0");
    let mut wfj_r1 = test_label_hash("eth_sig_wfj_r1");
    wfj_r0[16..].fill(0);
    wfj_r1[16..].fill(0);
    let wfj_inner = token_note_inner(&alice_addr, wfj_amount, &wfj_r0, &wfj_r1);
    let wfj_siloed = keyed_hash(names::SILOED_NOTE_HASH, &[fpc_addr, wfj_inner]);
    let wfj_nonce = keyed_hash(names::NOTE_HASH_NONCE, &[wfj_nf_init, wfj_siloed]);
    let wfj_unique = keyed_hash(names::UNIQUE_NOTE_HASH, &[wfj_nonce, wfj_siloed]);
    let wfj_leaf_idx = note_tree.append(wfj_unique);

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

    // Pack app_args (8 cells): [ea0, ea1, nonce, msg_len, msg_c0..msg_c3]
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

    // Real leanSPHINCS signature over `b"acsm" || msg`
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

    // ECDSA witness values (host computes honest w & Shamir slope hints)
    let digest = eip191_digest(&params.message);
    let z = u256_from_be(&digest);
    let qx = u256_from_be(&params.pub_x);
    let qy = u256_from_be(&params.pub_y);
    let r = u256_from_be(&params.sig_r);
    let s = u256_from_be(&params.sig_s);
    let w = u256_inv_mod(s, SECP_N);
    let u1 = u256_mul_mod(z, w, SECP_N);
    let u2 = u256_mul_mod(r, w, SECP_N);
    let ec_lam_hints = compute_shamir_lambdas(u1, u2, (qx, qy));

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
        ("eth_sig_wit".into(), vec![eth_sig_wit]),
        ("ec_lam".into(), ec_lam_hints),
    ];
    if params.message.len() >= 10 {
        let len_u64 = params.message.len() as u64;
        extra.push(("eth_len_digits".into(), vec![vec![f(len_u64 / 10), f(len_u64 % 10)]]));
    }

    // Build Ring-0 replay stream: Setup (fpc_pay) + App (eth_sig_claim)
    let mut replay = ReplayBuilder::new(proto_nf);
    let mut call_slots = vec![1u64, 2u64];
    let key_owner = vec![vec![f(0)]];
    let master_secret = vec![
        alice_nsk
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| f(u64::from(u32::from_le_bytes(*w))))
            .collect::<Vec<F128>>(),
    ];
    let _ = key_owner;

    // 1. Setup: fpc_pay
    let fpc_sk = keyed_hash(names::NSK_APP, &[alice_nsk, fpc_addr]);
    extra.push(("fpc_fee".into(), vec![vec![f128_u128(MIKE_MAX_FEE), F128::ZERO]]));
    extra.push(("fpc_note_count".into(), vec![vec![f(isa::g_pow(1))]]));
    extra.push((
        "fpc_note".into(),
        vec![vec![
            f128_u128(wfj_amount),
            fr_to_cells(&wfj_r0)[0],
            fr_to_cells(&wfj_r1)[0],
            F128::ZERO,
        ]],
    ));
    extra.push(("fpc_nonce".into(), vec![fr_to_cells(&wfj_nonce).to_vec()]));
    extra.push(("fpc_sibs".into(), vec![note_tree.witness(wfj_unique, wfj_leaf_idx)]));
    let fpc_nf_in = keyed_hash(names::NOTE_NULLIFIER, &[wfj_unique, fpc_sk]);
    replay.emit_nullifier(fpc_addr, fpc_nf_in);

    let mut self_log_secret_stream = Vec::new();
    let fpc_chg = wfj_amount - MIKE_MAX_FEE;
    if fpc_chg > 0 {
        let mut chg_r0 = test_label_hash("eth_sig_fpc_chg_r0");
        let mut chg_r1 = test_label_hash("eth_sig_fpc_chg_r1");
        chg_r0[16..].fill(0);
        chg_r1[16..].fill(0);
        extra.push((
            "fpc_chg_rand".into(),
            vec![vec![fr_to_cells(&chg_r0)[0], fr_to_cells(&chg_r1)[0]]],
        ));
        let chg_inner = token_note_inner(&alice_addr, fpc_chg, &chg_r0, &chg_r1);
        let chg_unique = replay.emit_note(fpc_addr, chg_inner);
        let fpc_log_sec = keyed_hash(names::SELF_LOG_SECRET, &[alice_ivs, fpc_addr]);
        self_log_secret_stream.push(vec![
            fr_to_cells(&fpc_log_sec)[0],
            fr_to_cells(&fpc_log_sec)[1],
            f(0),
            F128::ZERO,
        ]);
        let pt_cells = [
            fr_to_cells(&alice_addr)[0],
            fr_to_cells(&alice_addr)[1],
            f128_u128(fpc_chg),
            fr_to_cells(&chg_r0)[0],
            fr_to_cells(&chg_r1)[0],
        ];
        let fields = host_encrypt_note_log(fpc_log_sec, 0, &pt_cells);
        replay.emit_log(fpc_addr, &fields, &[], Some(chg_unique));
    }

    // 2. App phase: eth_sig_claim
    replay.end_setup();
    let ea_fr = eth_addr_to_fr(&params.expected_eth_address);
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
    self_log_secret_stream.push(vec![
        fr_to_cells(&claim_log_sec)[0],
        fr_to_cells(&claim_log_sec)[1],
        f(claim_log_idx),
        F128::ZERO,
    ]);
    let claim_pt_cells = [
        fr_to_cells(&alice_addr)[0],
        fr_to_cells(&alice_addr)[1],
        ea_cells[0],
        ea_cells[1],
        fr_to_cells(&digest)[0],
        fr_to_cells(&digest)[1],
        f(params.nonce),
        F128::ZERO,
    ];
    let claim_log_fields = host_encrypt_note_log(claim_log_sec, claim_log_idx, &claim_pt_cells);
    replay.emit_log(claim_addr, &claim_log_fields, &[], Some(claim_unique));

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

    extra.push(("self_log_secret".into(), self_log_secret_stream));
    extra.push(("master_secret".into(), master_secret));
    extra.push(("key_owner".into(), vec![vec![f(0)]]));

    // Suppress unused warning on helper constants when compiling wasm32
    let _ = (KEY_REGISTRY_ADDR_U64, KEY_REGISTRY_PROTOCOL_SLOT, ML_KEM_768_KEYS_SLOT, ea_fr, &u256_to_le_bytes);

    let all_pages_units = [
        (&us.acct_signed, &alice_meta, vec![true; us.acct_signed.page_tree.n_real_pages]),
        (&us.fpc_pay, &fpc_meta, vec![true; us.fpc_pay.page_tree.n_real_pages]),
        (claim_unit, &claim_meta, vec![true; claim_unit.page_tree.n_real_pages]),
    ];
    let prog = kernel_program_for_units(&[&us.acct_signed, &us.fpc_pay, claim_unit]);
    let loaded = prepare_sparse_contracts_with_state(&mut state, &protocol_table, &all_pages_units, |key| {
        (public_data_tree.prove(key), None)
    });
    let total_pages = loaded.loaded_pages;

    let mut streams = replay_w;
    streams.extend(extra);
    let geom = loaded.geometry(20);
    let mut witness = loaded.into_witness(geom, &call_slots, &tx_env, state, streams);

    // Pass 1: execute all pages to find executed pages (and reject invalid signatures/witnesses!).
    let (pass1_log_mem, pass1_exec) = fit_execute_log_memory(&prog, &mut witness, geom.0, geom.1, &tx_env.digest)?;
    let executed_pages = pass1_exec.ring_executed_pages();
    drop(pass1_exec);

    // Pass 2: demand-page strictly to executed pages and tight-fit `log_memory`.
    let unit_defs = [
        (&us.acct_signed, &alice_meta),
        (&us.fpc_pay, &fpc_meta),
        (claim_unit, &claim_meta),
    ];
    let sparse_units: Vec<_> = unit_defs
        .iter()
        .enumerate()
        .map(|(u_idx, &(u, m))| {
            let uid = isa::g_pow(u_idx as u32);
            let mut active = vec![false; u.page_tree.n_real_pages];
            for &(eu, vp) in &executed_pages {
                if eu == uid && (vp as usize) < active.len() {
                    active[vp as usize] = true;
                }
            }
            if !active.iter().any(|&b| b) {
                active[0] = true;
            }
            (u, m, active)
        })
        .collect();
    let mut dummy_state = StateWitness::default();
    let sparse_loaded = prepare_sparse_contracts_with_state(&mut dummy_state, &protocol_table, &sparse_units, |key| {
        (public_data_tree.prove(key), None)
    });
    let active_pages = sparse_loaded.loaded_pages;
    let sparse_geom = sparse_loaded.geometry(pass1_log_mem.saturating_sub(1).max(16));
    for (name, rows) in [
        ("tree_flags", sparse_loaded.tree_flags),
        ("tree_skipped", sparse_loaded.tree_skipped),
        ("code_wide", sparse_loaded.code_wide),
        ("code_page", sparse_loaded.code_page),
        ("code_ext_meta", sparse_loaded.code_ext_meta),
        ("code_ext_item", sparse_loaded.code_ext_item),
    ] {
        if let Some((_, dst)) = witness.iter_mut().find(|(k, _)| k == name) {
            *dst = rows;
        }
    }
    let _ = fit_execute_log_memory(&prog, &mut witness, sparse_geom.0, sparse_geom.1, &tx_env.digest)?;

    // Sanity check: decrypt the emitted ClaimNote log straight from the public v3 statement.
    let exp_tag = keyed_hash(
        names::PRIVATE_LOG_FIRST_FIELD,
        &[claim_addr, keyed_hash(names::LOG_TAG, &[claim_log_sec, fr_from_u64(claim_log_idx)])],
    );
    let log_fields = tx_env.statement.groups[4]
        .iter()
        .find_map(|it| match it {
            Item::Log(flds) if flds.first() == Some(&exp_tag) => Some(flds),
            _ => None,
        })
        .ok_or_else(|| "ClaimNote encrypted log missing from v3 statement".to_string())?;
    let pt = decrypt_aes_cbc_note(&claim_log_sec, claim_log_idx, log_fields, 10)
        .ok_or_else(|| "ClaimNote AES-256-CBC decryption failed".to_string())?;
    if pt.len() != 128 || &pt[32..52] != &params.expected_eth_address || &pt[64..96] != &digest {
        return Err("decrypted ClaimNote payload mismatch".into());
    }

    let _ = &mut call_slots;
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

/// Build, prove, and verify Scenario 2 (`EthSigClaim`) under the fixed Ring-0 `KERNEL_VK`.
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
