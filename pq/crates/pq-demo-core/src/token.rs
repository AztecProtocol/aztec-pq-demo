//! Scenario 1: PQ Private Token Transfer under fixed Ring-0 `KERNEL_VK`.
//!
//! Uses Aztec's lightweight production pattern (matching Mainnet v6.1.0 and
//! `aztec-zkvm`'s `wallet_contracts.rs`):
//! 1. `acct_signed` (`EntryAbi::Fixed`, verbatim `leansphincs.py` / `SLH-DSA-Keccak256-128s`)
//! 2. `sponsored_fpc` (`EntryAbi::Buffer`, 1 page — exact parity with v6 `SponsoredFPC`)
//! 3. `token_transfer` (`EntryAbi::Buffer`, `src/dsl/token_transfer.py`):
//!    in-circuit `amt > 0` check, 64-bit `alu_addc` balance conservation, full height-42
//!    `note_hash_tree` Merkle membership proof, scoped `ECALL_VALIDATE_KEY`, spend
//!    nullifier, recipient & change notes, and 2 unconstrained off-circuit `pq-notes`
//!    Keccak-CTR+MAC encrypted logs (`ECALL_EMIT_LOG`).
//!
//! Zero in-circuit AES-256-CBC, zero wFJ FPC, zero `HandshakeRegistry` discovery tags,
//! zero `OP_MULMOD`.

use std::sync::{LazyLock, OnceLock};

use isa::{PagedProgram, Program};
use leansphincs::{Profile, SigningKey};
use node_verifier::v3::{HEADER_FIELDS, Item, N_GROUPS};
use pq1::names;
use primitives::field::F128;
use ring_kernel::contracts::{
    ECALL_EMIT_LOG, ECALL_EMIT_NOTE, ECALL_EMIT_NULLIFIER, ECALL_GET_ANCHOR_FIELD,
    ECALL_RETURN_BUFFER, ECALL_VALIDATE_KEY, compile_paged_contract, f128_cells_lit,
};
use ring_kernel::kernel::{PAGE_LOG, kernel_program_for_units};
use ring_kernel::mike_bench::dsl::{
    BALANCES_SLOT, SEL_ACCT_PASS, SEL_ACCT_SIGNED, SEL_FPC_PAY_FEE, SEL_TOKEN_TRANSFER, mike_units,
};
use ring_kernel::mike_bench::world::{IndexedMerkleTree, SparseMerkleTree};
use ring_kernel::replay::ReplayBuilder;
use ring_kernel::state::{Field, GENESIS_PROTOCOL, GENESIS_PUBLIC, StateWitness};
use ring_kernel::{
    ContractMetadata, EntryAbi, PreparedTransfer, TxEnvelope, build_tx_envelope_with_expiry,
    derive_protocol_nullifier, finish_prepared, fr_from_u64, fr_to_cells, keccak_cells_rust,
    keyed_hash, prepare_sparse_contracts_with_state, sample_transfer_input,
};
use serde_json::Value;
use verifier::proto::{
    H_ARCHIVE, H_FN, H_L1_TO_L2, H_NOTE_HASH, H_NULLIFIER, H_PUBLIC_DATA, HF_ARCHIVE,
    HF_L1_TO_L2, HF_NOTE_HASH, HF_NULLIFIER, HF_PUBLIC_DATA,
};

use crate::common::{
    ZERO_FR, demand_page_witness, encrypt_pq_note_log, f, f128_from_le, f128_u128,
    log_fields_to_cells, pack_f128_cells_to_fields, sponsored_fpc_unit,
};
use crate::harness::{ProofMetrics, hex_encode, prove_and_verify_with_program};

const VECTORS_JSON: &str = include_str!("../../../../fixtures/crypto-vectors/vectors.json");
const PY_TOKEN_TRANSFER: &str = include_str!("dsl/token_transfer.py");

const DEMO_NOW: u64 = 1_800_000_000;
const DEMO_CHAIN_ID: u64 = 1;
const DEMO_VERSION: u64 = 1;
const DEMO_GAS_LIMITS: [u32; 2] = [12_500, 750_000];
const DEMO_MAX_FEES: [u128; 2] = [1_000_000_000_000, 5_000_000_000_000];
const DEMO_MAX_FEE: u128 =
    12_500u128 * 1_000_000_000_000u128 + 750_000u128 * 5_000_000_000_000u128;

const DOM_ARGS: u64 = 1_936_159_329;
const DOM_ACCOUNT_SIGNED_MESSAGE: u64 = 1_836_278_625;
const DOM_PASSWORD: u64 = 1_936_941_424;

fn parse_hex_32(s: &str, name: &str) -> Result<[u8; 32], String> {
    let hex = s.strip_prefix("0x").unwrap_or(s);
    if hex.len() != 64 {
        return Err(format!("{name}: expected 64 hex chars, got {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|e| format!("{name}: invalid hex at byte {i}: {e}"))?;
    }
    Ok(out)
}

fn token_secrets() -> Result<([u8; 32], [u8; 32]), String> {
    static SECRETS: OnceLock<Result<([u8; 32], [u8; 32]), String>> = OnceLock::new();
    match SECRETS.get_or_init(|| {
        let v: Value =
            serde_json::from_str(VECTORS_JSON).map_err(|e| format!("parse vectors.json: {e}"))?;
        let tok = &v["token"];
        let alice_hex = tok["alice_secret_hex"]
            .as_str()
            .ok_or_else(|| "vectors.json missing token.alice_secret_hex".to_string())?;
        let bob_hex = tok["bob_secret_hex"]
            .as_str()
            .ok_or_else(|| "vectors.json missing token.bob_secret_hex".to_string())?;
        Ok((
            parse_hex_32(alice_hex, "token.alice_secret_hex")?,
            parse_hex_32(bob_hex, "token.bob_secret_hex")?,
        ))
    }) {
        Ok(pair) => Ok(*pair),
        Err(err) => Err(err.clone()),
    }
}

fn token_transfer_src() -> String {
    let (k_map0, k_map1) = f128_cells_lit(&pq1::domain_key(names::PUBLIC_STORAGE_MAP_SLOT));
    let (k_nhi0, k_nhi1) = f128_cells_lit(&pq1::domain_key(names::NOTE_HASH_INNER));
    let (k_snh0, k_snh1) = f128_cells_lit(&pq1::domain_key(names::SILOED_NOTE_HASH));
    let (k_unh0, k_unh1) = f128_cells_lit(&pq1::domain_key(names::UNIQUE_NOTE_HASH));
    let (k_nhn0, k_nhn1) = f128_cells_lit(&pq1::domain_key(names::NOTE_HASH_NODE));
    let (k_nnf0, k_nnf1) = f128_cells_lit(&pq1::domain_key(names::NOTE_NULLIFIER));
    format!(
        r#"
BALANCES_SLOT = {BALANCES_SLOT}
HF_NOTE_HASH = {HF_NOTE_HASH}
EC_EMIT_NULL = {ECALL_EMIT_NULLIFIER}
EC_EMIT_NOTE = {ECALL_EMIT_NOTE}
EC_GET_ANCHOR = {ECALL_GET_ANCHOR_FIELD}
EC_EMIT_LOG = {ECALL_EMIT_LOG}
EC_VALIDATE_KEY = {ECALL_VALIDATE_KEY}
EC_RET_BUF = {ECALL_RETURN_BUFFER}
K_MAP_0 = {k_map0}
K_MAP_1 = {k_map1}
K_NHI_0 = {k_nhi0}
K_NHI_1 = {k_nhi1}
K_SNH_0 = {k_snh0}
K_SNH_1 = {k_snh1}
K_UNH_0 = {k_unh0}
K_UNH_1 = {k_unh1}
K_NHN_0 = {k_nhn0}
K_NHN_1 = {k_nhn1}
K_NNF_0 = {k_nnf0}
K_NNF_1 = {k_nnf1}
{PY_TOKEN_TRANSFER}
"#
    )
}

static TOKEN_TRANSFER_UNIT: LazyLock<PagedProgram> =
    LazyLock::new(|| compile_paged_contract("pq_token_transfer", &token_transfer_src(), PAGE_LOG));

static TOKEN_KERNEL_PROG: LazyLock<Program> = LazyLock::new(|| {
    let us = mike_units();
    kernel_program_for_units(&[&us.acct_signed, sponsored_fpc_unit(), token_transfer_unit()])
});

pub fn token_transfer_unit() -> &'static PagedProgram {
    &TOKEN_TRANSFER_UNIT
}

pub fn token_program() -> &'static Program {
    &TOKEN_KERNEL_PROG
}

/// Parameters for Scenario 1 (PQ Private Token Transfer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenTransferParams {
    pub initial_balance: u64,
    pub amount: u64,
    pub recipient_seed: u64,
}

impl Default for TokenTransferParams {
    fn default() -> Self {
        Self {
            initial_balance: 1000,
            amount: 250,
            recipient_seed: 0,
        }
    }
}

/// Result and proof metrics for Scenario 1 (PQ Private Token Transfer).
#[derive(Clone, Debug)]
pub struct TokenTransferResult {
    pub metrics: ProofMetrics,
    pub initial_balance: u64,
    pub amount: u64,
    pub change: u64,
    pub recipient_note_hash: String,
    pub change_note_hash: String,
    pub spend_nullifier: String,
    pub sender_pk_hex: String,
}

/// Adversarial fault injected into a token transfer witness for negative testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFault {
    None,
    /// Flip 1 bit in the sender's `leanSPHINCS` (`SLH-DSA-Keccak256-128s`) signature.
    FlipSphincsSigBit,
    /// Flip 1 bit in the height-42 `note_hash_tree` sibling witness of the spent token note.
    BadNoteMerkleSibling,
}

/// Prepared transaction artifacts (exported for tests checking logs/negative cases).
pub struct PreparedTokenTx {
    pub program: Program,
    pub prepared: PreparedTransfer,
    pub initial_balance: u64,
    pub amount: u64,
    pub change: u64,
    pub recipient_note_hash: String,
    pub change_note_hash: String,
    pub spend_nullifier: String,
    pub sender_pk_hex: String,
    pub sender_addr: Field,
    pub recipient_addr: Field,
    pub token_addr: Field,
    pub shared_secret: Field,
    pub self_log_secret: Field,
    pub total_pages: usize,
    pub active_pages: usize,
}

fn words(x: Field) -> Vec<F128> {
    x.as_chunks::<4>()
        .0
        .iter()
        .map(|w| f(u32::from_le_bytes(*w) as u64))
        .collect()
}

fn label_hash(label: &str) -> Field {
    let mut h = keccak256::Hasher::new();
    h.update(b"aztec-pq-demo-token:");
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

fn keccak_raw_bytes_dom(dom: u64, data: &[u8]) -> Field {
    let mut cells = Vec::with_capacity(2 + data.len().div_ceil(16));
    cells.push(f(dom));
    cells.push(f(data.len() as u64));
    for chunk in data.chunks(16) {
        let mut buf = [0u8; 16];
        buf[..chunk.len()].copy_from_slice(chunk);
        cells.push(f128_from_le(&buf));
    }
    keccak_cells_rust(&cells)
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
    selector: Field,
    function_path: Vec<(Field, bool)>,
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

fn derive_contract_address(unit: &PagedProgram, meta: &ContractMetadata) -> Field {
    let mut st = StateWitness::default();
    let table = *GENESIS_PROTOCOL;
    let active = vec![true; unit.page_tree.n_real_pages];
    prepare_sparse_contracts_with_state(&mut st, &table, &[(unit, meta, active)], |_| {
        (GENESIS_PUBLIC.1.clone(), None)
    })
    .addresses[0]
}

fn token_note_inner(o: &Field, amt: u128, r0: &Field, r1: &Field) -> Field {
    let s = keyed_hash(names::PUBLIC_STORAGE_MAP_SLOT, &[fr_from_u64(BALANCES_SLOT), *o]);
    let d = keyed_hash(names::NOTE_HASH_INNER, &[s, *o, f128_u128_to_fr(amt), *r0]);
    keyed_hash(names::NOTE_HASH_INNER, &[d, *r1])
}

fn f128_u128_to_fr(v: u128) -> Field {
    let mut out = ZERO_FR;
    out[..16].copy_from_slice(&v.to_le_bytes());
    out
}

fn mint_settled(
    nullifier_tree: &mut IndexedMerkleTree,
    note_tree: &mut SparseMerkleTree,
    tag: &str,
    contract: Field,
    owner: Field,
    amt: u128,
) -> (Field, [Field; 2], Field, Field, u64) {
    let mut r0 = label_hash(&format!("{tag}_r0"));
    let mut r1 = label_hash(&format!("{tag}_r1"));
    r0[16..].fill(0);
    r1[16..].fill(0);
    let nf_init = label_hash(&format!("{tag}_init_nf"));
    nullifier_tree.insert_or_update(nf_init, ZERO_FR);
    let inner = token_note_inner(&owner, amt, &r0, &r1);
    let siloed = keyed_hash(names::SILOED_NOTE_HASH, &[contract, inner]);
    let nonce = keyed_hash(names::NOTE_HASH_NONCE, &[nf_init, siloed]);
    let unique = keyed_hash(names::UNIQUE_NOTE_HASH, &[nonce, siloed]);
    let idx = note_tree.append(unique);
    (inner, [r0, r1], nonce, unique, idx)
}

/// Build the lightweight 3-contract PQ Private Token Transfer witness and demand-page it.
pub fn prepare_token_transfer_with_fault(
    params: &TokenTransferParams,
    fault: TokenFault,
) -> Result<PreparedTokenTx, String> {
    if params.amount == 0 {
        return Err("transfer amount must be greater than zero".into());
    }
    if params.amount > params.initial_balance {
        return Err(format!(
            "insufficient balance: requested {} > available {}",
            params.amount, params.initial_balance
        ));
    }

    let (alice_secret, bob_secret) = token_secrets()?;
    let change = params.initial_balance - params.amount;
    let us = mike_units();
    let fpc_unit = sponsored_fpc_unit();
    let tok_unit = token_transfer_unit();

    // 1. Alice (leanSPHINCS account) derived from vectors.json `alice_secret_hex`.
    let alice_sk = SigningKey::from_seed(&alice_secret, Profile::Standard);
    let alice_pk = alice_sk.verifying_key().to_bytes().to_vec();
    let alice_k0 = keyed_hash(names::ACCOUNT_SPHINCS_PK, &sphincs_pk_fields(&alice_pk));
    let alice_nsk = keyed_hash(names::NPK_M, &[alice_secret]);
    let alice_ivs = label_hash("alice_ivs");

    let alice_paths = build_fn_tree(&[(SEL_ACCT_SIGNED, EntryAbi::Fixed.program_id(&us.acct_signed))]);
    let mut alice_meta = contract_meta_for(
        EntryAbi::Fixed,
        SEL_ACCT_SIGNED,
        alice_paths[0].clone(),
        label_hash("alice_salt"),
    );
    alice_meta.keys[0] = keyed_hash(names::NPK_M, &[alice_nsk]);
    alice_meta.keys[4] = alice_k0;

    // 2. Bob (recipient) derived from vectors.json `bob_secret_hex` + `params.recipient_seed`.
    let bob_seed_hash = keyed_hash(
        names::SECRET_HASH,
        &[bob_secret, fr_from_u64(params.recipient_seed)],
    );
    let bob_pwd_hash = keccak_raw_bytes_dom(DOM_PASSWORD, &bob_seed_hash);
    let bob_k0 = keyed_hash(names::ACCOUNT_PWD, &[bob_pwd_hash, ZERO_FR]);
    let bob_paths = build_fn_tree(&[(SEL_ACCT_PASS, EntryAbi::Fixed.program_id(&us.acct_pass))]);
    let mut bob_meta = contract_meta_for(
        EntryAbi::Fixed,
        SEL_ACCT_PASS,
        bob_paths[0].clone(),
        bob_seed_hash,
    );
    bob_meta.keys[0] = keyed_hash(names::NPK_M, &[bob_seed_hash]);
    bob_meta.keys[4] = bob_k0;

    // 3. SponsoredFPC + PrivateToken metadata & addresses.
    let fpc_paths = build_fn_tree(&[(SEL_FPC_PAY_FEE, EntryAbi::Buffer.program_id(fpc_unit))]);
    let fpc_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_FPC_PAY_FEE,
        fpc_paths[0].clone(),
        label_hash("sponsored_fpc_salt"),
    );

    let tok_paths = build_fn_tree(&[(SEL_TOKEN_TRANSFER, EntryAbi::Buffer.program_id(tok_unit))]);
    let tok_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_TOKEN_TRANSFER,
        tok_paths[0].clone(),
        label_hash("pq_tok_salt"),
    );

    let alice_addr = derive_contract_address(&us.acct_signed, &alice_meta);
    let bob_addr = derive_contract_address(&us.acct_pass, &bob_meta);
    let fpc_addr = derive_contract_address(fpc_unit, &fpc_meta);
    let tok_addr = derive_contract_address(tok_unit, &tok_meta);

    let protocol_table = *GENESIS_PROTOCOL;
    let protocol_contracts_hash = keyed_hash(names::PROTOCOL_CONTRACTS, &protocol_table);

    // Pre-agreed offchain secret between Alice and Bob (exact parity with v6 `arbitrary-secret` tagging).
    let shared_secret = keyed_hash(names::SECRET_HASH, &[alice_secret, bob_seed_hash]);
    let self_log_secret = keyed_hash(names::SELF_LOG_SECRET, &[alice_ivs, tok_addr]);

    // 4. Settled height-42 note_hash_tree containing Alice's 1000-token note.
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
    let l1_to_l2_tree = SparseMerkleTree::new(H_L1_TO_L2 as usize, names::L1_TO_L2_NODE);
    let archive_tree = SparseMerkleTree::new(H_ARCHIVE as usize, names::ARCHIVE_NODE);

    let (tok_in_inner, tok_in_rand, tok_in_nonce, tok_in_unique, tok_in_idx) = mint_settled(
        &mut nullifier_tree,
        &mut note_tree,
        "alice_tok_in",
        tok_addr,
        alice_addr,
        u128::from(params.initial_balance),
    );

    let mut header = [ZERO_FR; HEADER_FIELDS];
    header[HF_ARCHIVE] = archive_tree.root();
    header[HF_L1_TO_L2] = l1_to_l2_tree.root();
    header[HF_L1_TO_L2 + 1] = fr_from_u64(l1_to_l2_tree.next_index);
    header[HF_NOTE_HASH] = note_tree.root();
    header[HF_NULLIFIER] = nullifier_tree.root();
    header[HF_PUBLIC_DATA] = public_data_tree.root();
    header[12] = fr_from_u64(DEMO_CHAIN_ID);
    header[13] = fr_from_u64(DEMO_VERSION);
    header[14] = fr_from_u64(100);
    header[16] = fr_from_u64(DEMO_NOW);

    // 5. Prepare 3 Ring-1 contract units under fixed Ring-0 KERNEL_VK.
    let unit_specs = [
        (&us.acct_signed, &alice_meta),
        (fpc_unit, &fpc_meta),
        (tok_unit, &tok_meta),
    ];
    let loaded_units: Vec<_> = unit_specs
        .iter()
        .map(|&(u, m)| (u, m, vec![true; u.page_tree.n_real_pages]))
        .collect();
    let prog = token_program().clone();

    let mut state = StateWitness::default();
    let loaded = prepare_sparse_contracts_with_state(
        &mut state,
        &protocol_table,
        &loaded_units,
        |key| (public_data_tree.prove(key), None),
    );
    let total_pages = loaded.loaded_pages;

    let tx_salt = keyed_hash(
        names::SECRET_HASH,
        &[
            label_hash("tx_salt"),
            fr_from_u64(params.initial_balance ^ (params.amount << 1)),
        ],
    );
    let proto_nf = derive_protocol_nullifier(
        alice_addr,
        fr_from_u64(DEMO_CHAIN_ID),
        fr_from_u64(DEMO_VERSION),
        tx_salt,
    );

    let mut inp = sample_transfer_input();
    inp.chain_id = fr_from_u64(DEMO_CHAIN_ID);
    inp.version = fr_from_u64(DEMO_VERSION);
    inp.gas_limits = DEMO_GAS_LIMITS;
    inp.teardown_gas_limits = [0, 0];
    inp.max_fees_per_gas = DEMO_MAX_FEES;
    inp.max_priority_fees_per_gas = [0, 0];
    inp.protocol_contracts_hash = protocol_contracts_hash;
    inp.tx_salt = tx_salt;

    let requested_expiry = DEMO_NOW + 7_200;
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

    // 6. Build account calldata & real leanSPHINCS (SLH-DSA-Keccak256-128s) signature.
    let mut acct_args = Vec::with_capacity(19);
    acct_args.extend_from_slice(&fr_to_cells(&fpc_addr));
    acct_args.extend_from_slice(&fr_to_cells(&tok_addr));
    acct_args.extend_from_slice(&fr_to_cells(&SEL_TOKEN_TRANSFER));
    acct_args.push(f(isa::g_pow(3)));
    acct_args.extend_from_slice(&fr_to_cells(&bob_addr));
    acct_args.push(f(params.amount));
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
    let digest = keccak_cells_rust(&msg_in);

    let mut to_sign = [0u8; 36];
    to_sign[..4].copy_from_slice(b"acsm");
    to_sign[4..].copy_from_slice(&digest);
    let mut sig = alice_sk
        .sign(&to_sign)
        .map_err(|e| format!("leanSPHINCS signing failed: {e:?}"))?;
    assert_eq!(sig.len(), 5646);
    if fault == TokenFault::FlipSphincsSigBit {
        sig[0] ^= 1;
    }

    let mut pk_padded = [0u8; 48];
    pk_padded[..alice_pk.len()].copy_from_slice(&alice_pk);
    let pk_cells: Vec<F128> = pk_padded
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| f128_from_le(c))
        .collect();
    let mut sig_padded = vec![0u8; 353 * 16];
    sig_padded[..sig.len()].copy_from_slice(&sig);
    let sig_cells: Vec<F128> = sig_padded
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| f128_from_le(c))
        .collect();

    // 7. Replay Ring-0 side effects: SponsoredFPC -> END_SETUP -> PrivateToken::transfer.
    let mut replay = ReplayBuilder::new(proto_nf);
    let mut extra: Vec<(String, Vec<Vec<F128>>)> = vec![
        ("acct_args".into(), vec![acct_args]),
        ("sphincs_pk".into(), vec![pk_cells]),
        ("sphincs_sig".into(), vec![sig_cells]),
        ("fpc_fee".into(), vec![vec![f128_u128(DEMO_MAX_FEE), F128::ZERO]]),
    ];

    let call_slots: Vec<u64> = vec![1, 2];
    let key_owner = vec![vec![f(0)]];
    let master_secret = vec![words(alice_nsk)];

    // -- END_SETUP --
    replay.end_setup();

    // -- Token (slot 2) --
    let tok_sk = keyed_hash(names::NSK_APP, &[alice_nsk, tok_addr]);
    let tok_sn = keyed_hash(names::SILOED_NOTE_HASH, &[tok_addr, tok_in_inner]);
    let tok_un = keyed_hash(names::UNIQUE_NOTE_HASH, &[tok_in_nonce, tok_sn]);
    assert_eq!(tok_un, tok_in_unique);
    let tok_nf_in = keyed_hash(names::NOTE_NULLIFIER, &[tok_un, tok_sk]);
    let spend_nullifier = replay.emit_nullifier(tok_addr, tok_nf_in);

    let full_wit = note_tree.witness(tok_un, tok_in_idx);
    let idx0 = full_wit[0];
    let idx1 = full_wit[1];
    let mut tok_sibs = full_wit[2..].to_vec();
    assert_eq!(tok_sibs.len(), 2 * (H_NOTE_HASH as usize));
    if fault == TokenFault::BadNoteMerkleSibling {
        let [lo, hi] = tok_sibs[0].to_limbs();
        tok_sibs[0] = F128::new(lo ^ 1, hi);
    }

    let mut r_to0 = label_hash("tok_to0");
    let mut r_to1 = label_hash("tok_to1");
    let mut r_ch0 = label_hash("tok_ch0");
    let mut r_ch1 = label_hash("tok_ch1");
    for x in [&mut r_to0, &mut r_to1, &mut r_ch0, &mut r_ch1] {
        x[16..].fill(0);
    }

    let tok_wit = vec![
        f128_u128(u128::from(params.initial_balance)),
        fr_to_cells(&tok_in_rand[0])[0],
        fr_to_cells(&tok_in_rand[1])[0],
        fr_to_cells(&tok_in_nonce)[0],
        fr_to_cells(&tok_in_nonce)[1],
        idx0,
        idx1,
        f(change),
        fr_to_cells(&r_to0)[0],
        fr_to_cells(&r_to1)[0],
        fr_to_cells(&r_ch0)[0],
        fr_to_cells(&r_ch1)[0],
    ];
    extra.push(("tok_wit".into(), vec![tok_wit]));
    extra.push(("tok_sibs".into(), vec![tok_sibs]));

    let to_inner = token_note_inner(&bob_addr, u128::from(params.amount), &r_to0, &r_to1);
    let ch_inner = token_note_inner(&alice_addr, u128::from(change), &r_ch0, &r_ch1);
    let rec_unique = replay.emit_note(tok_addr, to_inner);
    let chg_unique = replay.emit_note(tok_addr, ch_inner);

    // 2 unconstrained off-circuit `pq-notes` Keccak-CTR+MAC encrypted logs (5 fields = 10 cells each).
    let rec_pt_fields = pack_f128_cells_to_fields(&[
        fr_to_cells(&bob_addr)[0],
        fr_to_cells(&bob_addr)[1],
        f(params.amount),
        fr_to_cells(&r_to0)[0],
        fr_to_cells(&r_to1)[0],
    ]);
    let rec_log_fields = encrypt_pq_note_log(tok_addr, shared_secret, 0, &rec_pt_fields);
    assert_eq!(rec_log_fields.len(), 5);
    replay.emit_log(tok_addr, &rec_log_fields, &[], Some(rec_unique));

    let chg_pt_fields = pack_f128_cells_to_fields(&[
        fr_to_cells(&alice_addr)[0],
        fr_to_cells(&alice_addr)[1],
        f(change),
        fr_to_cells(&r_ch0)[0],
        fr_to_cells(&r_ch1)[0],
    ]);
    let chg_log_fields = encrypt_pq_note_log(tok_addr, self_log_secret, 0, &chg_pt_fields);
    assert_eq!(chg_log_fields.len(), 5);
    replay.emit_log(tok_addr, &chg_log_fields, &[], Some(chg_unique));

    extra.push((
        "tok_pq_log".into(),
        vec![
            log_fields_to_cells(&rec_log_fields),
            log_fields_to_cells(&chg_log_fields),
        ],
    ));
    extra.push(("master_secret".into(), master_secret));
    extra.push(("key_owner".into(), key_owner));

    let g0_5 = replay.groups(false);
    let replay_w = replay.finish(&mut state);
    let mut groups: Vec<Vec<Item>> = vec![Vec::new(); N_GROUPS];
    groups[..6].clone_from_slice(&g0_5);

    let tx_env: TxEnvelope = build_tx_envelope_with_expiry(
        &inp,
        0,
        header,
        fpc_addr,
        (requested_expiry, requested_expiry),
        proto_nf,
        groups,
    );

    let mut streams = replay_w;
    streams.extend(extra);
    let geom = loaded.geometry(17);
    let mut witness = loaded.into_witness(geom, &call_slots, &tx_env, state, streams);

    let (total_pages, active_pages) = if fault == TokenFault::None {
        demand_page_witness(
            &prog,
            &protocol_table,
            &unit_specs,
            &mut witness,
            geom.1,
            &tx_env.digest,
            total_pages,
            "token transfer",
        )?
    } else {
        let _ = experimental_lean_vm_core::cpu::execute(
            &prog,
            &witness,
            fr_to_cells(&tx_env.digest),
        )
        .map_err(|e| format!("token transfer execute rejected fault {fault:?}: {e:?}"))?;
        (total_pages, total_pages)
    };

    let prepared = finish_prepared(
        witness,
        tx_env,
        [alice_addr, fpc_addr, tok_addr, ZERO_FR],
        tx_ctx,
    );

    Ok(PreparedTokenTx {
        program: prog,
        prepared,
        initial_balance: params.initial_balance,
        amount: params.amount,
        change,
        recipient_note_hash: hex_encode(&rec_unique),
        change_note_hash: hex_encode(&chg_unique),
        spend_nullifier: hex_encode(&spend_nullifier),
        sender_pk_hex: hex_encode(&alice_pk),
        sender_addr: alice_addr,
        recipient_addr: bob_addr,
        token_addr: tok_addr,
        shared_secret,
        self_log_secret,
        total_pages,
        active_pages,
    })
}

/// Execute Scenario 1 with an explicit [`TokenFault`] (for negative testing).
pub fn execute_token_transfer_with_fault(
    params: &TokenTransferParams,
    fault: TokenFault,
) -> Result<(), String> {
    prepare_token_transfer_with_fault(params, fault).map(|_| ())
}

/// Prove and independently verify Scenario 1 (PQ Private Token Transfer) under fixed `KERNEL_VK`.
pub fn prove_token_transfer(
    params: &TokenTransferParams,
    log_inv_rate: usize,
    zk: bool,
) -> Result<TokenTransferResult, String> {
    let tx = prepare_token_transfer_with_fault(params, TokenFault::None)?;
    let metrics = prove_and_verify_with_program(&tx.program, &tx.prepared, log_inv_rate, zk)?;
    if metrics.mulmod_rows != 0 {
        return Err(format!(
            "expected OP_MULMOD == 0 for PQ token transfer, got {}",
            metrics.mulmod_rows
        ));
    }

    Ok(TokenTransferResult {
        metrics,
        initial_balance: tx.initial_balance,
        amount: tx.amount,
        change: tx.change,
        recipient_note_hash: tx.recipient_note_hash,
        change_note_hash: tx.change_note_hash,
        spend_nullifier: tx.spend_nullifier,
        sender_pk_hex: tx.sender_pk_hex,
    })
}
