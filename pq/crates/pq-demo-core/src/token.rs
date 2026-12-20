//! Scenario 1: PQ Private Token Transfer under fixed Ring-0 `KERNEL_VK`.
//!
//! Executes the privacy-preserving 4-contract `mike_units()` call graph (offchain-agreed secret
//! route, `tok_hs_mode: known = 1, seq_idx = 0`):
//! 1. `acct_signed` (`EntryAbi::Fixed`, verbatim `leansphincs.py` / `SLH-DSA-Keccak256-128s`)
//! 2. `fpc_pay` (`EntryAbi::Buffer`, `ECALL_SET_FEE_PAYER`, height-42 Fee Juice Merkle proof, `ECALL_END_SETUP`)
//! 3. `tok_xfer` (`EntryAbi::Buffer`, reused verbatim from `aztec-zkvm` `mike_units()`:
//!    height-42 note Merkle proof, 128-bit balance conservation, spend nullifier, recipient &
//!    change notes, sequence nullifier, `ECALL_EMIT_LOG` AES-256-CBC encrypted note logs)
//! 4. `hs_val` (`EntryAbi::Buffer`, validates a pre-settled offchain-agreed `HandshakeNote`,
//!    checks domain-separated `(sh_tok, so_tok)` bound to `tok_xfer`, rotates the note, and emits
//!    an AES-256-CBC self-log)
//!
//! ## Privacy Fix (§8.10)
//! Rather than calling `hs_new` (which emits a recipient-revealing
//! `HANDSHAKE_DISCOVERY_TAG(bob_addr)` log derived solely from `(hs_addr, bob_addr)`), this
//! scenario uses `tok_xfer`'s `known = 1` offchain-agreed secret route (`hs_val` with a
//! pre-settled `HandshakeNote`). **Zero** `HANDSHAKE_DISCOVERY_TAG(bob_addr)` discovery logs are
//! emitted on-chain, while recipient and change notes remain AES-256-CBC encrypted.
//!
//! ## Verbatim `aztec-zkvm` `mike_units()` Enforcement & Host Checks
//! Because `aztec-zkvm` is reused read-only/verbatim:
//! - `tok_xfer` enforces `sum(inputs) >= amount` (`borrow == 0` in 128-bit subtraction), NOT
//!   `amount > 0` in-circuit. **This host enforces `params.amount > 0`** in
//!   [`prepare_token_transfer_with_fault`].
//! - `tok_xfer` does NOT bind `hsw[1..2]` (`hs_addr`) to an immutable or protocol-committed
//!   `HandshakeRegistry` address in-circuit: in `known = 1, seq_idx = 0` mode it invokes the
//!   witness-supplied `hs_addr` via `ECALL_CALL_BUFFER` targeting `SEL_HS_VALIDATE` (and in
//!   `seq_idx > 0` mode `tok_hs_check_nf` does not reference `hs_addr` at all). This host pins
//!   `hs_addr` to the derived `HandshakeRegistry` (`hs_val`) contract address.
//! - `hs_val` enforces that the spent `HandshakeNote` matches `(sender, recipient)` and that
//!   `(sh_tok, so_tok)` match the domain-separated hashes of the note's secrets bound to `caller`
//!   (`tok_addr`).
//!
//! Uses pure-Rust FIPS-202 (on `keccak256::keccak_f`), FIPS-203 ML-KEM-768 (`keygen_ek` +
//! `encaps_deterministic`, run offchain only to derive the pre-agreed shared secret), and
//! FIPS-197 AES-256-CBC so it compiles cleanly on both `x86_64` and `wasm32-unknown-unknown`
//! with zero extra crate dependencies and `OP_MULMOD == 0`.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use isa::Program;
use leansphincs::{Profile, SigningKey};
use node_verifier::v3::{HEADER_FIELDS, Item, N_GROUPS};
use pq1::names;
use primitives::field::F128;
use ring_kernel::kernel::kernel_program_for_units;
use ring_kernel::mike_bench::dsl::{
    BALANCES_SLOT, HANDSHAKES_SLOT, MLKEM_PK_BYTES, SEL_ACCT_PASS, SEL_ACCT_SIGNED,
    SEL_FPC_PAY_FEE, SEL_HS_HANDSHAKE, SEL_HS_VALIDATE, SEL_TOKEN_TRANSFER, mike_units,
};
use ring_kernel::replay::ReplayBuilder;
use ring_kernel::state::{Field, GENESIS_PROTOCOL, IndexedProof, PublicDataProof, StateWitness};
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

use crate::harness::{ProofMetrics, hex_encode, prove_and_verify_with_program};

const VECTORS_JSON: &str = include_str!("../../../../fixtures/crypto-vectors/vectors.json");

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

/// Deterministic sender/recipient secrets loaded from `fixtures/crypto-vectors/vectors.json`
/// via `include_str!` (WASM-safe, zero runtime filesystem access).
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
const ZERO_FR: Field = [0u8; 32];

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

/// Prepared transaction artifacts (exported for tests checking logs/ML-KEM/negative cases).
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
    pub hs_addr: Field,
    pub recipient_mlkem_seed: [u8; 64],
    pub recipient_mlkem_ek: Vec<u8>,
    pub mlkem_ct: [u8; 1088],
    pub mlkem_shared: [u8; 32],
    pub alice_ivs: Field,
    pub total_pages: usize,
    pub active_pages: usize,
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust FIPS-202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// Built directly on `keccak256::keccak_f` (zero extra deps, WASM-safe).
// ---------------------------------------------------------------------------

mod fips202 {
    use keccak256::{STATE_LANES, keccak_f};

    fn absorb_and_finalize(data: &[u8], rate: usize, suffix: u8, out: &mut [u8]) {
        let mut st = [0u64; STATE_LANES];
        let mut buf = [0u8; 200];
        let mut pos = 0usize;
        for &b in data {
            buf[pos] = b;
            pos += 1;
            if pos == rate {
                for i in 0..(rate / 8) {
                    st[i] ^= u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
                }
                keccak_f(&mut st);
                buf = [0u8; 200];
                pos = 0;
            }
        }
        buf[pos] ^= suffix;
        buf[rate - 1] ^= 0x80;
        for i in 0..(rate / 8) {
            st[i] ^= u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
        }
        keccak_f(&mut st);

        let mut written = 0usize;
        while written < out.len() {
            let mut blk = [0u8; 200];
            for i in 0..(rate / 8) {
                blk[8 * i..8 * i + 8].copy_from_slice(&st[i].to_le_bytes());
            }
            let take = rate.min(out.len() - written);
            out[written..written + take].copy_from_slice(&blk[..take]);
            written += take;
            if written < out.len() {
                keccak_f(&mut st);
            }
        }
    }

    pub fn sha3_256(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        absorb_and_finalize(data, 136, 0x06, &mut out);
        out
    }

    pub fn sha3_512(data: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        absorb_and_finalize(data, 72, 0x06, &mut out);
        out
    }

    pub fn shake256(data: &[u8], out: &mut [u8]) {
        absorb_and_finalize(data, 136, 0x1f, out);
    }

    pub struct Shake128 {
        st: [u64; STATE_LANES],
        blk: [u8; 168],
        pos: usize,
    }

    impl Shake128 {
        pub fn new(input: &[u8]) -> Self {
            const RATE: usize = 168;
            let mut st = [0u64; STATE_LANES];
            let mut buf = [0u8; RATE];
            let mut pos = 0usize;
            for &b in input {
                buf[pos] = b;
                pos += 1;
                if pos == RATE {
                    for i in 0..(RATE / 8) {
                        st[i] ^= u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
                    }
                    keccak_f(&mut st);
                    buf = [0u8; RATE];
                    pos = 0;
                }
            }
            buf[pos] ^= 0x1f;
            buf[RATE - 1] ^= 0x80;
            for i in 0..(RATE / 8) {
                st[i] ^= u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().unwrap());
            }
            keccak_f(&mut st);
            let mut blk = [0u8; RATE];
            for i in 0..(RATE / 8) {
                blk[8 * i..8 * i + 8].copy_from_slice(&st[i].to_le_bytes());
            }
            Self { st, blk, pos: 0 }
        }

        pub fn squeeze(&mut self, out: &mut [u8]) {
            const RATE: usize = 168;
            for b in out.iter_mut() {
                if self.pos == RATE {
                    keccak_f(&mut self.st);
                    for i in 0..(RATE / 8) {
                        self.blk[8 * i..8 * i + 8].copy_from_slice(&self.st[i].to_le_bytes());
                    }
                    self.pos = 0;
                }
                *b = self.blk[self.pos];
                self.pos += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust FIPS-203 ML-KEM-768 (`keygen_ek` + `encaps_deterministic`)
// Byte-identical to `ml_kem 0.3.7` and Ring-1 verbatim `ml_kem.py`.
// ---------------------------------------------------------------------------

mod mlkem768 {
    use super::fips202;

    const Q: u16 = 3329;
    const N: usize = 256;
    const K: usize = 3;

    type Poly = [u16; N];

    const fn add_mod(a: u16, b: u16) -> u16 {
        let s = a + b;
        if s >= Q { s - Q } else { s }
    }

    const fn sub_mod(a: u16, b: u16) -> u16 {
        if a >= b { a - b } else { a + Q - b }
    }

    const fn mul_mod(a: u16, b: u16) -> u16 {
        ((a as u32 * b as u32) % (Q as u32)) as u16
    }

    const fn pow_mod(mut base: u16, mut exp: u32) -> u16 {
        let mut r = 1u16;
        while exp > 0 {
            if exp & 1 == 1 {
                r = mul_mod(r, base);
            }
            base = mul_mod(base, base);
            exp >>= 1;
        }
        r
    }

    const fn bit_rev_7(x: usize) -> u32 {
        let mut r = 0usize;
        let mut i = 0;
        while i < 7 {
            r = (r << 1) | ((x >> i) & 1);
            i += 1;
        }
        r as u32
    }

    const ZETAS: [u16; 128] = {
        let mut z = [0u16; 128];
        let mut i = 0;
        while i < 128 {
            z[i] = pow_mod(17, bit_rev_7(i));
            i += 1;
        }
        z
    };

    const GAMMAS: [u16; 128] = {
        let mut g = [0u16; 128];
        let mut i = 0;
        while i < 128 {
            g[i] = pow_mod(17, 2 * bit_rev_7(i) + 1);
            i += 1;
        }
        g
    };

    fn ntt(f: &mut Poly) {
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[k];
                k += 1;
                for j in start..start + len {
                    let t = mul_mod(zeta, f[j + len]);
                    f[j + len] = sub_mod(f[j], t);
                    f[j] = add_mod(f[j], t);
                }
                start += 2 * len;
            }
            len /= 2;
        }
    }

    fn inv_ntt(f: &mut Poly) {
        let mut k = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[k];
                k -= 1;
                for j in start..start + len {
                    let t = f[j];
                    f[j] = add_mod(t, f[j + len]);
                    f[j + len] = mul_mod(zeta, sub_mod(f[j + len], t));
                }
                start += 2 * len;
            }
            len *= 2;
        }
        for x in f.iter_mut() {
            *x = mul_mod(*x, 3303);
        }
    }

    fn multiply_ntts(a: &Poly, b: &Poly) -> Poly {
        let mut c = [0u16; N];
        for i in 0..128 {
            let a0 = a[2 * i];
            let a1 = a[2 * i + 1];
            let b0 = b[2 * i];
            let b1 = b[2 * i + 1];
            let g = GAMMAS[i];
            c[2 * i] = add_mod(mul_mod(a0, b0), mul_mod(mul_mod(a1, b1), g));
            c[2 * i + 1] = add_mod(mul_mod(a0, b1), mul_mod(a1, b0));
        }
        c
    }

    fn add_poly(a: &Poly, b: &Poly) -> Poly {
        std::array::from_fn(|i| add_mod(a[i], b[i]))
    }

    fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> Poly {
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(rho);
        seed[32] = col;
        seed[33] = row;
        let mut xof = fips202::Shake128::new(&seed);
        let mut a = [0u16; N];
        let mut j = 0usize;
        let mut buf = [0u8; 3];
        while j < N {
            xof.squeeze(&mut buf);
            let d1 = (buf[0] as u16) | (((buf[1] as u16) & 0x0f) << 8);
            let d2 = ((buf[1] as u16) >> 4) | ((buf[2] as u16) << 4);
            if d1 < Q {
                a[j] = d1;
                j += 1;
            }
            if d2 < Q && j < N {
                a[j] = d2;
                j += 1;
            }
        }
        a
    }

    fn sample_cbd2(sigma: &[u8; 32], n: u8) -> Poly {
        let mut input = [0u8; 33];
        input[..32].copy_from_slice(sigma);
        input[32] = n;
        let mut b = [0u8; 128];
        fips202::shake256(&input, &mut b);
        let mut f = [0u16; N];
        for (i, coeff) in f.iter_mut().enumerate() {
            let bit_base = 4 * i;
            let bit = |off: usize| -> u16 {
                let p = bit_base + off;
                ((b[p / 8] >> (p % 8)) & 1) as u16
            };
            let x = bit(0) + bit(1);
            let y = bit(2) + bit(3);
            *coeff = sub_mod(x, y);
        }
        f
    }

    fn compress(x: u16, d: u32) -> u16 {
        let mask = (1u32 << d) - 1;
        let num = ((x as u32) << (d + 1)) + (Q as u32);
        ((num / (2 * Q as u32)) & mask) as u16
    }

    fn byte_encode(f: &Poly, d: usize, out: &mut [u8]) {
        out.fill(0);
        for (i, &val) in f.iter().enumerate() {
            let mut a = val;
            for j in 0..d {
                let pos = i * d + j;
                out[pos / 8] |= ((a & 1) as u8) << (pos % 8);
                a >>= 1;
            }
        }
    }

    fn byte_decode_12(bytes: &[u8]) -> Result<Poly, String> {
        let mut f = [0u16; N];
        for (i, coeff) in f.iter_mut().enumerate() {
            let mut val = 0u16;
            for j in 0..12 {
                let pos = i * 12 + j;
                val |= (((bytes[pos / 8] >> (pos % 8)) & 1) as u16) << j;
            }
            if val >= Q {
                return Err("ML-KEM-768 encapsulation key coefficient >= q".into());
            }
            *coeff = val;
        }
        Ok(f)
    }

    fn byte_decode_1(bytes: &[u8; 32]) -> Poly {
        let mut f = [0u16; N];
        for (i, coeff) in f.iter_mut().enumerate() {
            let bit = ((bytes[i / 8] >> (i % 8)) & 1) as u16;
            *coeff = bit * 1665;
        }
        f
    }

    /// Derive FIPS-203 ML-KEM-768 encapsulation key `ek` (1,184 bytes) from 32-byte seed `d`.
    pub fn keygen_ek(d: &[u8; 32]) -> [u8; 1184] {
        let mut gk = [0u8; 33];
        gk[..32].copy_from_slice(d);
        gk[32] = K as u8;
        let g = fips202::sha3_512(&gk);
        let rho: [u8; 32] = g[..32].try_into().unwrap();
        let sigma: [u8; 32] = g[32..].try_into().unwrap();

        let mut s_hat: [Poly; K] = std::array::from_fn(|i| {
            let mut p = sample_cbd2(&sigma, i as u8);
            ntt(&mut p);
            p
        });
        let e_hat: [Poly; K] = std::array::from_fn(|i| {
            let mut p = sample_cbd2(&sigma, (K + i) as u8);
            ntt(&mut p);
            p
        });
        let _ = &mut s_hat;

        let mut t_hat = e_hat;
        for i in 0..K {
            for j in 0..K {
                let aij = sample_ntt(&rho, j as u8, i as u8);
                let prod = multiply_ntts(&aij, &s_hat[j]);
                t_hat[i] = add_poly(&t_hat[i], &prod);
            }
        }

        let mut ek = [0u8; 1184];
        for i in 0..K {
            byte_encode(&t_hat[i], 12, &mut ek[384 * i..384 * (i + 1)]);
        }
        ek[1152..].copy_from_slice(&rho);
        ek
    }

    /// Deterministic FIPS-203 ML-KEM-768 encapsulation: `(ek, m) -> (ciphertext[1088], shared[32])`.
    pub fn encaps_deterministic(ek: &[u8; 1184], m: &[u8; 32]) -> Result<([u8; 1088], [u8; 32]), String> {
        let h_ek = fips202::sha3_256(ek);
        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(m);
        g_in[32..].copy_from_slice(&h_ek);
        let g = fips202::sha3_512(&g_in);
        let k_shared: [u8; 32] = g[..32].try_into().unwrap();
        let r_coins: [u8; 32] = g[32..].try_into().unwrap();

        let t_hat: [Poly; K] = [
            byte_decode_12(&ek[0..384])?,
            byte_decode_12(&ek[384..768])?,
            byte_decode_12(&ek[768..1152])?,
        ];
        let rho: [u8; 32] = ek[1152..].try_into().unwrap();

        let r_hat: [Poly; K] = std::array::from_fn(|j| {
            let mut p = sample_cbd2(&r_coins, j as u8);
            ntt(&mut p);
            p
        });

        let mut ct = [0u8; 1088];
        for i in 0..K {
            let mut acc = [0u16; N];
            for j in 0..K {
                // A_hat^T[i][j] = SampleNTT(rho || i || j)
                let aji = sample_ntt(&rho, i as u8, j as u8);
                let prod = multiply_ntts(&aji, &r_hat[j]);
                acc = add_poly(&acc, &prod);
            }
            inv_ntt(&mut acc);
            let e1 = sample_cbd2(&r_coins, (K + i) as u8);
            let mut u_c = [0u16; N];
            for t in 0..N {
                u_c[t] = compress(add_mod(acc[t], e1[t]), 10);
            }
            byte_encode(&u_c, 10, &mut ct[320 * i..320 * (i + 1)]);
        }

        let mut v_hat = [0u16; N];
        for j in 0..K {
            let prod = multiply_ntts(&t_hat[j], &r_hat[j]);
            v_hat = add_poly(&v_hat, &prod);
        }
        inv_ntt(&mut v_hat);
        let e2 = sample_cbd2(&r_coins, (2 * K) as u8);
        let mu = byte_decode_1(m);
        let mut v_c = [0u16; N];
        for t in 0..N {
            v_c[t] = compress(add_mod(add_mod(v_hat[t], e2[t]), mu[t]), 4);
        }
        byte_encode(&v_c, 4, &mut ct[960..1088]);

        Ok((ct, k_shared))
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust FIPS-197 AES-256-CBC + PKCS#7 (zero extra deps, WASM-safe).
// Matches `aes`/`cbc` crates and Ring-1 verbatim `aes.py`.
// ---------------------------------------------------------------------------

mod aes256_cbc {
    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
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
                t = [SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
                t[0] ^= RCON[i / 8 - 1];
            } else if i % 8 == 4 {
                t = [SBOX[t[0] as usize], SBOX[t[1] as usize], SBOX[t[2] as usize], SBOX[t[3] as usize]];
            }
            w[i] = std::array::from_fn(|j| w[i - 8][j] ^ t[j]);
        }
        std::array::from_fn(|r| {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            rk
        })
    }

    fn encrypt_block(rk: &[[u8; 16]; 15], block: &[u8; 16]) -> [u8; 16] {
        let mut s: [u8; 16] = std::array::from_fn(|i| block[i] ^ rk[0][i]);
        for round in 1..15 {
            // SubBytes
            for b in s.iter_mut() {
                *b = SBOX[*b as usize];
            }
            // ShiftRows
            let t = s;
            s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
            s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
            s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
            // MixColumns (rounds 1..=13)
            if round < 14 {
                for c in 0..4 {
                    let i = 4 * c;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let u = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ u ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ u ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ u ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ u ^ xtime(a3 ^ a0);
                }
            }
            // AddRoundKey
            for i in 0..16 {
                s[i] ^= rk[round][i];
            }
        }
        s
    }

    pub fn encrypt_cbc_pkcs7(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let rk = key_expansion(key);
        let pad_len = 16 - (plaintext.len() % 16);
        let mut buf = Vec::with_capacity(plaintext.len() + pad_len);
        buf.extend_from_slice(plaintext);
        buf.resize(plaintext.len() + pad_len, pad_len as u8);

        let mut prev = *iv;
        let mut out = Vec::with_capacity(buf.len());
        for chunk in buf.as_chunks::<16>().0 {
            let x: [u8; 16] = std::array::from_fn(|i| chunk[i] ^ prev[i]);
            let ct = encrypt_block(&rk, &x);
            out.extend_from_slice(&ct);
            prev = ct;
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Minimal sparse Merkle trees & encoding helpers (mirroring `mike_bench/world.rs`).
// ---------------------------------------------------------------------------

#[inline]
fn f(v: u64) -> F128 {
    F128::new(v, 0)
}

#[inline]
fn f128_u128(v: u128) -> F128 {
    F128::new(v as u64, (v >> 64) as u64)
}

fn fr_from_u128(v: u128) -> Field {
    let mut out = ZERO_FR;
    out[..16].copy_from_slice(&v.to_le_bytes());
    out
}

fn f128_from_le(b: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
    )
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
    selector: [u8; 32],
    function_path: Vec<([u8; 32], bool)>,
    protocol_address: u8,
    salt: Field,
) -> ContractMetadata {
    ContractMetadata {
        entry_abi,
        selector,
        function_path,
        original_class_id: None,
        protocol_address,
        artifact_hash: fr_from_u64(0xAA01),
        public_bytecode_commitment: fr_from_u64(0xBB01),
        salt,
        init_hash: fr_from_u64(0xCC01),
        deployer: ZERO_FR,
        immutables_hash: fr_from_u64(0xDD01),
        keys: [ZERO_FR; 6],
    }
}

fn derive_contract_address(unit: &isa::PagedProgram, m: &ContractMetadata) -> Field {
    let prog_id = m.entry_abi.program_id(unit);
    let mut cur = keyed_hash(names::PRIVATE_FUNCTION_LEAF, &[m.selector, prog_id]);
    for &(sib, right_child) in &m.function_path {
        let (l, r) = if right_child { (sib, cur) } else { (cur, sib) };
        cur = keyed_hash(names::PRIVATE_FUNCTIONS_NODE, &[l, r]);
    }
    let cid = keyed_hash(
        names::CONTRACT_CLASS_ID,
        &[m.artifact_hash, cur, m.public_bytecode_commitment],
    );
    let sih = keyed_hash(
        names::SALTED_INITIALIZATION_HASH,
        &[m.salt, m.init_hash, m.deployer, m.immutables_hash],
    );
    let orig_cid = m.original_class_id.unwrap_or(cid);
    let pa = keyed_hash(names::PARTIAL_ADDRESS, &[orig_cid, sih]);
    let pkh = keyed_hash(names::PUBLIC_KEYS_HASH, &m.keys);
    keyed_hash(names::CONTRACT_ADDRESS, &[pkh, pa])
}

struct SparseMerkleTree {
    height: usize,
    node_dom: &'static str,
    defaults: Vec<Field>,
    levels: Vec<HashMap<u64, Field>>,
    next_index: u64,
}

impl SparseMerkleTree {
    fn new(height: usize, node_dom: &'static str) -> Self {
        let mut defaults = Vec::with_capacity(height + 1);
        defaults.push(ZERO_FR);
        for lvl in 0..height {
            defaults.push(keyed_hash(node_dom, &[defaults[lvl], defaults[lvl]]));
        }
        Self {
            height,
            node_dom,
            defaults,
            levels: vec![HashMap::new(); height + 1],
            next_index: 0,
        }
    }

    fn root(&self) -> Field {
        *self.levels[self.height].get(&0).unwrap_or(&self.defaults[self.height])
    }

    fn set(&mut self, index: u64, value: Field) {
        self.levels[0].insert(index, value);
        let mut idx = index;
        for lvl in 0..self.height {
            let parent = idx >> 1;
            let l = *self.levels[lvl].get(&(2 * parent)).unwrap_or(&self.defaults[lvl]);
            let r = *self.levels[lvl].get(&(2 * parent + 1)).unwrap_or(&self.defaults[lvl]);
            self.levels[lvl + 1].insert(parent, keyed_hash(self.node_dom, &[l, r]));
            idx = parent;
        }
    }

    fn append(&mut self, value: Field) -> u64 {
        let idx = self.next_index;
        self.set(idx, value);
        self.next_index += 1;
        idx
    }

    fn siblings(&self, index: u64) -> Vec<Field> {
        (0..self.height)
            .map(|lvl| {
                *self.levels[lvl]
                    .get(&((index >> lvl) ^ 1))
                    .unwrap_or(&self.defaults[lvl])
            })
            .collect()
    }

    fn witness(&self, leaf: Field, index: u64) -> Vec<F128> {
        let sibs = self.siblings(index);
        let mut out = Vec::with_capacity(2 + 2 * self.height);
        out.push(f(index));
        out.push(F128::ZERO);
        let mut cur = leaf;
        for (lvl, s) in sibs.iter().enumerate() {
            out.extend_from_slice(&fr_to_cells(s));
            let (l, r) = if ((index >> lvl) & 1) == 0 {
                (cur, *s)
            } else {
                (*s, cur)
            };
            cur = keyed_hash(self.node_dom, &[l, r]);
        }
        assert_eq!(cur, self.root(), "Merkle witness root mismatch");
        out
    }
}

#[derive(Clone)]
struct IndexedEntry {
    key: Field,
    value: Field,
    next_key: Field,
    next_index: u64,
}

fn rev_key(k: &Field) -> [u8; 32] {
    let mut r = *k;
    r.reverse();
    r
}

struct IndexedMerkleTree {
    leaf_dom: &'static str,
    tree: SparseMerkleTree,
    entries: Vec<IndexedEntry>,
    sorted_keys: BTreeMap<[u8; 32], usize>,
}

impl IndexedMerkleTree {
    fn new(height: usize, leaf_dom: &'static str, node_dom: &'static str, prefill_low_128: bool) -> Self {
        let mut imt = Self {
            leaf_dom,
            tree: SparseMerkleTree::new(height, node_dom),
            entries: Vec::new(),
            sorted_keys: BTreeMap::new(),
        };
        let count = if prefill_low_128 { 128u64 } else { 1u64 };
        for i in 0..count {
            let key = fr_from_u64(i);
            let (next_key, next_index) = if i + 1 < count {
                (fr_from_u64(i + 1), i + 1)
            } else {
                (ZERO_FR, 0)
            };
            let e = IndexedEntry {
                key,
                value: ZERO_FR,
                next_key,
                next_index,
            };
            let h = keyed_hash(leaf_dom, &[e.key, e.value, e.next_key, fr_from_u64(e.next_index)]);
            let idx = imt.tree.append(h);
            imt.entries.push(e);
            imt.sorted_keys.insert(rev_key(&key), idx as usize);
        }
        imt
    }

    fn root(&self) -> Field {
        self.tree.root()
    }

    fn update_leaf(&mut self, idx: usize) {
        let e = &self.entries[idx];
        let h = keyed_hash(self.leaf_dom, &[e.key, e.value, e.next_key, fr_from_u64(e.next_index)]);
        self.tree.set(idx as u64, h);
    }

    fn insert_or_update(&mut self, key: Field, value: Field) {
        let rk = rev_key(&key);
        if let Some(&idx) = self.sorted_keys.get(&rk) {
            self.entries[idx].value = value;
            self.update_leaf(idx);
            return;
        }
        let (&_, &low_idx) = self
            .sorted_keys
            .range(..rk)
            .next_back()
            .expect("indexed tree always has zero low leaf");
        let new_idx = self.entries.len();
        let old_next_key = self.entries[low_idx].next_key;
        let old_next_idx = self.entries[low_idx].next_index;
        self.entries[low_idx].next_key = key;
        self.entries[low_idx].next_index = new_idx as u64;
        self.update_leaf(low_idx);

        let e = IndexedEntry {
            key,
            value,
            next_key: old_next_key,
            next_index: old_next_idx,
        };
        let h = keyed_hash(self.leaf_dom, &[e.key, e.value, e.next_key, fr_from_u64(e.next_index)]);
        self.tree.append(h);
        self.entries.push(e);
        self.sorted_keys.insert(rk, new_idx);
    }

    fn prove(&self, key: Field) -> PublicDataProof {
        let rk = rev_key(&key);
        let idx = if let Some(&exact) = self.sorted_keys.get(&rk) {
            exact
        } else {
            *self
                .sorted_keys
                .range(..rk)
                .next_back()
                .expect("indexed tree always has zero low leaf")
                .1
        };
        let e = &self.entries[idx];
        PublicDataProof {
            leaf: IndexedProof {
                key: e.key,
                next_key: e.next_key,
                next_index: e.next_index,
                index: idx as u64,
                siblings: self.tree.siblings(idx as u64),
            },
            value: e.value,
        }
    }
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

fn host_encrypt_note_log(secret: Field, idx: u64, plaintext_cells: &[F128]) -> Vec<Field> {
    let t = keyed_hash(names::LOG_TAG, &[secret, fr_from_u64(idx)]);
    let key: [u8; 32] = keyed_hash(names::AES_KEY, &[secret, t]);
    let hiv: [u8; 16] = keyed_hash(names::AES_HEADER_IV, &[secret, t])[..16]
        .try_into()
        .unwrap();
    let biv: [u8; 16] = keyed_hash(names::AES_BODY_IV, &[secret, t])[..16]
        .try_into()
        .unwrap();
    let pt_bytes = cells_to_bytes_le(plaintext_cells);
    let body_ct = aes256_cbc::encrypt_cbc_pkcs7(&key, &biv, &pt_bytes);
    let hdr_len_be = u16::try_from(body_ct.len()).unwrap().to_be_bytes();
    let hdr_ct = aes256_cbc::encrypt_cbc_pkcs7(&key, &hiv, &hdr_len_be);
    assert_eq!(hdr_ct.len(), 16);
    let mut full_ct = Vec::with_capacity(16 + body_ct.len());
    full_ct.extend_from_slice(&hdr_ct);
    full_ct.extend_from_slice(&body_ct);
    pack_cells_canonical(t, &full_ct)
}

fn token_note_inner(owner: &Field, amount: u128, r0: &Field, r1: &Field) -> Field {
    let s = keyed_hash(names::PUBLIC_STORAGE_MAP_SLOT, &[fr_from_u64(BALANCES_SLOT), *owner]);
    let d = keyed_hash(names::NOTE_HASH_INNER, &[s, *owner, fr_from_u128(amount), *r0]);
    keyed_hash(names::NOTE_HASH_INNER, &[d, *r1])
}

fn mint_settled(
    nullifier_tree: &mut IndexedMerkleTree,
    note_tree: &mut SparseMerkleTree,
    label: &str,
    contract: Field,
    owner: Field,
    amount: u128,
) -> (Field, [Field; 2], Field, Field, u64) {
    let nf_init = label_hash(&format!("{label}_nf"));
    nullifier_tree.insert_or_update(nf_init, ZERO_FR);
    let mut r0 = label_hash(&format!("{label}_r0"));
    let mut r1 = label_hash(&format!("{label}_r1"));
    r0[16..].fill(0);
    r1[16..].fill(0);
    let inner = token_note_inner(&owner, amount, &r0, &r1);
    let siloed = keyed_hash(names::SILOED_NOTE_HASH, &[contract, inner]);
    let nonce = keyed_hash(names::NOTE_HASH_NONCE, &[nf_init, siloed]);
    let unique = keyed_hash(names::UNIQUE_NOTE_HASH, &[nonce, siloed]);
    let leaf_index = note_tree.append(unique);
    (inner, [r0, r1], nonce, unique, leaf_index)
}

fn fit_execute_log_memory(
    prog: &Program,
    witness: &mut ring_kernel::WitnessStreams,
    packed_user: usize,
    start_log_mem: usize,
    digest: &Field,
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
                        | experimental_lean_vm_core::cpu::Fault::Conflict { .. }
                );
                if mem_tight && cur_log_mem < 23 {
                    cur_log_mem += 1;
                } else {
                    return Err(format!("token transfer execute failed at log_memory={cur_log_mem}: {e:?}"));
                }
            }
        }
    }
}

/// Build the full 5-contract PQ Private Token Transfer witness and demand-page it.
///
/// When `fault == TokenFault::None`, both execution passes succeed and the returned
/// [`PreparedTokenTx`] is ready for proving via `harness::prove_and_verify_with_program`.
/// When `fault != TokenFault::None`, execution is expected to reject the witness and this
/// function returns `Err(...)`.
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
        0,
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
        0,
        bob_seed_hash,
    );
    bob_meta.keys[0] = keyed_hash(names::NPK_M, &[bob_seed_hash]);
    bob_meta.keys[4] = bob_k0;

    // 3. FPC, Token, and HandshakeRegistry (`hs_val`) metadata & addresses.
    let pid_buf = |u: &isa::PagedProgram| EntryAbi::Buffer.program_id(u);
    let fpc_paths = build_fn_tree(&[(SEL_FPC_PAY_FEE, pid_buf(&us.fpc_pay))]);
    let fpc_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_FPC_PAY_FEE,
        fpc_paths[0].clone(),
        0,
        label_hash("fpc_salt"),
    );

    let tok_paths = build_fn_tree(&[(SEL_TOKEN_TRANSFER, pid_buf(&us.tok_xfer))]);
    let tok_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_TOKEN_TRANSFER,
        tok_paths[0].clone(),
        0,
        label_hash("tok_salt"),
    );

    // Register both selectors in HandshakeRegistry's function tree to match `aztec-zkvm` `world.rs`.
    let hs_paths = build_fn_tree(&[
        (SEL_HS_HANDSHAKE, pid_buf(&us.hs_new)),
        (SEL_HS_VALIDATE, pid_buf(&us.hs_val)),
    ]);
    let hs_meta = contract_meta_for(
        EntryAbi::Buffer,
        SEL_HS_VALIDATE,
        hs_paths[1].clone(),
        0,
        label_hash("hs_salt"),
    );

    let alice_addr = derive_contract_address(&us.acct_signed, &alice_meta);
    let bob_addr = derive_contract_address(&us.acct_pass, &bob_meta);
    let fpc_addr = derive_contract_address(&us.fpc_pay, &fpc_meta);
    let tok_addr = derive_contract_address(&us.tok_xfer, &tok_meta);
    let hs_addr = derive_contract_address(&us.hs_val, &hs_meta);

    let protocol_table = *GENESIS_PROTOCOL;
    let protocol_contracts_hash = keyed_hash(names::PROTOCOL_CONTRACTS, &protocol_table);

    // 4. Offchain-agreed ML-KEM-768 shared secret (NO on-chain `HANDSHAKE_DISCOVERY_TAG` log).
    let bob_d = keyed_hash(names::SECRET_HASH, &[bob_seed_hash, fr_from_u64(0x4d4c_4b45)]);
    let bob_z = keyed_hash(names::SECRET_HASH, &[bob_seed_hash, fr_from_u64(0x4d4c_4b5a)]);
    let mut recipient_mlkem_seed = [0u8; 64];
    recipient_mlkem_seed[..32].copy_from_slice(&bob_d);
    recipient_mlkem_seed[32..].copy_from_slice(&bob_z);
    let bob_mlkem_ek_arr = mlkem768::keygen_ek(&bob_d);
    let recipient_mlkem_ek = bob_mlkem_ek_arr.to_vec();
    assert_eq!(recipient_mlkem_ek.len(), MLKEM_PK_BYTES as usize);

    let m_rand = keyed_hash(
        names::SECRET_HASH,
        &[label_hash("mlkem_m"), fr_from_u64(params.recipient_seed)],
    );
    let (mlkem_ct, mlkem_shared) = mlkem768::encaps_deterministic(&bob_mlkem_ek_arr, &m_rand)?;
    let sh: Field = mlkem_shared;
    let so_rand = label_hash("hs_sender_secret");
    let hs_old_rand = label_hash("hs_old_note_rand");
    let note_rand = label_hash("hs_note_rand");

    let public_data_tree = IndexedMerkleTree::new(
        H_PUBLIC_DATA as usize,
        names::PUBLIC_DATA_LEAF,
        names::PUBLIC_DATA_NODE,
        true,
    );

    // 5. Settled note_hash_tree containing Alice's token note, exact-fee wFJ note, and the
    //    pre-agreed offchain HandshakeNote (no `hs_new` / no `HANDSHAKE_DISCOVERY_TAG` log!).
    let mut note_tree = SparseMerkleTree::new(H_NOTE_HASH as usize, names::NOTE_HASH_NODE);
    let mut nullifier_tree = IndexedMerkleTree::new(
        H_NULLIFIER as usize,
        names::NULLIFIER_LEAF,
        names::NULLIFIER_NODE,
        false,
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
    let (fee_in_inner, fee_in_rand, fee_in_nonce, fee_in_unique, fee_in_idx) = mint_settled(
        &mut nullifier_tree,
        &mut note_tree,
        "alice_wfj_in",
        fpc_addr,
        alice_addr,
        DEMO_MAX_FEE,
    );

    let hs_old_nf_init = label_hash("hs_old_nf");
    nullifier_tree.insert_or_update(hs_old_nf_init, ZERO_FR);
    let hs_sl = keyed_hash(
        names::HANDSHAKE_SLOT,
        &[fr_from_u64(HANDSHAKES_SLOT), bob_addr, alice_addr],
    );
    let hs_old_d = keyed_hash(
        names::HANDSHAKE_NOTE_HASH,
        &[hs_sl, alice_addr, bob_addr, sh, so_rand],
    );
    let hs_old_inner = keyed_hash(names::HANDSHAKE_NOTE_HASH, &[hs_old_d, hs_old_rand]);
    let hs_old_siloed = keyed_hash(names::SILOED_NOTE_HASH, &[hs_addr, hs_old_inner]);
    let hs_old_nonce = keyed_hash(names::NOTE_HASH_NONCE, &[hs_old_nf_init, hs_old_siloed]);
    let hs_old_unique = keyed_hash(names::UNIQUE_NOTE_HASH, &[hs_old_nonce, hs_old_siloed]);
    let hs_old_idx = note_tree.append(hs_old_unique);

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

    // 6. Prepare 4 Ring-1 contract units under fixed Ring-0 KERNEL_VK.
    let unit_specs = [
        (&us.acct_signed, &alice_meta),
        (&us.fpc_pay, &fpc_meta),
        (&us.tok_xfer, &tok_meta),
        (&us.hs_val, &hs_meta),
    ];
    let loaded_units: Vec<_> = unit_specs
        .iter()
        .map(|&(u, m)| (u, m, vec![true; u.page_tree.n_real_pages]))
        .collect();
    let unit_refs: Vec<_> = loaded_units.iter().map(|&(u, _, _)| u).collect();
    let prog = kernel_program_for_units(&unit_refs);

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

    // 7. Build account calldata & real leanSPHINCS (SLH-DSA-Keccak256-128s) signature.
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

    // 8. Replay Ring-0 side effects: FPC -> END_SETUP -> Token -> HandshakeRegistry::validate (known=1, seq_idx=0).
    let mut replay = ReplayBuilder::new(proto_nf);
    let mut extra: Vec<(String, Vec<Vec<F128>>)> = vec![
        ("acct_args".into(), vec![acct_args]),
        ("sphincs_pk".into(), vec![pk_cells]),
        ("sphincs_sig".into(), vec![sig_cells]),
    ];

    let call_slots: Vec<u64> = vec![1, 2, 3];
    let key_owner = vec![vec![f(0)], vec![f(0)], vec![f(0)]];
    let master_secret = vec![words(alice_nsk), words(alice_nsk), words(alice_nsk)];

    // -- FPC (slot 1): exact fee note => change == 0 (no extra FPC change log needed) --
    let fpc_sk = keyed_hash(names::NSK_APP, &[alice_nsk, fpc_addr]);
    let fee_sn = keyed_hash(names::SILOED_NOTE_HASH, &[fpc_addr, fee_in_inner]);
    let fee_un = keyed_hash(names::UNIQUE_NOTE_HASH, &[fee_in_nonce, fee_sn]);
    assert_eq!(fee_un, fee_in_unique);
    let fee_nf_in = keyed_hash(names::NOTE_NULLIFIER, &[fee_un, fpc_sk]);
    let _ = replay.emit_nullifier(fpc_addr, fee_nf_in);

    extra.push(("fpc_fee".into(), vec![vec![f128_u128(DEMO_MAX_FEE), F128::ZERO]]));
    extra.push(("fpc_note_count".into(), vec![vec![f(isa::g_pow(1))]]));
    extra.push((
        "fpc_note".into(),
        vec![vec![
            f128_u128(DEMO_MAX_FEE),
            fr_to_cells(&fee_in_rand[0])[0],
            fr_to_cells(&fee_in_rand[1])[0],
            F128::ZERO,
        ]],
    ));
    extra.push(("fpc_nonce".into(), vec![fr_to_cells(&fee_in_nonce).to_vec()]));
    extra.push(("fpc_sibs".into(), vec![note_tree.witness(fee_un, fee_in_idx)]));

    // -- END_SETUP --
    replay.end_setup();

    // -- Token (slot 2) --
    let tok_sk = keyed_hash(names::NSK_APP, &[alice_nsk, tok_addr]);
    let tok_sn = keyed_hash(names::SILOED_NOTE_HASH, &[tok_addr, tok_in_inner]);
    let tok_un = keyed_hash(names::UNIQUE_NOTE_HASH, &[tok_in_nonce, tok_sn]);
    assert_eq!(tok_un, tok_in_unique);
    let tok_nf_in = keyed_hash(names::NOTE_NULLIFIER, &[tok_un, tok_sk]);
    let spend_nullifier = replay.emit_nullifier(tok_addr, tok_nf_in);

    let mut tok_sibs = note_tree.witness(tok_un, tok_in_idx);
    if fault == TokenFault::BadNoteMerkleSibling {
        let [lo, hi] = tok_sibs[2].to_limbs();
        tok_sibs[2] = F128::new(lo ^ 1, hi);
    }

    extra.push(("tok_note_count".into(), vec![vec![f(isa::g_pow(1))]]));
    extra.push((
        "tok_note".into(),
        vec![vec![
            f128_u128(u128::from(params.initial_balance)),
            fr_to_cells(&tok_in_rand[0])[0],
            fr_to_cells(&tok_in_rand[1])[0],
        ]],
    ));
    extra.push(("tok_nonce".into(), vec![fr_to_cells(&tok_in_nonce).to_vec()]));
    extra.push(("tok_sibs".into(), vec![tok_sibs]));

    let mut r_to0 = label_hash("tok_to0");
    let mut r_to1 = label_hash("tok_to1");
    let mut r_ch0 = label_hash("tok_ch0");
    let mut r_ch1 = label_hash("tok_ch1");
    for x in [&mut r_to0, &mut r_to1, &mut r_ch0, &mut r_ch1] {
        x[16..].fill(0);
    }
    extra.push((
        "tok_out_rand".into(),
        vec![vec![
            fr_to_cells(&r_to0)[0],
            fr_to_cells(&r_to1)[0],
            fr_to_cells(&r_ch0)[0],
            fr_to_cells(&r_ch1)[0],
        ]],
    ));

    let to_inner = token_note_inner(&bob_addr, u128::from(params.amount), &r_to0, &r_to1);
    let ch_inner = token_note_inner(&alice_addr, u128::from(change), &r_ch0, &r_ch1);
    let rec_unique = replay.emit_note(tok_addr, to_inner);
    let chg_unique = replay.emit_note(tok_addr, ch_inner);

    // Non-revealing offchain-agreed secret route (`known = 1`, `seq_idx = 0`):
    // validates the pre-settled `HandshakeNote` via `hs_val` with ZERO `HANDSHAKE_DISCOVERY_TAG` log.
    let sh_tok = keyed_hash(names::HANDSHAKE_SHARED_SECRET, &[sh, tok_addr]);
    let so_tok = keyed_hash(names::HANDSHAKE_SENDER_SECRET, &[so_rand, tok_addr]);
    let hs_c = fr_to_cells(&hs_addr);
    let sht_c = fr_to_cells(&sh_tok);
    let sot_c = fr_to_cells(&so_tok);
    extra.push((
        "tok_hs_mode".into(),
        vec![vec![
            f(1),
            hs_c[0],
            hs_c[1],
            sht_c[0],
            sht_c[1],
            sot_c[0],
            sot_c[1],
        ]],
    ));
    extra.push(("tok_seq_idx".into(), vec![vec![f(0)]]));

    // -- HandshakeRegistry::validate (slot 3): spend pre-settled offchain HandshakeNote & rotate --
    let hs_old_cells: Vec<F128> = [&alice_addr, &bob_addr, &sh, &so_rand, &hs_old_rand]
        .into_iter()
        .flat_map(fr_to_cells)
        .collect();
    assert_eq!(hs_old_cells.len(), 10);
    extra.push(("hs_old_note".into(), vec![hs_old_cells]));
    extra.push(("hs_nonce".into(), vec![fr_to_cells(&hs_old_nonce).to_vec()]));
    extra.push(("hs_sibs".into(), vec![note_tree.witness(hs_old_unique, hs_old_idx)]));
    extra.push((
        "hs_random".into(),
        vec![vec![fr_to_cells(&note_rand)[0], fr_to_cells(&note_rand)[1]]],
    ));

    let hs_sk = keyed_hash(names::NSK_APP, &[alice_nsk, hs_addr]);
    let hs_old_nf = keyed_hash(names::NOTE_NULLIFIER, &[hs_old_unique, hs_sk]);
    let _ = replay.emit_nullifier(hs_addr, hs_old_nf);

    let hs_inner = keyed_hash(names::HANDSHAKE_NOTE_HASH, &[hs_old_d, note_rand]);
    let hs_unique = replay.emit_note(hs_addr, hs_inner);

    // `self_log_secret` consumption order: first `hs_val`, then `tok_xfer` change note.
    let sec_hs = keyed_hash(names::SELF_LOG_SECRET, &[alice_ivs, hs_addr]);
    let sec_tok = keyed_hash(names::SELF_LOG_SECRET, &[alice_ivs, tok_addr]);
    let self_log_secret_stream = vec![
        vec![fr_to_cells(&sec_hs)[0], fr_to_cells(&sec_hs)[1], f(0), F128::ZERO],
        vec![fr_to_cells(&sec_tok)[0], fr_to_cells(&sec_tok)[1], f(0), F128::ZERO],
    ];

    let hs_pt_cells: Vec<F128> = [&alice_addr, &bob_addr, &sh, &so_rand, &note_rand]
        .into_iter()
        .flat_map(fr_to_cells)
        .collect();
    let hs_log_fields = host_encrypt_note_log(sec_hs, 0, &hs_pt_cells);
    replay.emit_log(hs_addr, &hs_log_fields, &[], Some(hs_unique));

    // Back in `tok_xfer`: sequence nullifier + recipient log (offchain-agreed secret) + change self-log.
    let qn = keyed_hash(
        names::SEQUENCE_NULLIFIER,
        &[alice_addr, bob_addr, sh_tok, so_tok, ZERO_FR],
    );
    let _ = replay.emit_nullifier(tok_addr, qn);

    let pt_rec_cells = [
        fr_to_cells(&bob_addr)[0],
        fr_to_cells(&bob_addr)[1],
        f(params.amount),
        fr_to_cells(&r_to0)[0],
        fr_to_cells(&r_to1)[0],
    ];
    let rec_fields = host_encrypt_note_log(sh_tok, 0, &pt_rec_cells);
    replay.emit_log(tok_addr, &rec_fields, &[], None);

    let pt_chg_cells = [
        fr_to_cells(&alice_addr)[0],
        fr_to_cells(&alice_addr)[1],
        f(change),
        fr_to_cells(&r_ch0)[0],
        fr_to_cells(&r_ch1)[0],
    ];
    let chg_fields = host_encrypt_note_log(sec_tok, 0, &pt_chg_cells);
    replay.emit_log(tok_addr, &chg_fields, &[], Some(chg_unique));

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

    extra.extend([
        ("self_log_secret".into(), self_log_secret_stream),
        ("master_secret".into(), master_secret),
        ("key_owner".into(), key_owner),
    ]);

    let mut streams = replay_w;
    streams.extend(extra);
    let geom = loaded.geometry(20);
    let mut witness = loaded.into_witness(geom, &call_slots, &tx_env, state, streams);

    // Pass 1: execute all pages to find active pages (and trigger any injected fault cleanly).
    let (pass1_log_mem, pass1_exec) = if fault == TokenFault::None {
        fit_execute_log_memory(&prog, &mut witness, geom.0, geom.1, &tx_env.digest)?
    } else {
        let exec = experimental_lean_vm_core::cpu::execute(&prog, &witness, fr_to_cells(&tx_env.digest))
            .map_err(|e| format!("token transfer execute rejected fault {fault:?}: {e:?}"))?;
        (geom.1, exec)
    };
    let executed_pages = pass1_exec.ring_executed_pages();
    drop(pass1_exec);

    // Pass 2: demand-page to only executed pages and tight-fit `log_memory`.
    let sparse_units: Vec<_> = unit_specs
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
    let sparse_loaded = prepare_sparse_contracts_with_state(
        &mut dummy_state,
        &protocol_table,
        &sparse_units,
        |key| (public_data_tree.prove(key), None),
    );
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

    let prepared = finish_prepared(
        witness,
        tx_env,
        [alice_addr, fpc_addr, tok_addr, hs_addr],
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
        hs_addr,
        recipient_mlkem_seed,
        recipient_mlkem_ek,
        mlkem_ct,
        mlkem_shared,
        alice_ivs,
        total_pages,
        active_pages,
    })
}

/// Execute Scenario 1 with an explicit [`TokenFault`] (for negative testing).
///
/// Returns `Ok(())` iff execution succeeds; expected to return `Err(...)` for any
/// invalid amount, flipped `leanSPHINCS` signature bit, or bad note Merkle sibling.
pub fn execute_token_transfer_with_fault(
    params: &TokenTransferParams,
    fault: TokenFault,
) -> Result<(), String> {
    prepare_token_transfer_with_fault(params, fault).map(|_| ())
}

/// Prove and independently verify Scenario 1 (PQ Private Token Transfer) under fixed `KERNEL_VK`.
///
/// Enforces:
/// - `0 < params.amount <= params.initial_balance` (host-enforced; see module doc for verbatim `tok_xfer` scope)
/// - real `leanSPHINCS` (`SLH-DSA-Keccak256-128s`) + `fpc_pay` + `tok_xfer` (`known = 1, seq_idx = 0`)
///   + `hs_val` (offchain-agreed secret, zero `HANDSHAKE_DISCOVERY_TAG` log) + `AES-256-CBC`
/// - both `ring_kernel` verification AND `node_verifier::Registry::verify_tx`
/// - `OP_MULMOD == 0`
/// - rejection of 1-byte tampered statement and 1-byte tampered proof.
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
