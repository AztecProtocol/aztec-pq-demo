//! Shared lightweight Ring-1 `SponsoredFPC`, unconstrained off-circuit `pq-notes`
//! Keccak Encrypt-then-MAC helpers, and demand-paging execution utilities.
//!
//! Zero AES-256-CBC, zero wFJ Merkle proofs, zero note sorting — matching
//! Aztec Mainnet v6.1.0 (`SponsoredFPC` + `MessageDelivery::onchain_unconstrained()`)
//! and `aztec-zkvm`'s production `wallet_contracts.rs` / `pxe-pq1/src/notes.rs`.

use std::sync::LazyLock;

use isa::{PagedProgram, Program};
use pq1::{ctx_domain_key, names};
use primitives::field::F128;
use ring_kernel::contracts::{ECALL_RETURN_BUFFER, ECALL_SET_FEE_PAYER, compile_paged_contract};
use ring_kernel::kernel::PAGE_LOG;
use ring_kernel::state::{Field, GENESIS_PUBLIC, StateWitness};
use ring_kernel::{
    ContractMetadata, WitnessStreams, fr_from_u64, fr_to_cells, keccak_cells_rust, keyed_hash,
    prepare_sparse_contracts_with_state,
};

pub const ZERO_FR: Field = [0u8; 32];

/// `pq-notes` Keccak-CTR + MAC domain separators (matching `ring_kernel/src/contracts.rs`).
pub const PQ_DS_KS_LO: u128 = u128::from_le_bytes(*b"pq-notes keystre");
pub const PQ_DS_KS_HI: u128 = u128::from_le_bytes(*b"am v1\0\0\0\0\0\0\0\0\0\0\0");
pub const PQ_DS_MAC_LO: u128 = u128::from_le_bytes(*b"pq-notes mac v1\0");
pub const PQ_DS_MAC_HI: u128 = 0;

/// Minimal `EntryAbi::Buffer` SponsoredFPC compatible with `mike_units().acct_signed`.
/// Calls `ECALL_SET_FEE_PAYER(max_fee, 0)` (verified by Ring-0 `handle_fee_payer`
/// against the transaction envelope's `max_fee`) and returns `1`.
///
/// Exact 1-to-1 parity with Aztec Mainnet v6.1.0 `SponsoredFPC::sponsor_unconditionally`.
static SPONSORED_FPC_UNIT: LazyLock<PagedProgram> = LazyLock::new(|| {
    let src = format!(
        r#"
def entry(f0, f1, ptr, len_g, ret_len_g, tag, self0, self1):
    assert len_g == 1
    assert ret_len_g == GEN
    fw = StackBuf(2)
    hint_witness(fw, "fpc_fee")
    abi_fp = StackBuf(3)
    abi_fp[0] = {ECALL_SET_FEE_PAYER}
    abi_fp[1] = fw[0]
    abi_fp[2] = fw[1]
    ecall(addr(abi_fp))
    rb = StackBuf(1)
    rb[0] = 1
    abi_rb = StackBuf(3)
    abi_rb[0] = {ECALL_RETURN_BUFFER}
    abi_rb[1] = addr(rb)
    abi_rb[2] = GEN
    ecall(addr(abi_rb))
    return
"#
    );
    compile_paged_contract("sponsored_fpc", &src, PAGE_LOG)
});

pub fn sponsored_fpc_unit() -> &'static PagedProgram {
    &SPONSORED_FPC_UNIT
}

#[inline]
pub fn f(v: u64) -> F128 {
    F128::new(v, 0)
}

#[inline]
pub fn f128_u128(v: u128) -> F128 {
    F128::new(v as u64, (v >> 64) as u64)
}

pub fn f128_from_le(b: &[u8]) -> F128 {
    F128::new(
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..16].try_into().unwrap()),
    )
}

pub fn pq_tag_key() -> Field {
    ctx_domain_key("PQ_TAG")
}

pub fn pq_app_key() -> Field {
    ctx_domain_key(names::PQ_APP)
}

pub fn pq_key_key() -> Field {
    ctx_domain_key(names::PQ_KEY)
}

fn pq_keystream_block(k: &Field, idx: u64) -> Field {
    let kc = fr_to_cells(k);
    keccak_cells_rust(&[
        kc[0],
        kc[1],
        f(idx),
        F128::ZERO,
        f128_u128(PQ_DS_KS_LO),
        f128_u128(PQ_DS_KS_HI),
    ])
}

fn pq_mac(k: &Field, ct_fields: &[Field]) -> Field {
    let kc = fr_to_cells(k);
    let mut in_cells = Vec::with_capacity(4 + 2 * ct_fields.len());
    in_cells.push(kc[0]);
    in_cells.push(kc[1]);
    in_cells.push(f128_u128(PQ_DS_MAC_LO));
    in_cells.push(f128_u128(PQ_DS_MAC_HI));
    for fld in ct_fields {
        in_cells.extend_from_slice(&fr_to_cells(fld));
    }
    keccak_cells_rust(&in_cells)
}

/// Pack `F128` cells (2 per 32-byte `Field`, zero-padded if odd) into `Vec<Field>`.
pub fn pack_f128_cells_to_fields(cells: &[F128]) -> Vec<Field> {
    let n_fields = cells.len().div_ceil(2);
    let mut out = Vec::with_capacity(n_fields);
    for chunk in cells.chunks(2) {
        let mut fld = ZERO_FR;
        let [lo0, hi0] = chunk[0].to_limbs();
        fld[0..8].copy_from_slice(&lo0.to_le_bytes());
        fld[8..16].copy_from_slice(&hi0.to_le_bytes());
        if chunk.len() == 2 {
            let [lo1, hi1] = chunk[1].to_limbs();
            fld[16..24].copy_from_slice(&lo1.to_le_bytes());
            fld[24..32].copy_from_slice(&hi1.to_le_bytes());
        }
        out.push(fld);
    }
    out
}

/// Encrypt plaintext note fields off-circuit using `pq-notes` Keccak-CTR + MAC
/// (zero in-circuit gates — passed via `hint_witness` to `ECALL_EMIT_LOG`, matching
/// `aztec-zkvm`'s `wallet_contracts.rs` and v6's `MessageDelivery::onchain_unconstrained()`).
///
/// Output format: `[unsiloed_tag, ct_0, ..., ct_{m-1}, mac]`.
pub fn encrypt_pq_note_log(
    contract: Field,
    secret: Field,
    idx: u64,
    plaintext_fields: &[Field],
) -> Vec<Field> {
    let sa = keccak_cells_rust(&[
        fr_to_cells(&pq_app_key())[0],
        fr_to_cells(&pq_app_key())[1],
        fr_to_cells(&secret)[0],
        fr_to_cells(&secret)[1],
        fr_to_cells(&contract)[0],
        fr_to_cells(&contract)[1],
    ]);
    let tag = keccak_cells_rust(&[
        fr_to_cells(&pq_tag_key())[0],
        fr_to_cells(&pq_tag_key())[1],
        fr_to_cells(&sa)[0],
        fr_to_cells(&sa)[1],
        f(idx),
        F128::ZERO,
    ]);
    let k = keccak_cells_rust(&[
        fr_to_cells(&pq_key_key())[0],
        fr_to_cells(&pq_key_key())[1],
        fr_to_cells(&sa)[0],
        fr_to_cells(&sa)[1],
        f(idx),
        F128::ZERO,
    ]);

    let mut ct_fields = Vec::with_capacity(plaintext_fields.len());
    for (i, pt) in plaintext_fields.iter().enumerate() {
        let ks = pq_keystream_block(&k, i as u64);
        let ct: Field = std::array::from_fn(|b| pt[b] ^ ks[b]);
        ct_fields.push(ct);
    }
    let mac = pq_mac(&k, &ct_fields);

    let mut log = Vec::with_capacity(2 + ct_fields.len());
    log.push(tag);
    log.extend_from_slice(&ct_fields);
    log.push(mac);
    log
}

/// Convert `Vec<Field>` log fields into flattened `Vec<F128>` cells (`2 * fields.len()`)
/// suitable for `hint_witness` -> `ECALL_EMIT_LOG`.
pub fn log_fields_to_cells(fields: &[Field]) -> Vec<F128> {
    let mut out = Vec::with_capacity(fields.len() * 2);
    for fld in fields {
        out.extend_from_slice(&fr_to_cells(fld));
    }
    out
}

/// Expected siloed first field of a `pq-notes` log emitted by `contract`.
pub fn expected_pq_log_first_field(contract: Field, secret: Field, idx: u64) -> Field {
    let sa = keccak_cells_rust(&[
        fr_to_cells(&pq_app_key())[0],
        fr_to_cells(&pq_app_key())[1],
        fr_to_cells(&secret)[0],
        fr_to_cells(&secret)[1],
        fr_to_cells(&contract)[0],
        fr_to_cells(&contract)[1],
    ]);
    let tag = keccak_cells_rust(&[
        fr_to_cells(&pq_tag_key())[0],
        fr_to_cells(&pq_tag_key())[1],
        fr_to_cells(&sa)[0],
        fr_to_cells(&sa)[1],
        f(idx),
        F128::ZERO,
    ]);
    keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[contract, tag])
}

/// Verify siloed tag + Encrypt-then-MAC and decrypt a `pq-notes` log from the public v3 statement.
pub fn decrypt_pq_note_log(
    contract: Field,
    secret: Field,
    idx: u64,
    siloed_log_fields: &[Field],
) -> Option<Vec<Field>> {
    if siloed_log_fields.len() < 3 {
        return None;
    }
    let sa = keccak_cells_rust(&[
        fr_to_cells(&pq_app_key())[0],
        fr_to_cells(&pq_app_key())[1],
        fr_to_cells(&secret)[0],
        fr_to_cells(&secret)[1],
        fr_to_cells(&contract)[0],
        fr_to_cells(&contract)[1],
    ]);
    let tag = keccak_cells_rust(&[
        fr_to_cells(&pq_tag_key())[0],
        fr_to_cells(&pq_tag_key())[1],
        fr_to_cells(&sa)[0],
        fr_to_cells(&sa)[1],
        f(idx),
        F128::ZERO,
    ]);
    let expected_first = keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[contract, tag]);
    if siloed_log_fields[0] != expected_first {
        return None;
    }
    let k = keccak_cells_rust(&[
        fr_to_cells(&pq_key_key())[0],
        fr_to_cells(&pq_key_key())[1],
        fr_to_cells(&sa)[0],
        fr_to_cells(&sa)[1],
        f(idx),
        F128::ZERO,
    ]);
    let ct_fields = &siloed_log_fields[1..siloed_log_fields.len() - 1];
    let got_mac = siloed_log_fields[siloed_log_fields.len() - 1];
    if pq_mac(&k, ct_fields) != got_mac {
        return None;
    }
    let mut pt = Vec::with_capacity(ct_fields.len());
    for (i, ct) in ct_fields.iter().enumerate() {
        let ks = pq_keystream_block(&k, i as u64);
        pt.push(std::array::from_fn(|b| ct[b] ^ ks[b]));
    }
    Some(pt)
}

/// Execute `prog` starting at `start_log_mem` and grow `log_memory` only if `OutOfMemory`.
pub fn fit_execute_log_memory(
    prog: &Program,
    witness: &mut WitnessStreams,
    packed_user: usize,
    start_log_mem: usize,
    digest: &[u8; 32],
    label: &str,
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
                    return Err(format!("{label} execute failed at log_memory={cur_log_mem}: {e:?}"));
                }
            }
        }
    }
}

/// Demand-page `unit_specs` strictly to executed pages and tight-fit `log_memory`.
/// Returns `(total_pages, active_pages)`.
pub fn demand_page_witness(
    prog: &Program,
    protocol_table: &[Field; 11],
    unit_specs: &[(&PagedProgram, &ContractMetadata)],
    witness: &mut WitnessStreams,
    start_log_mem: usize,
    digest: &[u8; 32],
    total_pages: usize,
    label: &str,
) -> Result<(usize, usize), String> {
    let (pass1_log_mem, pass1_exec) =
        fit_execute_log_memory(prog, witness, witness_packed_user(witness), start_log_mem, digest, label)?;
    let executed_pages = pass1_exec.ring_executed_pages();
    drop(pass1_exec);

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

    let active_pages = sparse_units
        .iter()
        .map(|(_, _, active)| active.iter().filter(|&&b| b).count())
        .sum::<usize>();
    if active_pages >= total_pages {
        return Ok((total_pages, total_pages));
    }

    let mut dummy_state = StateWitness::default();
    let sparse_loaded = prepare_sparse_contracts_with_state(
        &mut dummy_state,
        protocol_table,
        &sparse_units,
        |_| (GENESIS_PUBLIC.1.clone(), None),
    );
    let active_pages = sparse_loaded.loaded_pages;
    let start_pass2_log_mem = if active_pages.saturating_mul(2) < total_pages {
        pass1_log_mem.saturating_sub(1).max(16)
    } else {
        pass1_log_mem
    };
    let sparse_geom = sparse_loaded.geometry(start_pass2_log_mem);
    let min_log_user = unit_specs
        .iter()
        .map(|(u, _)| u.code.len().max(1).next_power_of_two().ilog2() as usize)
        .max()
        .unwrap_or(0);
    let mut log_user = sparse_geom.0 & 0xff;
    let mut log_wide = sparse_geom.0 >> 8;
    if log_user < min_log_user {
        log_user = min_log_user;
        if log_wide > 0 {
            log_wide = log_wide.max(log_user - PAGE_LOG);
        }
    }
    let final_packed = log_user | (log_wide << 8);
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
    let _ = fit_execute_log_memory(prog, witness, final_packed, sparse_geom.1, digest, label)?;
    Ok((total_pages, active_pages))
}

fn witness_packed_user(witness: &WitnessStreams) -> usize {
    witness
        .iter()
        .find(|(k, _)| k == "ring_geom")
        .and_then(|(_, rows)| rows.first())
        .and_then(|r| r.first())
        .map(|c| c.to_limbs()[0] as usize)
        .unwrap_or(0)
}

/// Tiny self-contained helper keeping `fr_from_u64` in scope for callers importing `common`.
#[allow(dead_code)]
fn _keep_fr_from_u64() -> Field {
    fr_from_u64(0)
}
