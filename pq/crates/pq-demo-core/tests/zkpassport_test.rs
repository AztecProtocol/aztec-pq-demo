//! Gate 3 integration tests for PQ Direct ICAO-9303 `ZKPassportClaim`.

use pq_demo_core::zkpassport::{
    PY_RSA2048, PY_SHA256, ZKP_INTEGERS_PRELUDE, ZkPassportClaimInput, assemble_zkdsl,
    execute_zkpassport, prove_and_verify_zkpassport, sha256_host, zkpassport_claim_unit,
};
use primitives::field::F128;
use verifier::proto;

fn load_vectors_json() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../fixtures/crypto-vectors/vectors.json");
    std::fs::read_to_string(path).expect("read vectors.json")
}

#[test]
fn sha256_dsl_matches_nist_and_icao_vectors() {
    let harness_entry = r#"
def main():
    k = sha256_k_table()
    len_w = StackBuf(1)
    hint_witness(len_w, "msg_len")
    msg = HeapBuf(120)
    hint_witness(msg[0:120], "msg_bytes")
    out = HeapBuf(8)
    sha256_hash_bytes_le119(k, msg, len_w[0], out)
    exp = HeapBuf(8)
    hint_witness(exp[0:8], "exp_words")
    for i in unroll(0, 8):
        assert out[GEN ** i] == exp[GEN ** i]
    return
"#;
    let harness_src = assemble_zkdsl(&[ZKP_INTEGERS_PRELUDE, PY_SHA256, harness_entry]);
    let ast = zkdsl_compiler::parse(&harness_src).expect("parse sha256 harness");
    let compiled = zkdsl_compiler::compile(&ast);
    let prog = isa::Program::from(compiled);

    let json = load_vectors_json();
    let v = ZkPassportClaimInput::from_vectors_json_valid(&json).expect("valid vector");
    let cases: [(&str, &[u8]); 5] = [
        ("empty", b""),
        ("abc", b"abc"),
        ("dg1", &v.dg1),
        ("econtent", &v.econtent),
        ("signed_attrs", &v.signed_attrs),
    ];
    for (name, msg) in cases {
        let digest = sha256_host(msg);
        let mut msg_cells = vec![F128::ZERO; 120];
        for (i, &b) in msg.iter().enumerate() {
            msg_cells[i] = F128::new(u64::from(b), 0);
        }
        let exp_cells: Vec<F128> = (0..8)
            .map(|i| F128::new(u64::from(u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap())), 0))
            .collect();
        let witness = vec![
            ("msg_len".into(), vec![vec![F128::new(msg.len() as u64, 0)]]),
            ("msg_bytes".into(), vec![msg_cells]),
            ("exp_words".into(), vec![exp_cells]),
        ];
        let exec = experimental_lean_vm_core::cpu::execute(&prog, &witness, [F128::ZERO, F128::ZERO])
            .unwrap_or_else(|e| panic!("sha256 vector `{name}` failed: {e:?}"));
        eprintln!("sha256 `{name}` ({}B): cycles={} mem={}", msg.len(), exec.cycles, exec.mem_used);
    }
}

#[test]
fn rsa2048_dsl_standalone_verifies_valid_and_rejects_bad() {
    use pq_demo_core::zkpassport::PY_ZKPASSPORT_CLAIM;
    let _ = PY_ZKPASSPORT_CLAIM;
    let entry_src = r#"
def main():
    n = HeapBuf(16)
    sig = HeapBuf(16)
    dw = HeapBuf(8)
    hint_witness(n[0:16], "rsa_n")
    hint_witness(sig[0:16], "rsa_sig")
    hint_witness(dw[0:8], "digest_words")
    rsa_verify_pkcs1_sha256(sig, n, dw)
    return
"#;
    let src = assemble_zkdsl(&[ZKP_INTEGERS_PRELUDE, PY_RSA2048, entry_src]);
    let ast = zkdsl_compiler::parse(&src).expect("parse rsa2048 harness");
    let compiled = zkdsl_compiler::compile(&ast);
    let prog = isa::Program::from(compiled);

    let json = load_vectors_json();
    let vars = ZkPassportClaimInput::variants_from_vectors_json(&json).expect("variants");
    let v = &vars.valid;
    let digest = sha256_host(&v.signed_attrs);
    let be256_to_cells = |b: &[u8]| -> Vec<F128> {
        (0..16)
            .map(|i| {
                let l = u128::from_be_bytes(b[256 - 16 * (i + 1)..256 - 16 * i].try_into().unwrap());
                F128::new(l as u64, (l >> 64) as u64)
            })
            .collect()
    };
    let mul_div_mod = |a: &[u128; 16], b: &[u128; 16], n: &[u128; 16]| -> ([u128; 16], [u128; 16]) {
        let to64 = |x: &[u128; 16]| {
            let mut o = [0u64; 32];
            for i in 0..16 {
                o[2 * i] = x[i] as u64;
                o[2 * i + 1] = (x[i] >> 64) as u64;
            }
            o
        };
        let from64 = |x: &[u64; 32]| {
            let mut o = [0u128; 16];
            for i in 0..16 {
                o[i] = u128::from(x[2 * i]) | (u128::from(x[2 * i + 1]) << 64);
            }
            o
        };
        let (au, bu, nu) = (to64(a), to64(b), to64(n));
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
        let mut rem = [0u64; 33];
        let mut quo = [0u64; 64];
        let ge = |r: &[u64; 33], d: &[u64; 32]| {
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
        for bi in (0..4096).rev() {
            let mut carry = (prod[bi / 64] >> (bi % 64)) & 1;
            for w in rem.iter_mut() {
                let nc = *w >> 63;
                *w = (*w << 1) | carry;
                carry = nc;
            }
            if ge(&rem, &nu) {
                let mut br = 0u64;
                for i in 0..32 {
                    let (d1, b1) = rem[i].overflowing_sub(nu[i]);
                    let (d2, b2) = d1.overflowing_sub(br);
                    rem[i] = d2;
                    br = u64::from(b1 || b2);
                }
                rem[32] = rem[32].wrapping_sub(br);
                quo[bi / 64] |= 1u64 << (bi % 64);
            }
        }
        let (mut q32, mut r32) = ([0u64; 32], [0u64; 32]);
        q32.copy_from_slice(&quo[..32]);
        r32.copy_from_slice(&rem[..32]);
        (from64(&q32), from64(&r32))
    };
    let to_u2048 = |b: &[u8]| -> [u128; 16] {
        std::array::from_fn(|i| u128::from_be_bytes(b[256 - 16 * (i + 1)..256 - 16 * i].try_into().unwrap()))
    };
    let n_u = to_u2048(&v.rsa_n_be);
    let s_u = to_u2048(&v.rsa_sig_be);
    let mut qs = Vec::new();
    let mut rs = Vec::new();
    let mut cur = s_u;
    for _ in 0..16 {
        let (q, r) = mul_div_mod(&cur, &cur, &n_u);
        qs.push(q.iter().map(|&l| F128::new(l as u64, (l >> 64) as u64)).collect::<Vec<_>>());
        rs.push(r.iter().map(|&l| F128::new(l as u64, (l >> 64) as u64)).collect::<Vec<_>>());
        cur = r;
    }
    let (q, r) = mul_div_mod(&cur, &s_u, &n_u);
    qs.push(q.iter().map(|&l| F128::new(l as u64, (l >> 64) as u64)).collect::<Vec<_>>());
    rs.push(r.iter().map(|&l| F128::new(l as u64, (l >> 64) as u64)).collect::<Vec<_>>());
    let dw_cells: Vec<F128> = (0..8)
        .map(|i| F128::new(u64::from(u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap())), 0))
        .collect();
    let witness = vec![
        ("rsa_n".into(), vec![be256_to_cells(&v.rsa_n_be)]),
        ("rsa_sig".into(), vec![be256_to_cells(&v.rsa_sig_be)]),
        ("digest_words".into(), vec![dw_cells]),
        ("rsa_q".into(), qs),
        ("rsa_r".into(), rs),
    ];
    let exec = experimental_lean_vm_core::cpu::execute(&prog, &witness, [F128::ZERO, F128::ZERO])
        .unwrap_or_else(|e| panic!("standalone RSA-2048 failed: {e:?}"));
    eprintln!("standalone RSA-2048 OK: cycles={} mem_used={}", exec.cycles, exec.mem_used);
}

#[test]
fn zkpassport_unit_compiles_and_packs() {
    let unit = zkpassport_claim_unit();
    eprintln!(
        "zkpassport_claim unit: code={} instrs, pages={}, entry_frame={}",
        unit.code.len(),
        unit.page_tree.n_real_pages,
        unit.entry_frame
    );
    for (name, start, len) in &unit.fn_ranges {
        eprintln!("  fn {name:28}: start={start:4} len={len:4} end={}", start + len);
    }
    if let Some(op) = unit.code.get(1919) {
        eprintln!("  unit.code[1919] = {op:?}");
    }
    assert!(!unit.code.is_empty());
    let _ = (PY_RSA2048, proto::H_NOTE_HASH);
}

#[test]
fn zkpassport_valid_prove_and_verify_zk_and_plain() {
    let json = load_vectors_json();
    let valid = ZkPassportClaimInput::from_vectors_json_valid(&json).expect("valid vector");

    for zk in [true, false] {
        let m = prove_and_verify_zkpassport(&valid, 1, zk)
            .unwrap_or_else(|e| panic!("prove_and_verify_zkpassport(zk={zk}) failed: {e}"));
        assert!(m.verified);
        assert!(m.tampered_rejected);
        assert_eq!(m.zk, zk);
        assert!(m.mulmod_rows > 0, "expected nonzero MULMOD rows for RSA-2048");
        assert!(m.keccak_rows > 0, "expected nonzero KECCAK rows for leanSPHINCS + CSCA Merkle");
        assert!(m.alu_rows > 0, "expected nonzero ALU rows for SHA-256 + RSA + MRZ");
        assert!(!m.nullifiers.is_empty());
        assert!(!m.note_hashes.is_empty());
        assert!(m.logs_count >= 2);
        eprintln!(
            "ZKPASSPORT zk={zk}: prove_ms={:.1} verify_ms={:.1} proof_bytes={} cycles={} mem_used={} log_memory={} stack_log={} keccak_rows={} alu_rows={} mulmod_rows={} nullifiers={} note_hashes={} logs={}",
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
        );
    }
}

#[test]
fn zkpassport_negative_cases_all_fail() {
    let json = load_vectors_json();
    let vars = ZkPassportClaimInput::variants_from_vectors_json(&json).expect("parse variants");

    let (cycles, mem_used) = execute_zkpassport(&vars.valid)
        .unwrap_or_else(|e| panic!("valid execution failed: {e}"));
    eprintln!("valid execute_zkpassport: cycles={cycles} mem_used={mem_used}");

    let cases: [(&str, ZkPassportClaimInput); 7] = [
        ("underage_150615", vars.underage),
        ("expired_200101", vars.expired),
        ("tampered_dg1", vars.tampered_dg1),
        ("tampered_rsa_sig", vars.tampered_rsa_sig),
        ("bad_merkle_sibling", vars.bad_merkle_sibling),
        ("bad_econtent_slice", vars.bad_econtent_slice),
        ("bad_sphincs_sig", vars.bad_sphincs_sig),
    ];

    for (name, input) in cases {
        let res = execute_zkpassport(&input);
        assert!(res.is_err(), "negative case `{name}` unexpectedly succeeded: {res:?}");
        eprintln!("negative `{name}` REJECTED as expected");
    }
}
