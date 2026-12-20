//! Gate 3 integration tests for PQ Direct ICAO-9303 `ZKPassportClaim`.

use pq_demo_core::zkpassport::{
    PY_RSA2048, PY_SHA256, PY_ZKPASSPORT_CLAIM, ZKP_INTEGERS_PRELUDE, ZkPassportClaimInput,
    assemble_zkdsl, execute_zkpassport, prove_and_verify_zkpassport, sha256_host,
    zkpassport_claim_unit,
};
use primitives::field::F128;
use verifier::proto;

fn load_vectors_json() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../fixtures/crypto-vectors/vectors.json");
    std::fs::read_to_string(path).expect("read vectors.json")
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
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
    let to_u2048 = |b: &[u8]| -> [u128; 16] {
        std::array::from_fn(|i| u128::from_be_bytes(b[256 - 16 * (i + 1)..256 - 16 * i].try_into().unwrap()))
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

    let build_wit = |n_be: &[u8], sig_be: &[u8], dg: &[u8; 32]| {
        let n_u = to_u2048(n_be);
        let s_u = to_u2048(sig_be);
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
            .map(|i| F128::new(u64::from(u32::from_be_bytes(dg[4 * i..4 * i + 4].try_into().unwrap())), 0))
            .collect();
        vec![
            ("rsa_n".into(), vec![be256_to_cells(n_be)]),
            ("rsa_sig".into(), vec![be256_to_cells(sig_be)]),
            ("digest_words".into(), vec![dw_cells]),
            ("rsa_q".into(), qs),
            ("rsa_r".into(), rs),
        ]
    };

    // 1. Valid signature succeeds.
    let exec = experimental_lean_vm_core::cpu::execute(
        &prog,
        &build_wit(&v.rsa_n_be, &v.rsa_sig_be, &digest),
        [F128::ZERO, F128::ZERO],
    )
    .unwrap_or_else(|e| panic!("standalone RSA-2048 valid failed: {e:?}"));
    eprintln!("standalone RSA-2048 OK: cycles={} mem_used={}", exec.cycles, exec.mem_used);

    // 2. Invalid RSA signature (1-bit flip) MUST fail.
    let res = experimental_lean_vm_core::cpu::execute(
        &prog,
        &build_wit(&v.rsa_n_be, &vars.tampered_rsa_sig.rsa_sig_be, &digest),
        [F128::ZERO, F128::ZERO],
    );
    assert!(res.is_err(), "1-bit flipped RSA signature unexpectedly succeeded");
    eprintln!("standalone RSA-2048 1-bit flip REJECTED");

    // 3. Valid signature with 1-bit flipped digest MUST fail.
    let mut bad_digest = digest;
    bad_digest[0] ^= 1;
    let res = experimental_lean_vm_core::cpu::execute(
        &prog,
        &build_wit(&v.rsa_n_be, &v.rsa_sig_be, &bad_digest),
        [F128::ZERO, F128::ZERO],
    );
    assert!(res.is_err(), "wrong digest unexpectedly succeeded");
    eprintln!("standalone RSA-2048 wrong digest REJECTED");

    // 4. sig == N MUST fail (non-canonical / unreduced signature).
    let res = experimental_lean_vm_core::cpu::execute(
        &prog,
        &build_wit(&v.rsa_n_be, &v.rsa_n_be, &digest),
        [F128::ZERO, F128::ZERO],
    );
    assert!(res.is_err(), "sig == N unexpectedly succeeded");
    eprintln!("standalone RSA-2048 sig == N REJECTED");

    // 5. sig == N + 1 (> N) MUST fail.
    let mut n_plus_1 = v.rsa_n_be.clone();
    for b in n_plus_1.iter_mut().rev() {
        let (nv, ov) = b.overflowing_add(1);
        *b = nv;
        if !ov {
            break;
        }
    }
    let res = experimental_lean_vm_core::cpu::execute(
        &prog,
        &build_wit(&v.rsa_n_be, &n_plus_1, &digest),
        [F128::ZERO, F128::ZERO],
    );
    assert!(res.is_err(), "sig == N + 1 unexpectedly succeeded");
    eprintln!("standalone RSA-2048 sig == N + 1 REJECTED");

    // 6. Malformed PKCS#1 v1.5 padding (0xFE in padding byte 10) with EXACT valid digest & DigestInfo.
    const TEST_BADPAD_N: &str = "0x9ddfb47d6468069587b3dcadba9eebce377471cfef0b76c0b154f0b3c12bc62e355a22bd0c1bdf204401448a6d012d4665ce0f73e5e0203dd780b78559e5ecdf2a8e5db85bbab236a6afcfee0c0f3f0e5ac8049612c0d0aada2273a91bb2e69abfc4ea4ea0e05457db446d2411ab34ebf1909367e9c29aed3169cd1747b5849ffb7f29866f76a789de23c44e91fcaa83334daec57497776543ed83265d7ca91ba6ce5b027d10c1a2a3340290a3ae60bc89db7266be9ebf7f960bbcea62cabfd078a4bc1bdecb7f936ab0c5dd0f061b3ce75efcfe682085a4985a70fad03e36f8e8d598c0acfd3f526b89699bc8693d02d944db8d8d2f0cc8cedd233dff6a665b";
    const TEST_BADPAD_SIG: &str = "0x2fe8a6ef3ee29ba243c84d609b85f146cfbc4df7ffc24c83a6b6229e8fd87c0476712d317c21cee627dc86a2cc321a42876b630bb99c1011613c42f138cfc2c3fed9d5e24144d62ceb6ab4ce410fcf1bde3f06fa406ea8cf94d2e2b2eab26ac4462e77ab8b9d9ac2bf90755247731706da13e57f35db8a6a15b90d32080dd1a9efc4db12505995177175fc59aa362d112e3cbb457e26122930590e255363492f41d1420965fa50c9d0f041e78d2f149c45cb17f6e9b130a63782e4b5a455b7a1e8961023c7f0e029cbef48543a4ee8b2046c8a4977aff141390324b68ec64299eba2166e7820db7d9564008a327e6aee1206a0d6e010df0189c4747d375f2146";
    // 7. Malformed PKCS#1 v1.5 block type (0x00 0x02 instead of 0x00 0x01) with EXACT valid digest & DigestInfo.
    const TEST_BADTYPE_SIG: &str = "0x2a2d4920807fd169d3bab418b229e6712e6dea810cd80db3727f5f23e08ca4f49a74200449280d73e7565e798730ce96a4ae56c542fa354320a17d86e86f8b3c1fa22cc95542e107cd29ded3d3d87a6e30a45a04fd852cb5f55c397b60f8d749584f87b373e0e3c122c9575c99d58e92ac1c1574a3e61113f1aeb851f625b6428c5b15deaa825a4291b2c7984c8612be63a89eb2b844dc0702a5cf475e71dd839f8ba3e98e7df2923d70adbd70a11fa4e079b3c8556fa2d935879bd44acef57797049e8401f8ebc0b3a40d9e1d213fc535bfaf541b6290933ec016d11f7d8409b9e24f63e583eac1f8652dbedb07e736b98b3f8c21f8ec39386f1f4ba1183b3e";

    let badpad_n = hex_decode(TEST_BADPAD_N);
    let badpad_sig = hex_decode(TEST_BADPAD_SIG);
    let badtype_sig = hex_decode(TEST_BADTYPE_SIG);
    assert!(
        experimental_lean_vm_core::cpu::execute(
            &prog,
            &build_wit(&badpad_n, &badpad_sig, &digest),
            [F128::ZERO, F128::ZERO],
        )
        .is_err(),
        "malformed PKCS#1 0xFE padding unexpectedly succeeded"
    );
    eprintln!("standalone RSA-2048 malformed PKCS#1 0xFE padding REJECTED");
    assert!(
        experimental_lean_vm_core::cpu::execute(
            &prog,
            &build_wit(&badpad_n, &badtype_sig, &digest),
            [F128::ZERO, F128::ZERO],
        )
        .is_err(),
        "malformed PKCS#1 block type 0x02 unexpectedly succeeded"
    );
    eprintln!("standalone RSA-2048 malformed PKCS#1 block type 0x02 REJECTED");
}

#[test]
fn zkpassport_date_pivot_and_calendar_rules() {
    // Strip `entry` from PY_ZKPASSPORT_CLAIM and call the exact date/pivot helpers in-circuit.
    let helpers = PY_ZKPASSPORT_CLAIM
        .split("\ndef entry(")
        .next()
        .expect("find def entry in zkpassport_claim.py");
    let main_src = r#"
def main():
    ref_ymd = StackBuf(3)
    hint_witness(ref_ymd, "ref_ymd")
    ref_year = ref_ymd[0]
    ref_month = ref_ymd[1]
    ref_day = ref_ymd[2]
    zkp_assert_valid_date(ref_year, ref_month, ref_day)
    ref_date = zkp_make_yyyymmdd(ref_year, ref_month, ref_day)

    ts_w = StackBuf(1)
    hint_witness(ts_w, "anchor_ts")
    ref_days = zkp_days_from_civil(ref_year, ref_month, ref_day)
    day_start = zkp_mul_const_u64(ref_days, SECONDS_PER_DAY)
    day_end = alu_add(day_start, SECONDS_PER_DAY)
    _, lo_br = u64_sub_b(ts_w[0], day_start, 0)
    assert lo_br == 0
    _, hi_br = u64_sub_b(ts_w[0], day_end, 0)
    assert hi_br == 1

    dob = StackBuf(3)
    hint_witness(dob, "dob_yymmdd")
    ref_century = zkp_div100_u64(ref_year)
    ref_yy, _ = u64_sub_b(ref_year, zkp_mul_const_u64(ref_century, 100), 0)
    _, dob_gt_ref = u64_sub_b(ref_yy, dob[0], 0)
    dob_cent = alu_add(ref_century, U64_MAX_M1) if dob_gt_ref == 1 else ref_century
    dob_yyyy = alu_add(zkp_mul_const_u64(dob_cent, 100), dob[0])
    zkp_assert_valid_date(dob_yyyy, dob[1], dob[2])
    dob_full = zkp_make_yyyymmdd(dob_yyyy, dob[1], dob[2])
    age_cutoff = alu_add(dob_full, const(K_MIN_AGE * 10000))
    _, age_br = u64_sub_b(ref_date, age_cutoff, 0)
    assert age_br == 0
    return
"#;
    let src = assemble_zkdsl(&[ZKP_INTEGERS_PRELUDE, PY_RSA2048, helpers, main_src]);
    let ast = zkdsl_compiler::parse(&src).expect("parse date harness");
    let compiled = zkdsl_compiler::compile(&ast);
    let prog = isa::Program::from(compiled);

    let run = |ry: u64, rm: u64, rd: u64, ts: u64, dyy: u64, dmm: u64, ddd: u64| {
        let witness = vec![
            ("ref_ymd".into(), vec![vec![F128::new(ry, 0), F128::new(rm, 0), F128::new(rd, 0)]]),
            ("anchor_ts".into(), vec![vec![F128::new(ts, 0)]]),
            ("dob_yymmdd".into(), vec![vec![F128::new(dyy, 0), F128::new(dmm, 0), F128::new(ddd, 0)]]),
        ];
        experimental_lean_vm_core::cpu::execute(&prog, &witness, [F128::ZERO, F128::ZERO])
    };

    // Valid baseline: 2026-12-20, DOB 1995-06-15.
    assert!(run(2026, 12, 20, 1_797_724_800, 95, 6, 15).is_ok()); // exact day_start
    assert!(run(2026, 12, 20, 1_797_811_199, 95, 6, 15).is_ok()); // exact day_end - 1
    // Timestamp out of bounds by 1 second.
    assert!(run(2026, 12, 20, 1_797_724_799, 95, 6, 15).is_err());
    assert!(run(2026, 12, 20, 1_797_811_200, 95, 6, 15).is_err());
    // Leap-year rules.
    assert!(run(2024, 2, 29, 1_709_164_800, 95, 6, 15).is_ok()); // 2024-02-29 valid leap day
    assert!(run(2000, 2, 29, 951_782_400, 70, 1, 1).is_ok());    // 2000-02-29 valid 400-yr leap day
    assert!(run(2026, 2, 29, 1_772_323_200, 95, 6, 15).is_err()); // 2026-02-29 invalid non-leap
    assert!(run(2026, 2, 31, 1_772_323_200, 95, 6, 15).is_err()); // 2026-02-31 invalid
    assert!(run(2026, 4, 31, 1_777_593_600, 95, 6, 15).is_err()); // 2026-04-31 invalid
    assert!(run(2100, 2, 29, 4_107_542_400, 50, 1, 1).is_err());  // 2100-02-29 invalid century non-leap
    // 2027 dynamic century pivot: DOB 270101 => 2027-01-01 (age 0, REJECTED), DOB 280101 => 1928-01-01 (age 99, OK).
    assert!(run(2027, 1, 15, 1_800_000_000, 27, 1, 1).is_err());
    assert!(run(2027, 1, 15, 1_800_000_000, 28, 1, 1).is_ok());
    eprintln!("date pivot & leap-year calendar rules verified!");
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
    assert!(!unit.code.is_empty());
    let _ = proto::H_NOTE_HASH;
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

    // Existing 7 negative cases + Gate 3 defect regression cases.
    let mut wrong_csca_root = vars.valid.clone();
    wrong_csca_root.csca_merkle_root[0] ^= 1;

    let mut forged_ref_date_fwd = vars.valid.clone();
    forged_ref_date_fwd.reference_date_yyyymmdd = 20261221;

    let mut forged_ref_date_back = vars.valid.clone();
    forged_ref_date_back.reference_date_yyyymmdd = 20261219;

    let mut invalid_feb31 = vars.valid.clone();
    invalid_feb31.reference_date_yyyymmdd = 20260231;

    let mut min_age_zero = vars.valid.clone();
    min_age_zero.min_age = 0;

    let mut wrong_domain = vars.valid.clone();
    wrong_domain.service_domain = "evil.example".to_string();

    let mut wrong_scope = vars.valid.clone();
    wrong_scope.service_scope = "other-scope".to_string();

    let mut wrong_policy_id = vars.valid.clone();
    wrong_policy_id.policy_id[0] = 2;

    let mut pivot_2027_infant = vars.valid.clone();
    pivot_2027_infant.anchor_timestamp = 1_800_000_000; // 2027-01-15 08:00:00 UTC
    pivot_2027_infant.reference_date_yyyymmdd = 20270115;
    pivot_2027_infant.dg1[62..68].copy_from_slice(b"270101");

    let mut bad_ec_prefix = vars.valid.clone();
    bad_ec_prefix.econtent[0] ^= 1;

    let mut bad_sa_prefix = vars.valid.clone();
    bad_sa_prefix.signed_attrs[0] ^= 1;

    let cases: Vec<(&str, ZkPassportClaimInput)> = vec![
        ("underage_150615", vars.underage),
        ("expired_200101", vars.expired),
        ("tampered_dg1", vars.tampered_dg1),
        ("tampered_rsa_sig", vars.tampered_rsa_sig),
        ("bad_merkle_sibling", vars.bad_merkle_sibling),
        ("bad_econtent_slice", vars.bad_econtent_slice),
        ("bad_sphincs_sig", vars.bad_sphincs_sig),
        ("wrong_csca_root", wrong_csca_root),
        ("forged_ref_date_fwd", forged_ref_date_fwd),
        ("forged_ref_date_back", forged_ref_date_back),
        ("invalid_calendar_date_feb31", invalid_feb31),
        ("min_age_zero", min_age_zero),
        ("wrong_service_domain", wrong_domain),
        ("wrong_service_scope", wrong_scope),
        ("wrong_policy_id", wrong_policy_id),
        ("pivot_2027_infant_dob_270101", pivot_2027_infant),
        ("bad_econtent_asn1_prefix", bad_ec_prefix),
        ("bad_signed_attrs_asn1_prefix", bad_sa_prefix),
    ];

    for (name, input) in cases {
        let res = execute_zkpassport(&input);
        assert!(res.is_err(), "negative case `{name}` unexpectedly succeeded: {res:?}");
        eprintln!("negative `{name}` REJECTED as expected");
    }
}
