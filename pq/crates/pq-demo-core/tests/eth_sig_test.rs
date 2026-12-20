use std::fs;

use pq_demo_core::eth_sig::{
    EthSigClaimParams, build_eth_sig_claim_tx, parse_hex_fixed, parse_hex_vec, prove_eth_sig_claim,
};
use pq_demo_core::verify_raw_tx;

fn load_vectors_json() -> serde_json::Value {
    let raw = fs::read_to_string("/mnt/user-data/zac/aztec-pq-demo/fixtures/crypto-vectors/vectors.json")
        .expect("read vectors.json");
    serde_json::from_str(&raw).expect("parse vectors.json")
}

#[test]
fn eth_sig_claim_valid_vector_zk_and_non_zk_and_tamper() {
    let root = load_vectors_json();
    let v = &root["eth_sig"];
    let params = EthSigClaimParams::from_vectors_json(&root.to_string()).expect("parse eth_sig vector");

    let (_, prep, meta) = build_eth_sig_claim_tx(&params).expect("build_eth_sig_claim_tx valid vector");
    assert_eq!(meta.eth_address_hex, v["eth_address_hex"].as_str().unwrap());
    assert_eq!(meta.eip191_digest_hex, v["eip191_digest_hex"].as_str().unwrap());
    let expected_digest = pq_demo_core::hex_encode(&prep.digest);

    for zk in [true, false] {
        let res = prove_eth_sig_claim(&params, 1, zk)
            .unwrap_or_else(|e| panic!("prove_eth_sig_claim(zk={zk}) failed: {e}"));
        let m = &res.metrics;
        assert!(m.verified);
        assert!(m.tampered_rejected);
        assert_eq!(m.zk, zk);
        assert!(m.mulmod_rows > 0, "expected real secp256k1 mulmod_rows > 0");
        assert!(m.keccak_rows > 0, "expected real keccak_rows > 0");
        assert!(m.alu_rows > 0, "expected real alu_rows > 0");
        assert_eq!(m.proof_bytes, m.proof_raw_bytes.len());
        assert_eq!(m.vk_id_hex.len(), 64);
        assert!(!m.nullifiers.is_empty());
        assert!(!m.note_hashes.is_empty());
        assert!(m.logs_count > 0);
        assert_eq!(res.eth_address_hex, v["eth_address_hex"].as_str().unwrap());
        assert_eq!(res.eip191_digest_hex, v["eip191_digest_hex"].as_str().unwrap());

        // Standalone raw verification under fixed KERNEL_VK.
        let got_digest = verify_raw_tx(&m.statement_bytes, &m.proof_raw_bytes, zk)
            .unwrap_or_else(|e| panic!("verify_raw_tx(zk={zk}) failed: {e}"));
        assert_eq!(got_digest, expected_digest);

        // Non-ZK proof must be rejected under ClassPolicy::Zk.
        if !zk {
            assert!(
                verify_raw_tx(&m.statement_bytes, &m.proof_raw_bytes, true).is_err(),
                "non-ZK proof must be rejected under zk=true"
            );
        }

        // Flip 1 byte in statement and 1 byte in proof.
        let mut bad_stmt = m.statement_bytes.clone();
        *bad_stmt.last_mut().unwrap() ^= 1;
        assert!(verify_raw_tx(&bad_stmt, &m.proof_raw_bytes, zk).is_err());

        let mut bad_proof = m.proof_raw_bytes.clone();
        *bad_proof.last_mut().unwrap() ^= 1;
        assert!(verify_raw_tx(&m.statement_bytes, &bad_proof, zk).is_err());

        eprintln!(
            "eth_sig_claim zk={zk}: prove_ms={:.1} verify_ms={:.1} proof_bytes={} cycles={} mem_used={} log_memory={} stack_log={} mulmod_rows={} keccak_rows={} alu_rows={} total_pages={} active_pages={} nullifiers={} note_hashes={} logs={} vk_id={}",
            m.prove_ms,
            m.verify_ms,
            m.proof_bytes,
            m.cycles,
            m.mem_used,
            m.log_memory,
            m.stack_log,
            m.mulmod_rows,
            m.keccak_rows,
            m.alu_rows,
            meta.total_pages,
            meta.active_pages,
            m.nullifiers.len(),
            m.note_hashes.len(),
            m.logs_count,
            &m.vk_id_hex[..16],
        );
    }
}

#[test]
fn eth_sig_claim_negative_vectors_all_rejected() {
    let root = load_vectors_json();
    let v = &root["eth_sig"];
    let neg = &v["negatives"];
    let base = EthSigClaimParams::from_vectors_json(&root.to_string()).expect("parse base vector");

    // 1. Flipped r
    let mut bad_r = base.clone();
    let rs = parse_hex_vec(neg["bad_r_sig_hex"].as_str().unwrap()).unwrap();
    bad_r.sig_r = rs[..32].try_into().unwrap();
    bad_r.sig_s = rs[32..64].try_into().unwrap();
    let e_r = build_eth_sig_claim_tx(&bad_r).expect_err("flipped r must fail");
    assert!(e_r.contains("Ring-1 execution failed"), "unexpected bad_r error: {e_r}");
    eprintln!("  [OK] bad_r rejected: {e_r}");

    // 2. Flipped s
    let mut bad_s = base.clone();
    let rs = parse_hex_vec(neg["bad_s_sig_hex"].as_str().unwrap()).unwrap();
    bad_s.sig_r = rs[..32].try_into().unwrap();
    bad_s.sig_s = rs[32..64].try_into().unwrap();
    let e_s = build_eth_sig_claim_tx(&bad_s).expect_err("flipped s must fail");
    assert!(e_s.contains("Ring-1 execution failed"), "unexpected bad_s error: {e_s}");
    eprintln!("  [OK] bad_s rejected: {e_s}");

    // 3. High-S signature
    let mut high_s = base.clone();
    let rs = parse_hex_vec(neg["high_s_sig_hex"].as_str().unwrap()).unwrap();
    high_s.sig_r = rs[..32].try_into().unwrap();
    high_s.sig_s = rs[32..64].try_into().unwrap();
    let e_hs = build_eth_sig_claim_tx(&high_s).expect_err("high-S sig must fail");
    assert!(e_hs.contains("Ring-1 execution failed"), "unexpected high_s error: {e_hs}");
    eprintln!("  [OK] high_s rejected: {e_hs}");

    // 4. Off-curve Q
    let mut off_curve = base.clone();
    off_curve.pub_y = parse_hex_fixed::<32>(neg["off_curve_pub_y_hex"].as_str().unwrap()).unwrap();
    let e_oc = build_eth_sig_claim_tx(&off_curve).expect_err("off-curve Q must fail");
    assert!(e_oc.contains("Ring-1 execution failed"), "unexpected off_curve error: {e_oc}");
    eprintln!("  [OK] off_curve rejected: {e_oc}");

    // 5. Wrong expected_eth_address
    let mut wrong_addr = base.clone();
    wrong_addr.expected_eth_address = parse_hex_fixed::<20>(neg["wrong_eth_address_hex"].as_str().unwrap()).unwrap();
    let e_wa = build_eth_sig_claim_tx(&wrong_addr).expect_err("wrong expected_eth_address must fail");
    assert!(e_wa.contains("Ring-1 execution failed"), "unexpected wrong_addr error: {e_wa}");
    eprintln!("  [OK] wrong_addr rejected: {e_wa}");

    // 6. Tampered message byte
    let mut bad_msg = base.clone();
    bad_msg.message = neg["tampered_message"].as_str().unwrap().as_bytes().to_vec();
    let e_bm = build_eth_sig_claim_tx(&bad_msg).expect_err("tampered message must fail");
    assert!(e_bm.contains("Ring-1 execution failed"), "unexpected bad_msg error: {e_bm}");
    eprintln!("  [OK] bad_msg rejected: {e_bm}");

    // 7. Flipped leanSPHINCS signature bit
    let mut bad_sphincs = base.clone();
    bad_sphincs.flip_sphincs_sig_bit = true;
    let e_sp = build_eth_sig_claim_tx(&bad_sphincs).expect_err("flipped leanSPHINCS sig bit must fail");
    assert!(e_sp.contains("Ring-1 execution failed"), "unexpected bad_sphincs error: {e_sp}");
    eprintln!("  [OK] bad_sphincs rejected: {e_sp}");

    // Also print which function in eth_sig_claim / acct_signed corresponds to each PC.
    let cu = pq_demo_core::eth_sig::eth_sig_unit();
    let us = ring_kernel::mike_bench::dsl::mike_units();
    for (label, err, unit) in [
        ("bad_r", &e_r, cu),
        ("bad_s", &e_s, cu),
        ("high_s", &e_hs, cu),
        ("off_curve", &e_oc, cu),
        ("wrong_addr", &e_wa, cu),
        ("bad_msg", &e_bm, cu),
        ("bad_sphincs", &e_sp, &us.acct_signed),
    ] {
        if let Some(rest) = err.split("pc: ").nth(1)
            && let Some(pc_s) = rest.split(',').next()
            && let Ok(pc) = pc_s.trim().parse::<u32>()
        {
            let fn_name = unit
                .fn_ranges
                .iter()
                .find(|&&(_, s, l)| s <= pc && pc < s + l)
                .map(|(n, _, _)| n.as_str())
                .unwrap_or("unknown");
            eprintln!("  [SITE] {label}: pc={pc} -> `{fn_name}`");
        }
    }

    eprintln!("All 7 negative EthSigClaim vectors cleanly rejected!");
}
