//! Integration and adversarial negative tests for Scenario 1 (PQ Private Token Transfer).

use std::fs;

use node_verifier::v3::{G_LOG_NR, G_LOG_RV, Item, decode};
use pq1::names;
use pq_demo_core::token::{
    TokenFault, TokenTransferParams, execute_token_transfer_with_fault,
    prepare_token_transfer_with_fault, prove_token_transfer,
};
use pq_demo_core::{hex_encode, verify_raw_tx};
use ring_kernel::mike_bench::world::decrypt_aes_cbc_note;
use ring_kernel::{fr_from_u64, keyed_hash};
use serde_json::Value;

fn parse_hex_32(s: &str) -> [u8; 32] {
    let hex = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(hex.len(), 64, "expected 32-byte hex string");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("valid hex");
    }
    out
}

fn load_token_vectors() -> (u64, u64, u64, [u8; 32], [u8; 32]) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../fixtures/crypto-vectors/vectors.json"
    );
    let raw = fs::read_to_string(path).expect("read vectors.json");
    let v: Value = serde_json::from_str(&raw).expect("parse vectors.json");
    let tok = &v["token"];
    (
        tok["initial_balance"].as_u64().expect("initial_balance"),
        tok["default_transfer_amount"]
            .as_u64()
            .expect("default_transfer_amount"),
        tok["expected_change_amount"]
            .as_u64()
            .expect("expected_change_amount"),
        parse_hex_32(tok["alice_secret_hex"].as_str().expect("alice_secret_hex")),
        parse_hex_32(tok["bob_secret_hex"].as_str().expect("bob_secret_hex")),
    )
}

fn assert_no_handshake_discovery_log(
    statement: &node_verifier::v3::TxPublicInputs,
    hs_addr: [u8; 32],
    token_addr: [u8; 32],
    recipient_addr: [u8; 32],
) {
    let dt = keyed_hash(names::HANDSHAKE_DISCOVERY_TAG, &[recipient_addr]);
    let leaked_hs = keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[hs_addr, dt]);
    let leaked_tok = keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[token_addr, dt]);
    for g in [G_LOG_NR, G_LOG_RV] {
        for item in &statement.groups[g] {
            if let Item::Log(flds) = item {
                let first = flds.first().copied().expect("log must have first field");
                assert_ne!(
                    first, leaked_hs,
                    "§8.10 privacy leak: HandshakeRegistry discovery log emitted for bob_addr"
                );
                assert_ne!(
                    first, leaked_tok,
                    "§8.10 privacy leak: Token discovery log emitted with HANDSHAKE_DISCOVERY_TAG(bob_addr)"
                );
                assert_ne!(
                    first, dt,
                    "§8.10 privacy leak: raw HANDSHAKE_DISCOVERY_TAG(bob_addr) emitted"
                );
                assert_ne!(
                    flds.len(),
                    37,
                    "§8.10 privacy leak: unexpected 37-field packed ML-KEM ciphertext log emitted"
                );
            }
        }
    }
}

#[test]
fn token_transfer_default_zk_and_non_zk_and_tamper_rejected() {
    let (init_bal, amt, expected_chg, alice_secret, _bob_secret) = load_token_vectors();
    let params = TokenTransferParams::default();
    assert_eq!(params.initial_balance, init_bal);
    assert_eq!(params.amount, amt);

    // Check wallet-side AES-256-CBC note decryption & ABSENCE of recipient-revealing discovery log.
    let prep_tx = prepare_token_transfer_with_fault(&params, TokenFault::None)
        .expect("prepare default token transfer");
    // Verify Alice's leanSPHINCS key was loaded from vectors.json.
    let expected_alice_pk =
        leansphincs::SigningKey::from_seed(&alice_secret, leansphincs::Profile::Standard)
            .verifying_key()
            .to_bytes()
            .to_vec();
    assert_eq!(prep_tx.sender_pk_hex, hex_encode(&expected_alice_pk));

    let sh_tok = keyed_hash(
        names::HANDSHAKE_SHARED_SECRET,
        &[prep_tx.mlkem_shared, prep_tx.token_addr],
    );
    let rec_tag = keyed_hash(names::LOG_TAG, &[sh_tok, fr_from_u64(0)]);
    let rec_first = keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[prep_tx.token_addr, rec_tag]);
    let rec_log = prep_tx.prepared.statement.groups[4]
        .iter()
        .find_map(|it| match it {
            Item::Log(flds) if flds.first() == Some(&rec_first) => Some(flds),
            _ => None,
        })
        .expect("recipient encrypted note log present in v3 statement");
    let rec_pt = decrypt_aes_cbc_note(&sh_tok, 0, rec_log, 7).expect("decrypt recipient note log");
    let decrypted_rec_amt = u128::from_le_bytes(rec_pt[32..48].try_into().unwrap());
    assert_eq!(decrypted_rec_amt, u128::from(amt));

    let sec_tok = keyed_hash(
        names::SELF_LOG_SECRET,
        &[prep_tx.alice_ivs, prep_tx.token_addr],
    );
    let chg_tag = keyed_hash(names::LOG_TAG, &[sec_tok, fr_from_u64(0)]);
    let chg_first = keyed_hash(names::PRIVATE_LOG_FIRST_FIELD, &[prep_tx.token_addr, chg_tag]);
    let chg_log = prep_tx.prepared.statement.groups[4]
        .iter()
        .find_map(|it| match it {
            Item::Log(flds) if flds.first() == Some(&chg_first) => Some(flds),
            _ => None,
        })
        .expect("change encrypted note log present in v3 statement");
    let chg_pt = decrypt_aes_cbc_note(&sec_tok, 0, chg_log, 7).expect("decrypt change note log");
    let decrypted_chg_amt = u128::from_le_bytes(chg_pt[32..48].try_into().unwrap());
    assert_eq!(decrypted_chg_amt, u128::from(expected_chg));

    // §8.10: ZERO HANDSHAKE_DISCOVERY_TAG(bob_addr) discovery log emitted anywhere!
    assert_no_handshake_discovery_log(
        &prep_tx.prepared.statement,
        prep_tx.hs_addr,
        prep_tx.token_addr,
        prep_tx.recipient_addr,
    );

    let expected_digest = hex_encode(&prep_tx.prepared.digest);

    for zk in [true, false] {
        let res = prove_token_transfer(&params, 1, zk)
            .unwrap_or_else(|e| panic!("prove_token_transfer(zk={zk}) failed: {e}"));
        assert_eq!(res.initial_balance, init_bal);
        assert_eq!(res.amount, amt);
        assert_eq!(res.change, expected_chg);
        assert!(res.metrics.verified);
        assert!(res.metrics.tampered_rejected);
        assert_eq!(res.metrics.zk, zk);
        assert_eq!(res.metrics.mulmod_rows, 0, "OP_MULMOD must be 0");
        assert!(res.metrics.keccak_rows > 0);
        assert!(res.metrics.logs_count >= 3);
        assert_eq!(res.sender_pk_hex.len(), 72); // 36-byte leanSPHINCS pk

        // Decode statement bytes and confirm nullifier + note hashes + ZERO discovery log.
        let decoded = decode(&res.metrics.statement_bytes).expect("decode v3 statement");
        assert_eq!(decoded.groups[4].len(), res.metrics.logs_count);
        assert_eq!(res.metrics.logs_count, 3, "expected 3 encrypted logs (hs_val self + recipient + change), no discovery log");
        assert_no_handshake_discovery_log(
            &decoded,
            prep_tx.hs_addr,
            prep_tx.token_addr,
            prep_tx.recipient_addr,
        );
        assert!(res.metrics.nullifiers.contains(&res.spend_nullifier));
        assert!(res.metrics.note_hashes.contains(&res.recipient_note_hash));
        assert!(res.metrics.note_hashes.contains(&res.change_note_hash));

        // Standalone raw verification matches expected digest.
        let got_digest = verify_raw_tx(
            &res.metrics.statement_bytes,
            &res.metrics.proof_raw_bytes,
            zk,
        )
        .unwrap_or_else(|e| panic!("verify_raw_tx(zk={zk}) failed: {e}"));
        assert_eq!(got_digest, expected_digest);

        // Non-ZK proof must be rejected under ClassPolicy::Zk.
        if !zk {
            assert!(
                verify_raw_tx(
                    &res.metrics.statement_bytes,
                    &res.metrics.proof_raw_bytes,
                    true
                )
                .is_err(),
                "non-ZK proof must be rejected under ClassPolicy::Zk"
            );
        }

        // Flip 1 byte in statement and 1 byte in proof -> both MUST be rejected.
        let mut bad_stmt = res.metrics.statement_bytes.clone();
        *bad_stmt.last_mut().expect("non-empty statement") ^= 1;
        assert!(verify_raw_tx(&bad_stmt, &res.metrics.proof_raw_bytes, zk).is_err());

        let mut bad_proof = res.metrics.proof_raw_bytes.clone();
        *bad_proof.last_mut().expect("non-empty proof") ^= 1;
        assert!(verify_raw_tx(&res.metrics.statement_bytes, &bad_proof, zk).is_err());

        eprintln!(
            "token_transfer zk={zk}: prove_ms={:.1} verify_ms={:.1} proof_bytes={} cycles={} mem_used={} log_memory={} pages={}/{} keccak_rows={} alu_rows={} mulmod_rows={} nullifiers={} note_hashes={} logs={} vk_id={}",
            res.metrics.prove_ms,
            res.metrics.verify_ms,
            res.metrics.proof_bytes,
            res.metrics.cycles,
            res.metrics.mem_used,
            res.metrics.log_memory,
            prep_tx.active_pages,
            prep_tx.total_pages,
            res.metrics.keccak_rows,
            res.metrics.alu_rows,
            res.metrics.mulmod_rows,
            res.metrics.nullifiers.len(),
            res.metrics.note_hashes.len(),
            res.metrics.logs_count,
            &res.metrics.vk_id_hex[..16],
        );
    }
}

#[test]
fn token_transfer_custom_amount_and_recipient_succeed() {
    let params = TokenTransferParams {
        initial_balance: 1000,
        amount: 123,
        recipient_seed: 7,
    };
    let res = prove_token_transfer(&params, 1, true)
        .expect("custom amount token transfer should prove and verify");
    assert_eq!(res.change, 877);
    assert_eq!(res.metrics.mulmod_rows, 0);
    assert!(res.metrics.verified);
    assert!(res.metrics.tampered_rejected);

    let default_tx = prepare_token_transfer_with_fault(&TokenTransferParams::default(), TokenFault::None)
        .expect("default tx");
    let custom_tx = prepare_token_transfer_with_fault(&params, TokenFault::None)
        .expect("custom tx");
    assert_ne!(default_tx.recipient_addr, custom_tx.recipient_addr);
    assert_ne!(default_tx.recipient_mlkem_ek, custom_tx.recipient_mlkem_ek);
}

#[test]
fn token_transfer_negative_cases_fail_cleanly() {
    // 1. Insufficient balance (1500 > 1000)
    let over = TokenTransferParams {
        initial_balance: 1000,
        amount: 1500,
        recipient_seed: 0,
    };
    let err = prove_token_transfer(&over, 1, true).expect_err("insufficient balance must fail");
    assert!(err.contains("insufficient balance"), "unexpected error: {err}");

    // 2. Zero transfer amount
    let zero = TokenTransferParams {
        initial_balance: 1000,
        amount: 0,
        recipient_seed: 0,
    };
    let err = prove_token_transfer(&zero, 1, true).expect_err("zero amount must fail");
    assert!(err.contains("greater than zero"), "unexpected error: {err}");

    // 3. Flipped leanSPHINCS signature bit
    let params = TokenTransferParams::default();
    let err = execute_token_transfer_with_fault(&params, TokenFault::FlipSphincsSigBit)
        .expect_err("flipped leanSPHINCS signature bit must fail execution");
    eprintln!("negative FlipSphincsSigBit rejected: {err}");

    // 4. Bad height-42 note Merkle proof sibling
    let err = execute_token_transfer_with_fault(&params, TokenFault::BadNoteMerkleSibling)
        .expect_err("bad note Merkle sibling must fail execution");
    eprintln!("negative BadNoteMerkleSibling rejected: {err}");
}
