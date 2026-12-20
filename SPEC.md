# Aztec Mainnet v6 vs. Post-Quantum zkVM — Offline Proving Demo Specification

This repository demonstrates client-generated proofs for three representative Aztec private transactions, comparing:

- **Aztec Mainnet v6.1.0** — ClientIVC / Chonk folding (`@aztec-labs/pxe` + `@aztec-labs/bb.js` multithreaded WASM, BN254/Grumpkin, Poseidon2)
- **Post-Quantum Aztec (`aztec-zkvm`)** — Binary-field WHIR zkVM with Ring-0 Private Kernel (`KERNEL_VK`) + demand-paged Ring-1 contracts (`zkdsl`, `leanSPHINCS`, `ML-KEM-768`, `Keccak-256`, `u64` ALU GKR, `mulmod256` where required for classical signature verification)

**Hard rules:**
1. **100% offline at runtime.** No Aztec node, testnet, L1 RPC, or external CRS download at runtime.
2. **Zero shortcuts / zero stubs.** Every proof executes real account authentication, real cryptography, real state/Merkle proofs, real nullifiers, real private notes, and real encrypted logs — verified by independent soundness checks and negative tamper tests.
3. **ZK enabled by default** (`ZkPolicy::RequireZk` on PQ; mainnet-equivalent Chonk ZK on v6). The UI exposes an explicit toggle to compare PQ ZK on vs. ZK off (`AllowNonZk`).
4. **Independent adversarial gates.** Each scenario pair must pass a dedicated gate audit checking gate/cycle counts, valid proof verification, negative tamper rejection, and outcome parity before the web app integrates it.

---

## Scenario 1 — Private Token Transfer

### Inputs (editable in UI)
- Sender account (Alice) with initial private note balance `1000`
- Recipient account (Bob)
- Transfer `amount` (default `250`, must satisfy `0 < amount <= balance`)

### Exact Outcome Parity
| Aspect | Aztec Mainnet v6.1.0 | Post-Quantum Aztec (`aztec-zkvm`) |
|---|---|---|
| Account Auth | `SchnorrAccountContract` (Grumpkin Schnorr signature over tx payload) | `acct_signed` Ring-1 contract (`leansphincs.py` / `SLH-DSA-Keccak256-128s` signature over tx payload) |
| Fee Abstraction | Sponsored FPC / private fee setup (or no-op fee payer equivalent) | `fpc_pay` Ring-1 contract (`ECALL_SET_FEE_PAYER` + `ECALL_END_SETUP`) |
| Token Logic | Canonical v6.1.0 `Token::transfer` (`MessageDelivery::onchain_unconstrained()` with offchain-agreed `arbitrary-secret` tagging for Alice->Bob and `address-derived` for unconstrained self-send change notes, avoiding HandshakeRegistry completely per `aztec-v6` §8.10) | `tok_xfer` Ring-1 contract under `KERNEL_VK` |
| Input Note Spend | Height-42 note hash tree membership proof + spend nullifier | Height-42 note hash tree membership proof (`ECALL_GET_ANCHOR_FIELD`) + `ECALL_EMIT_NULLIFIER` |
| Balance Conservation | `u128` checked subtraction (`balance - amount`) | Full 128-bit balance conservation (`uint128_add`/`uint128_sub` via two 64-bit `alu_addc` limbs + `assert_in_k` range checks) |
| Outputs | Recipient `UintNote(amount)` + Sender change `UintNote(balance - amount)` | Recipient note (`ECALL_EMIT_NOTE`) + Sender change note (`ECALL_EMIT_NOTE`) |
| Encrypted Logs | Non-recipient-revealing delivery route (per `aztec-v6` §8.10; no HandshakeRegistry announcement) | Non-revealing offchain-agreed secret route (matches v6 §8.10; zero recipient-revealing HandshakeRegistry discovery logs); contract-siloed `ML-KEM-768` + `AES` encrypted note logs (`ECALL_EMIT_LOG`) |
| Public Effects | Nullifiers, new note hashes, encrypted logs, anchor header, protocol nullifier | Nullifiers, new note hashes, encrypted logs, anchor header, `OP_MULMOD == 0` |

### Gate 1 Acceptance Criteria
- v6 compiled with production `aztec compile` (NOT `--force-brillig`); `aztec profile gates` confirms real circuit gate counts (thousands+ per circuit, full Chonk stack).
- PQ proved under fixed `KERNEL_VK` with `OP_MULMOD == 0`, verified by both `ring_kernel` verifier and `node_verifier::Registry::verify_tx` (`ClassPolicy::Zk` and `ClassPolicy::AnyProof`).
- Negative tests pass: insufficient balance, flipped account signature bit, bad note Merkle proof, and 1-byte tampered proof/statement all FAIL verification. In `v6/scripts/test-token.ts`, the automated checks cover all 5 negative tests (a)-(e) — (a) over-balance transfer (`1500 > 750`) rejected, (b) 1-field-tampered Chonk proof (`+1 mod Fr.MODULUS`) rejected by `BBCircuitVerifier`, (c) flipped Schnorr account authwit signature rejected, (d) tampered public inputs/statement rejected by `BBCircuitVerifier`, and (e) corrupted note hash Merkle membership witness rejected — plus the §8.10 zero-handshake check (`0` recipient-revealing `HandshakeRegistry` announcements).

---

## Scenario 2 — Ethereum Signature Claim (`EthSigClaim`)

### Shared Deterministic Inputs (`fixtures/crypto-vectors/vectors.json`)
- Deterministic secp256k1 keypair `(sk, pub_x, pub_y)`
- Expected 20-byte Ethereum address `keccak256(pub_x || pub_y)[12..32]`
- Message (default `"Authorize Aztec claim #1"`) + `msg_len` + `nonce`
- Real EIP-191 `personal_sign` digest: `keccak256("\x19Ethereum Signed Message:\n" || ascii(msg_len) || message)`
- Real low-S ECDSA signature `(r, s)` (`1 <= r < n`, `1 <= s <= n/2`)

### Exact Outcome Parity
| Aspect | Aztec Mainnet v6.1.0 | Post-Quantum Aztec (`aztec-zkvm`) |
|---|---|---|
| Account Auth | `SchnorrAccountContract` | `acct_signed` (`leansphincs.py`) + `fpc_pay` |
| EIP-191 Digest | In-circuit `keccak256` over EIP-191 prefix + decimal length + message | In-VM native `keccak_cells` / `keccak` over identical byte sequence |
| ECDSA Verify | `std::ecdsa_secp256k1::verify_signature(pub_x, pub_y, sig, digest)` | Ring-1 secp256k1 verifier using `mulmod` (low-S check, on-curve `y² = x³ + 7`, `w = s⁻¹ mod n`, `R = u1·G + u2·Q`, `R.x mod n == r`) |
| Address Recovery | `keccak256(pub_x || pub_y)[12..32] == expected_eth_address` | Native `keccak(pub_x_be || pub_y_be)[12..32] == expected_eth_address` |
| Uniqueness Nullifier | `push_nullifier(poseidon2(DOMAIN_ETH_CLAIM, eth_addr, digest, nonce))` | `ECALL_EMIT_NULLIFIER(keccak(DOMAIN_ETH_CLAIM, eth_addr, digest, nonce))` |
| Private Note & Log | Private `ClaimNote { eth_address, msg_hash, nonce }` + encrypted log to caller | `ECALL_EMIT_NOTE` (`ClaimNote`) + `ECALL_EMIT_LOG` to caller |

### Gate 2 Acceptance Criteria
- Both v6 and PQ verify the exact same secp256k1 vector generated in `fixtures/crypto-vectors/vectors.json`.
- v6 `aztec profile gates` shows real `ecdsa_secp256k1` + `keccak256` constraint count (`>> 12`, typically tens of thousands of gates).
- PQ executes under `KERNEL_VK` and verifies via both `ring_kernel` verifier and `node_verifier::Registry::verify_tx`.
- Negative tests FAIL on both sides: flipped `r`, flipped `s`, high-S signature, off-curve pubkey, wrong `expected_eth_address`, tampered message byte, flipped account sig, tampered 1-byte proof/statement.

---

## Scenario 3 — zkPassport Verification (`ZKPassportClaim`)

Two genuinely different verification architectures producing **equivalent Aztec credential outcomes**:
- **v6 Mainnet:** Recursive BN254 UltraHonk verification of a zkPassport outer proof (`zkpassport_aztec_verifier` `v0.2.0-beta.8`, `ZKPassportRegistry`).
- **PQ zkVM:** Direct **100% Post-Quantum** ICAO-9303 Passive Authentication inside Ring-1 (SHA-256 + RSA-2048 PKCS#1 v1.5 `e = 65537` + depth-16 Keccak CSCA Merkle proof + TD3 MRZ age/expiry/nationality check — **no BN254 curves**).

### Exact Outcome Parity
| Aspect | Aztec Mainnet v6.1.0 | Post-Quantum Aztec (`aztec-zkvm`) |
|---|---|---|
| Account Auth | `SchnorrAccountContract` | `acct_signed` (`leansphincs.py`) + `fpc_pay` |
| Credential Check | `verify_zkpassport_proof_with_registry` (`bb_proof_verification::verify_honk_proof` + registry root checks + bound caller + domain/scope + `age >= 18`) | Ring-1 `zkpassport_claim.py`: `SHA-256(DG1)` inside `eContent`, `SHA-256(eContent)` inside CMS `SignedAttributes`, `SHA-256(SignedAttributes)`, RSA-2048 PKCS#1 v1.5 (`e = 2^16 + 1 = 65537`: `16` squarings + `1` multiply, `6,784` `mulmod` rows under `MULMOD256_U`/`p8=1` exact mod `2^256`), depth-16 Keccak CSCA Merkle proof against pinned `CSCA_MERKLE_ROOT`, TD3 MRZ `age >= MIN_AGE` (`18`) & expiry & nationality |
| Binding | `query.bind_user_address(caller)` + service domain & scope | Binds `msg_sender` + contract constants (`CSCA_MERKLE_ROOT`, `MIN_AGE = 18`, `SERVICE_DOMAIN`, `SERVICE_SCOPE`, `POLICY_ID = 1`) + `ref_date` bound to anchor block header timestamp |
| Uniqueness Nullifier | `emit_uniqueness_nullifier` (scoped per passport + domain + scope) | `ECALL_EMIT_NULLIFIER(keccak(DOM_ZKPASSPORT_NULL, dg1_hash, service_domain, service_scope))` |
| Private Note & Log | Private `CredentialNote { policy_id }` + encrypted log to caller | `ECALL_EMIT_NOTE` (`CredentialNote`) + `ECALL_EMIT_LOG` to caller |
| Privacy | No disclosed attributes published in public inputs | No raw MRZ / DOB / nationality published in public inputs |

### Gate 3 Acceptance Criteria
- v6 compiled with `zkpassport_aztec_verifier` tag `v0.2.0-beta.8` and real `aztec compile`; `aztec profile gates` confirms real production MegaHonk/Chonk gate count (`aztec profile gates` reports `21,411` gates for recursive `UltraVerifier` under `MegaCircuitBuilder`, NOT 12-gate `--force-brillig`).
- v6 proves & verifies a real `bb 6.1.0`-compatible outer proof (`fixture.json` is standard non-dev-mode `bb 6.1.0` `outer_count_5_age.json` with `domain="example.com"`, `scope=0`) against a seeded `ZKPassportRegistry` (warped past 24h `DelayedPublicMutable` delay in the snapshot).
- PQ `sha256.py` passes NIST SHA-256 vectors; `rsa2048.py` passes real RSA-2048 PKCS#1 v1.5 verification using exact `16` squarings + `1` multiply (`e = 2^16 + 1 = 65537`, `6,784` `mulmod` rows under `MULMOD256_U`/`p8=1` exact mod `2^256`); full `zkpassport_claim.py` pins `CSCA_MERKLE_ROOT`, `MIN_AGE = 18`, `SERVICE_DOMAIN`, `SERVICE_SCOPE`, `POLICY_ID = 1` as contract constants, binds `ref_date` to the anchor block header timestamp, executes under `KERNEL_VK`, and verifies via `node_verifier::Registry::verify_tx`.
- Negative tests FAIL: underage DOB (`age < 18`), expired passport, tampered DG1 byte, flipped RSA signature bit, bad CSCA Merkle sibling, wrong domain/scope/caller binding, 1-byte tampered proof/statement.

---

## Gate 4 — Zero-Network Browser E2E
- Production `vite build` served by `vite preview` with `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`.
- Headless Chromium (Playwright) asserts `crossOriginIsolated === true`.
- **Hard network block:** every request whose host is not `127.0.0.1` / `localhost` is aborted and **fails the test immediately**.
- All 6 proofs (v6 + PQ for Scenarios 1, 2, 3 with ZK ON) execute and verify cleanly in browser Web Workers.
- PQ ZK toggle verified for ZK OFF mode (`AllowNonZk`).
- "Tamper 1 byte & verify" returns `REJECTED` on all 6 proofs.
- Zero console errors / page errors.
