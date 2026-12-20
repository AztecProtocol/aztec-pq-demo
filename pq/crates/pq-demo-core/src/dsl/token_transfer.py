# Lightweight PQ Private Token Transfer (Ring-1, EntryAbi::Buffer).
#
# Matches Aztec Mainnet v6.1.0 `Token::transfer` and `aztec-zkvm` `wallet_contracts.rs`:
# - Zero in-circuit AES-256-CBC, zero HandshakeRegistry on-chain call, zero MULMOD.
# - Checks `0 < amt`, `in_amt >= amt`, exact balance conservation (`alu_addc`),
#   full height-42 `note_hash_tree` membership proof against Ring-0 anchor header,
#   scoped key validation (`ECALL_VALIDATE_KEY`), spent note nullifier, 2 output notes,
#   and 2 unconstrained off-circuit `pq-notes` Keccak-CTR+MAC encrypted logs via `ECALL_EMIT_LOG`.

def hash2(k0, k1, l0, l1, r0, r1):
    raw = StackBuf(2)
    keccak_cells([k0, k1, l0, l1, r0, r1], raw)
    return raw[0], raw[1]

def hash4(k0, k1, a0, a1, b0, b1, c0, c1, d0, d1):
    raw = StackBuf(2)
    keccak_cells([k0, k1, a0, a1, b0, b1, c0, c1, d0, d1], raw)
    return raw[0], raw[1]

def token_note_hash(o0, o1, amt, r0, r1):
    s0, s1 = hash2(K_MAP_0, K_MAP_1, BALANCES_SLOT, 0, o0, o1)
    d0, d1 = hash4(K_NHI_0, K_NHI_1, s0, s1, o0, o1, amt, 0, r0, 0)
    nh0, nh1 = hash2(K_NHI_0, K_NHI_1, d0, d1, r1, 0)
    return nh0, nh1

@inline
def nh_pair(c0, c1, s0, s1, bit):
    a0 = bit * (c0 + s0)
    a1 = bit * (c1 + s1)
    raw = StackBuf(2)
    keccak_cells([K_NHN_0, K_NHN_1, c0 + a0, c1 + a1, s0 + a0, s1 + a1], raw)
    return raw[0], raw[1]

def note_merkle_loop(c0, c1, idx, sibs, steps):
    m0, m1 = nh_pair(c0, c1, sibs[1], sibs[GEN], alu_and(idx, 1))
    n0, n1 = nh_pair(m0, m1, sibs[GEN ** 2], sibs[GEN ** 3], alu_and(idx, 2) / 2)
    steps_n = alu_add(steps, 18446744073709551615)
    if steps_n == 0:
        return n0, n1
    r0, r1 = note_merkle_loop(n0, n1, alu_shr(idx, 2), sibs * (GEN ** 4), steps_n)
    return r0, r1

def emit_unconstrained_log(u0, u1):
    log_buf = StackBuf(10)
    hint_witness(log_buf, "tok_pq_log")
    abi_log = StackBuf(6)
    abi_log[0] = EC_EMIT_LOG
    abi_log[1] = addr(log_buf)
    abi_log[2] = 5
    abi_log[3] = 1
    abi_log[4] = u0
    abi_log[5] = u1
    ecall(addr(abi_log))
    return

def entry(f0, f1, ptr, len_g, ret_len_g, tag, self0, self1):
    assert len_g == GEN ** 3
    assert ret_len_g == GEN

    to0 = ptr[1]
    to1 = ptr[GEN]
    amt = ptr[GEN ** 2]

    # In-circuit positive u64 transfer amount check.
    assert amt != 0
    assert_in_k(amt, 0)

    # Read spent note & output note witnesses.
    w = StackBuf(12)
    hint_witness(w, "tok_wit")
    # w = [in_amt, in_r0, in_r1, in_nonce0, in_nonce1, idx0, idx1, chg, out_r0, out_r1, chg_r0, chg_r1]
    in_amt = w[0]
    chg = w[7]
    assert_in_k(in_amt, 0)
    assert_in_k(chg, 0)
    # Exact 64-bit balance conservation: amt + chg == in_amt with zero carry.
    tot, carry = alu_addc(amt, chg, 0)
    assert carry == 0
    assert tot == in_amt

    # Fetch authenticated note_hash_tree root and scoped nullifier secret key.
    abi_rt = StackBuf(4)
    abi_rt[0] = EC_GET_ANCHOR
    abi_rt[1] = HF_NOTE_HASH
    ecall(addr(abi_rt))

    abi_key = StackBuf(6)
    abi_key[0] = EC_VALIDATE_KEY
    abi_key[1] = f0
    abi_key[2] = f1
    abi_key[3] = 0
    ecall(addr(abi_key))
    sk0 = abi_key[4]
    sk1 = abi_key[5]

    # Compute unique note hash and verify full height-42 note_hash_tree inclusion.
    in0, in1 = token_note_hash(f0, f1, in_amt, w[1], w[2])
    sn0, sn1 = hash2(K_SNH_0, K_SNH_1, self0, self1, in0, in1)
    u0, u1 = hash2(K_UNH_0, K_UNH_1, w[3], w[4], sn0, sn1)
    assert u0 + u1 != 0

    idx0 = w[5]
    idx1 = w[6]
    assert alu_and(idx0, 4294967295) == idx0
    assert alu_and(idx1, 1023) == idx1
    sibs = HeapBuf(84)
    hint_witness(sibs[0:84], "tok_sibs")
    m0, m1 = note_merkle_loop(u0, u1, idx0, sibs, 16)
    r0, r1 = note_merkle_loop(m0, m1, idx1, sibs * (GEN ** 64), 5)
    assert r0 == abi_rt[2]
    assert r1 == abi_rt[3]

    # Emit spend nullifier.
    nf0, nf1 = hash2(K_NNF_0, K_NNF_1, u0, u1, sk0, sk1)
    abi_nf = StackBuf(4)
    abi_nf[0] = EC_EMIT_NULL
    abi_nf[1] = nf0
    abi_nf[2] = nf1
    ecall(addr(abi_nf))

    # Emit recipient & change notes.
    to_nh0, to_nh1 = token_note_hash(to0, to1, amt, w[8], w[9])
    abi_tn = StackBuf(5)
    abi_tn[0] = EC_EMIT_NOTE
    abi_tn[1] = to_nh0
    abi_tn[2] = to_nh1
    ecall(addr(abi_tn))

    ch_nh0, ch_nh1 = token_note_hash(f0, f1, chg, w[10], w[11])
    abi_cn = StackBuf(5)
    abi_cn[0] = EC_EMIT_NOTE
    abi_cn[1] = ch_nh0
    abi_cn[2] = ch_nh1
    ecall(addr(abi_cn))

    # Emit 2 unconstrained off-circuit pq-notes encrypted logs (5 fields each: tag, ct0..ct2, mac).
    emit_unconstrained_log(abi_tn[3], abi_tn[4])
    emit_unconstrained_log(abi_cn[3], abi_cn[4])

    rb = StackBuf(1)
    rb[0] = 1
    abi_rb = StackBuf(3)
    abi_rb[0] = EC_RET_BUF
    abi_rb[1] = addr(rb)
    abi_rb[2] = GEN
    ecall(addr(abi_rb))
    return
