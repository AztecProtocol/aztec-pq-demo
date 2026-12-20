# Scenario 3: Direct PQ ICAO-9303 Passive Authentication (`ZKPassportClaim`) in Ring-1.
#
# Entry ABI: EntryAbi::Buffer (f0, f1, ptr, len_g, ret_len_g, tag, self0, self1)
# App args passed in `ptr` (len_g == GEN ** 10):
#   ptr[0..2] = service_domain_hash (2 cells)
#   ptr[2..4] = service_scope_hash (2 cells)
#   ptr[4]    = reference_date_yyyymmdd
#   ptr[5]    = min_age
#   ptr[6..8] = policy_id (2 cells)
#   ptr[8..10]= csca_merkle_root (2 cells) — pinned registry root bound into account-signed payload
#
# No raw MRZ, DOB, or nationality is emitted in any public input or nullifier!

DOM_ZKPASSPORT_NULL = 1514950734
DOM_CRED_NOTE = 1129465156
ECALL_ZKP_EMIT_NULL = 1
ECALL_ZKP_EMIT_NOTE = 2
ECALL_ZKP_EMIT_LOG = 9
ECALL_ZKP_RET_BUF = 24


def zkp_check_bytes(dst, n_len: Const):
    for ig in mul_range(1, GEN ** n_len):
        b = dst[ig]
        assert alu_and(b, 255) == b
    return


def zkp_ascii_digit(b):
    # Enforce b in ['0' (48), '9' (57)] and return numeric digit 0..9.
    d, br_lo = u64_sub_b(b, 48, 0)
    assert br_lo == 0
    _, br_hi = u64_sub_b(d, 10, 0)
    assert br_hi == 1
    return d


def zkp_parse_yymmdd(buf_p):
    # Parse 6 ASCII digits at buf_p[GEN**0 .. GEN**5] into (yy, mm, dd).
    d0 = zkp_ascii_digit(buf_p[GEN ** 0])
    d1 = zkp_ascii_digit(buf_p[GEN ** 1])
    d2 = zkp_ascii_digit(buf_p[GEN ** 2])
    d3 = zkp_ascii_digit(buf_p[GEN ** 3])
    d4 = zkp_ascii_digit(buf_p[GEN ** 4])
    d5 = zkp_ascii_digit(buf_p[GEN ** 5])
    # Multiply by 10 via shifts: 10*x = 8*x + 2*x (exact, no overflow since d <= 9).
    yy = alu_add(alu_add(alu_shl(d0, 3), alu_shl(d0, 1)), d1)
    mm = alu_add(alu_add(alu_shl(d2, 3), alu_shl(d2, 1)), d3)
    dd = alu_add(alu_add(alu_shl(d4, 3), alu_shl(d4, 1)), d5)
    # Check 1 <= mm <= 12 and 1 <= dd <= 31.
    _, m_lo = u64_sub_b(mm, 1, 0)
    assert m_lo == 0
    _, m_hi = u64_sub_b(mm, 13, 0)
    assert m_hi == 1
    _, d_lo = u64_sub_b(dd, 1, 0)
    assert d_lo == 0
    _, d_hi = u64_sub_b(dd, 32, 0)
    assert d_hi == 1
    return yy, mm, dd


def zkp_mul_const_u64(x, c_val: Const):
    # Exact multiplication by small constant using shift-add via alu_add (safe for YYYYMMDD).
    acc = 0
    for bit in unroll(0, 16):
        if const((c_val // (2 ** bit)) % 2 == 1):
            acc = alu_add(acc, alu_shl(x, bit))
    return acc


def zkp_make_yyyymmdd(yyyy, mm, dd):
    return alu_add(alu_add(zkp_mul_const_u64(yyyy, 10000), zkp_mul_const_u64(mm, 100)), dd)


def zkp_bswap128(x):
    # Byte-swap a 128-bit cell (converting LE 128-bit limb to BE 16-byte cell for keccak_cells).
    lo, hi = rsa_split_f128(x)
    # Reverse bytes of lo -> new_hi, reverse bytes of hi -> new_lo.
    n_lo = 0
    n_hi = 0
    for i in unroll(0, 8):
        b_hi = alu_and(alu_shr(hi, const(8 * i)), 255)
        n_lo = n_lo + alu_shl(b_hi, const(8 * (7 - i)))
        b_lo = alu_and(alu_shr(lo, const(8 * i)), 255)
        n_hi = n_hi + alu_shl(b_lo, const(8 * (7 - i)))
    return n_lo + 18446744073709551616 * n_hi


def zkp_csca_merkle_step(c0, c1, idx, sib_p, rem):
    bit = alu_and(idx, 1)
    s0 = sib_p[GEN ** 0]
    s1 = sib_p[GEN ** 1]
    a0 = bit * (c0 + s0)
    a1 = bit * (c1 + s1)
    nxt = StackBuf(2)
    keccak_cells([c0 + a0, c1 + a1, s0 + a0, s1 + a1], nxt)
    rem_n = alu_add(rem, 18446744073709551615)
    if rem_n == 0:
        return nxt[0], nxt[1]
    r0, r1 = zkp_csca_merkle_step(nxt[0], nxt[1], alu_shr(idx, 1), sib_p * (GEN ** 2), rem_n)
    return r0, r1


def zkp_assert_slice_eq32(a_ptr, b_ptr):
    for ig in mul_range(1, GEN ** 32):
        assert a_ptr[ig] == b_ptr[ig]
    return


def entry(f0, f1, ptr, len_g, ret_len_g, tag, self0, self1):
    assert len_g == GEN ** 10
    assert ret_len_g == GEN

    dom0 = ptr[GEN ** 0]
    dom1 = ptr[GEN ** 1]
    scp0 = ptr[GEN ** 2]
    scp1 = ptr[GEN ** 3]
    ref_date = ptr[GEN ** 4]
    min_age = ptr[GEN ** 5]
    pol0 = ptr[GEN ** 6]
    pol1 = ptr[GEN ** 7]
    csca_rt0 = ptr[GEN ** 8]
    csca_rt1 = ptr[GEN ** 9]

    # 1. Allocate all HeapBufs before any function call (zkdsl rule).
    dg1 = HeapBuf(93)
    ec = HeapBuf(61)
    sa = HeapBuf(74)
    dg1_w = HeapBuf(8)
    ec_w = HeapBuf(8)
    sa_w = HeapBuf(8)
    dg1_b = HeapBuf(32)
    ec_b = HeapBuf(32)
    rsa_n = HeapBuf(16)
    rsa_sig = HeapBuf(16)
    sibs = HeapBuf(32)
    hint_witness(dg1[0:93], "zkp_dg1")
    hint_witness(ec[0:61], "zkp_econtent")
    hint_witness(sa[0:74], "zkp_signed_attrs")
    zkp_check_bytes(dg1, 93)
    zkp_check_bytes(ec, 61)
    zkp_check_bytes(sa, 74)

    # Validate TD3 DG1 ASN.1 header: 61 5B 5F 1F 58
    assert dg1[GEN ** 0] == 97
    assert dg1[GEN ** 1] == 91
    assert dg1[GEN ** 2] == 95
    assert dg1[GEN ** 3] == 31
    assert dg1[GEN ** 4] == 88

    # Parse DOB at mrz[57..63] = dg1[62..68] and expiry at mrz[65..71] = dg1[70..76].
    dob_yy, dob_mm, dob_dd = zkp_parse_yymmdd(dg1 * (GEN ** 62))
    _, dob_c20 = u64_sub_b(dob_yy, 27, 0)
    dob_yyyy = alu_add(2000, dob_yy) if dob_c20 == 1 else alu_add(1900, dob_yy)
    dob_full = zkp_make_yyyymmdd(dob_yyyy, dob_mm, dob_dd)
    # Age check: dob_full + min_age * 10000 <= ref_date (i.e. ref_date >= dob_full + min_age * 10000).
    _, min_age_ok = u64_sub_b(min_age, 150, 0)
    assert min_age_ok == 1
    age_cutoff = alu_add(dob_full, zkp_mul_const_u64(min_age, 10000))
    _, age_br = u64_sub_b(ref_date, age_cutoff, 0)
    assert age_br == 0

    # Expiry check: 2000+YY, MM, DD >= ref_date.
    exp_yy, exp_mm, exp_dd = zkp_parse_yymmdd(dg1 * (GEN ** 70))
    exp_full = zkp_make_yyyymmdd(alu_add(2000, exp_yy), exp_mm, exp_dd)
    _, exp_br = u64_sub_b(exp_full, ref_date, 0)
    assert exp_br == 0

    # 2. Hash DG1, assert SHA-256(DG1) matches eContent[29..61].
    k_tab = sha256_k_table()
    sha256_hash_bytes_le119(k_tab, dg1, 93, dg1_w)
    sha256_words_to_bytes(dg1_w, dg1_b)
    zkp_assert_slice_eq32(dg1_b, ec * (GEN ** 29))

    # 3. Hash eContent, assert SHA-256(eContent) matches SignedAttributes[42..74].
    sha256_hash_bytes_le119(k_tab, ec, 61, ec_w)
    sha256_words_to_bytes(ec_w, ec_b)
    zkp_assert_slice_eq32(ec_b, sa * (GEN ** 42))

    # 4. Hash SignedAttributes.
    sha256_hash_bytes_le119(k_tab, sa, 74, sa_w)

    # 5. Verify RSA-2048 PKCS#1 v1.5 (e = 65537) signature over SHA-256(SignedAttributes).
    hint_witness(rsa_n[0:16], "zkp_rsa_n")
    hint_witness(rsa_sig[0:16], "zkp_rsa_sig")
    rsa_verify_pkcs1_sha256(rsa_sig, rsa_n, sa_w)

    # 6. Compute dsc_leaf = Keccak-256(N_be) and verify depth-16 CSCA Merkle inclusion proof.
    leaf = StackBuf(2)
    n0 = zkp_bswap128(rsa_n[GEN ** 15])
    n1 = zkp_bswap128(rsa_n[GEN ** 14])
    n2 = zkp_bswap128(rsa_n[GEN ** 13])
    n3 = zkp_bswap128(rsa_n[GEN ** 12])
    n4 = zkp_bswap128(rsa_n[GEN ** 11])
    n5 = zkp_bswap128(rsa_n[GEN ** 10])
    n6 = zkp_bswap128(rsa_n[GEN ** 9])
    n7 = zkp_bswap128(rsa_n[GEN ** 8])
    n8 = zkp_bswap128(rsa_n[GEN ** 7])
    n9 = zkp_bswap128(rsa_n[GEN ** 6])
    n10 = zkp_bswap128(rsa_n[GEN ** 5])
    n11 = zkp_bswap128(rsa_n[GEN ** 4])
    n12 = zkp_bswap128(rsa_n[GEN ** 3])
    n13 = zkp_bswap128(rsa_n[GEN ** 2])
    n14 = zkp_bswap128(rsa_n[GEN ** 1])
    n15 = zkp_bswap128(rsa_n[GEN ** 0])
    keccak_cells([n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14, n15], leaf)

    idx_w = StackBuf(1)
    hint_witness(idx_w, "zkp_csca_idx")
    assert alu_and(idx_w[0], 65535) == idx_w[0]
    hint_witness(sibs[0:32], "zkp_csca_sibs")
    rt0, rt1 = zkp_csca_merkle_step(leaf[0], leaf[1], idx_w[0], sibs, 16)
    assert rt0 == csca_rt0
    assert rt1 == csca_rt1

    # 7. Emit privacy-preserving scoped uniqueness nullifier bound to caller domain/scope.
    #    Uses dg1_hash (NO raw MRZ/DOB/nationality leaked!).
    dg1_h0, dg1_h1 = sha256_words_to_le_cells(dg1_w)
    nf = StackBuf(2)
    keccak_cells([DOM_ZKPASSPORT_NULL, dg1_h0, dg1_h1, dom0, dom1, scp0, scp1], nf)
    abi_nf = StackBuf(3)
    abi_nf[0] = ECALL_ZKP_EMIT_NULL
    abi_nf[1] = nf[0]
    abi_nf[2] = nf[1]
    ecall(addr(abi_nf))

    # 8. Emit private CredentialNote { caller, policy_id, domain, scope, rand }.
    rnd = StackBuf(1)
    hint_witness(rnd, "zkp_note_rand")
    nh = StackBuf(2)
    keccak_cells([DOM_CRED_NOTE, f0, f1, pol0, pol1, dom0, dom1, scp0, scp1, rnd[0]], nh)
    abi_nh = StackBuf(5)
    abi_nh[0] = ECALL_ZKP_EMIT_NOTE
    abi_nh[1] = nh[0]
    abi_nh[2] = nh[1]
    ecall(addr(abi_nh))

    # 9. Emit encrypted log linked to CredentialNote (Keccak-CTR + MAC style).
    sec = StackBuf(3)
    hint_witness(sec, "zkp_log_sec")
    tag_c = StackBuf(2)
    key_c = StackBuf(2)
    keccak_cells([sec[0], sec[1], self0, self1, sec[2]], tag_c)
    keccak_cells([tag_c[0], tag_c[1], f0, f1], key_c)
    ks0 = StackBuf(2)
    ks1 = StackBuf(2)
    keccak_cells([key_c[0], key_c[1], 0], ks0)
    keccak_cells([key_c[0], key_c[1], 1], ks1)
    ct0 = pol0 + ks0[0]
    ct1 = pol1 + ks0[1]
    ct2 = f0 + ks1[0]
    ct3 = f1 + ks1[1]
    mac = StackBuf(2)
    keccak_cells([key_c[0], key_c[1], ct0, ct1, ct2, ct3], mac)
    log_buf = StackBuf(12)
    log_buf[0] = tag_c[0]
    log_buf[1] = tag_c[1]
    log_buf[2] = ct0
    log_buf[3] = ct1
    log_buf[4] = ct2
    log_buf[5] = ct3
    log_buf[6] = mac[0]
    log_buf[7] = mac[1]
    log_buf[8] = dom0
    log_buf[9] = dom1
    log_buf[10] = scp0
    log_buf[11] = scp1
    abi_log = StackBuf(6)
    abi_log[0] = ECALL_ZKP_EMIT_LOG
    abi_log[1] = addr(log_buf)
    abi_log[2] = 6
    abi_log[3] = 1
    abi_log[4] = abi_nh[3]
    abi_log[5] = abi_nh[4]
    ecall(addr(abi_log))

    rb = StackBuf(1)
    rb[0] = 1
    abi_rb = StackBuf(3)
    abi_rb[0] = ECALL_ZKP_RET_BUF
    abi_rb[1] = addr(rb)
    abi_rb[2] = GEN
    ecall(addr(abi_rb))
    return
