# Scenario 3: Direct PQ ICAO-9303 Passive Authentication (`ZKPassportClaim`) in Ring-1.
#
# Entry ABI: EntryAbi::Buffer (f0, f1, ptr, len_g, ret_len_g, tag, self0, self1)
# App args passed in `ptr` (len_g == GEN ** 10):
#   ptr[0..2] = service_domain_hash (2 cells) — asserted == pinned K_SERVICE_DOMAIN
#   ptr[2..4] = service_scope_hash (2 cells)  — asserted == pinned K_SERVICE_SCOPE
#   ptr[4]    = reference_date_yyyymmdd       — bound to Ring-0 anchor header[16] timestamp
#   ptr[5]    = min_age                       — asserted == pinned K_MIN_AGE (18)
#   ptr[6..8] = policy_id (2 cells)           — asserted == pinned K_POLICY_ID (1)
#   ptr[8..10]= csca_merkle_root (2 cells)    — asserted == pinned K_CSCA_ROOT
#
# Security properties:
# - CSCA Merkle root, MIN_AGE, SERVICE_DOMAIN, SERVICE_SCOPE, and POLICY_ID are
#   compile-time contract constants; caller-supplied args are strictly asserted equal
#   and constants are used directly in all checks and state emissions.
# - reference_date_yyyymmdd is decomposed via private hint `zkp_ref_ymd`, validated as
#   a real Gregorian calendar date (leap-year-aware), and bound to Ring-0 anchor block
#   header timestamp (header[16]) via Howard Hinnant `days_from_civil` in exact u64 ALU.
# - DOB century pivot is derived dynamically from `ref_year % 100`.
# - Fixed ICAO-9303 ASN.1 DER prefixes of DG1, eContent, and SignedAttributes are checked.
# - Encrypted credential log derives `key_c` from the private viewing secret `zkp_log_sec`
#   (domain-separated Keccak-CTR + MAC) so public `tag_c` cannot act as a recipient oracle.
# - No raw MRZ, DOB, or nationality is emitted in any public input or nullifier!

DOM_ZKPASSPORT_NULL = 1514950734
DOM_CRED_NOTE = 1129465156

# Unconstrained off-circuit `pq-notes` Keccak-CTR+MAC log emission (matching v6 MessageDelivery::onchain_unconstrained).

# Pinned CSCA Merkle root (fixtures/crypto-vectors/vectors.json `csca_merkle_root_hex`).
K_CSCA_ROOT_0 = 13430896840414439589659477506684548239
K_CSCA_ROOT_1 = 89866603087890140676824969408132289149

# Pinned policy constants.
K_SERVICE_DOMAIN_0 = 237211091644782652875743018954553272836  # keccak256("demo.aztec.network") lo
K_SERVICE_DOMAIN_1 = 66622265133200428239651876549860167124   # keccak256("demo.aztec.network") hi
K_SERVICE_SCOPE_0 = 138193786923555596227950019043344256566   # keccak256("age-18-credential") lo
K_SERVICE_SCOPE_1 = 86907558367794614293673927403590908573    # keccak256("age-18-credential") hi
K_POLICY_ID_0 = 1
K_POLICY_ID_1 = 0
K_MIN_AGE = 18

ECALL_ZKP_EMIT_NULL = 1
ECALL_ZKP_EMIT_NOTE = 2
ECALL_ZKP_GET_ANCHOR_FIELD = 6
ECALL_ZKP_EMIT_LOG = 9
ECALL_ZKP_RET_BUF = 24
HEADER_TIMESTAMP_IDX = 16
SECONDS_PER_DAY = 86400
U64_MAX_M1 = 18446744073709551615
U64_MINUS_3 = 18446744073709551613


def zkp_check_bytes(dst, n_len: Const):
    for ig in mul_range(1, GEN ** n_len):
        b = dst[ig]
        assert alu_and(b, 255) == b
    return


def zkp_mul_const_u64(x, c_val: Const):
    # Exact multiplication by constant c_val < 2^18 using shift-add via alu_add.
    acc = 0
    for bit in unroll(0, 18):
        if const((c_val // (2 ** bit)) % 2 == 1):
            acc = alu_add(acc, alu_shl(x, bit))
    return acc


def zkp_make_yyyymmdd(yyyy, mm, dd):
    return alu_add(alu_add(zkp_mul_const_u64(yyyy, 10000), zkp_mul_const_u64(mm, 100)), dd)


def zkp_div100_u64(x):
    # Exact floor(x / 100) for 0 <= x <= 9999: (x * 167773) >> 24.
    return alu_shr(zkp_mul_const_u64(x, 167773), 24)


def zkp_div400_u64(x):
    # Exact floor(x / 400) for 0 <= x <= 9999: (x * 41944) >> 24.
    return alu_shr(zkp_mul_const_u64(x, 41944), 24)


def zkp_assert_valid_date(yyyy, mm, dd):
    # Validate 1 <= mm <= 12 and leap-year-aware 1 <= dd <= days_in_month(yyyy, mm).
    _, m_lo = u64_sub_b(mm, 1, 0)
    assert m_lo == 0
    _, m_hi = u64_sub_b(mm, 13, 0)
    assert m_hi == 1
    _, d_lo = u64_sub_b(dd, 1, 0)
    assert d_lo == 0
    _, d_hi = u64_sub_b(dd, 32, 0)
    assert d_hi == 1
    # 30-day months: Apr(4), Jun(6), Sep(9), Nov(11).
    if (mm + 4) * (mm + 6) * (mm + 9) * (mm + 11) == 0:
        _, d30_hi = u64_sub_b(dd, 31, 0)
        assert d30_hi == 1
    if mm == 2:
        div4 = 1 if alu_and(yyyy, 3) == 0 else 0
        y_d100 = zkp_div100_u64(yyyy)
        y_r100, _ = u64_sub_b(yyyy, zkp_mul_const_u64(y_d100, 100), 0)
        not_div100 = 0 if y_r100 == 0 else 1
        y_d400 = zkp_div400_u64(yyyy)
        y_r400, _ = u64_sub_b(yyyy, zkp_mul_const_u64(y_d400, 400), 0)
        div400 = 1 if y_r400 == 0 else 0
        # Mutually exclusive: not_div100 + div400 is strictly 0 or 1 in GF(2^128).
        leap = div4 * (not_div100 + div400)
        max_feb = alu_add(28, leap)
        _, feb_br = u64_sub_b(max_feb, dd, 0)
        assert feb_br == 0
    return


def zkp_days_from_civil(y, m, d):
    # Preconditions: 1970 <= y <= 9999, valid Gregorian (y, m, d).
    # Returns exact Unix days since 1970-01-01 using Howard Hinnant's algorithm in u64 ALU.
    _, m_le_2 = u64_sub_b(m, 3, 0)
    y_adj = alu_add(y, U64_MAX_M1) if m_le_2 == 1 else y
    era = zkp_div400_u64(y_adj)
    yoe, _ = u64_sub_b(y_adj, zkp_mul_const_u64(era, 400), 0)
    mp = alu_add(m, 9) if m_le_2 == 1 else alu_add(m, U64_MINUS_3)
    m153 = alu_add(zkp_mul_const_u64(mp, 153), 2)
    doy_m = alu_shr(zkp_mul_const_u64(m153, 13108), 16)
    doy = alu_add(doy_m, alu_add(d, U64_MAX_M1))
    yoe_div4 = alu_shr(yoe, 2)
    yoe_div100 = zkp_div100_u64(yoe)
    doe_a = alu_add(zkp_mul_const_u64(yoe, 365), yoe_div4)
    doe_b, _ = u64_sub_b(doe_a, yoe_div100, 0)
    doe = alu_add(doe_b, doy)
    total = alu_add(zkp_mul_const_u64(era, 146097), doe)
    days, days_br = u64_sub_b(total, 719468, 0)
    assert days_br == 0
    return days


def zkp_get_anchor_timestamp():
    abi = StackBuf(4)
    abi[0] = ECALL_ZKP_GET_ANCHOR_FIELD
    abi[1] = HEADER_TIMESTAMP_IDX
    ecall(addr(abi))
    assert abi[3] == 0
    ts_lo, ts_hi = rsa_split_f128(abi[2])
    assert ts_hi == 0
    return ts_lo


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
    return yy, mm, dd


def zkp_assert_ec_prefix(ec):
    # Verify exact ICAO-9303 LDSSecurityObject ASN.1 DER prefix bytes ec[0..29].
    assert ec[GEN ** 0] == 48
    assert ec[GEN ** 1] == 59
    assert ec[GEN ** 2] == 2
    assert ec[GEN ** 3] == 1
    assert ec[GEN ** 4] == 0
    assert ec[GEN ** 5] == 48
    assert ec[GEN ** 6] == 13
    assert ec[GEN ** 7] == 6
    assert ec[GEN ** 8] == 9
    assert ec[GEN ** 9] == 96
    assert ec[GEN ** 10] == 134
    assert ec[GEN ** 11] == 72
    assert ec[GEN ** 12] == 1
    assert ec[GEN ** 13] == 101
    assert ec[GEN ** 14] == 3
    assert ec[GEN ** 15] == 4
    assert ec[GEN ** 16] == 2
    assert ec[GEN ** 17] == 1
    assert ec[GEN ** 18] == 5
    assert ec[GEN ** 19] == 0
    assert ec[GEN ** 20] == 48
    assert ec[GEN ** 21] == 39
    assert ec[GEN ** 22] == 48
    assert ec[GEN ** 23] == 37
    assert ec[GEN ** 24] == 2
    assert ec[GEN ** 25] == 1
    assert ec[GEN ** 26] == 1
    assert ec[GEN ** 27] == 4
    assert ec[GEN ** 28] == 32
    return


def zkp_assert_sa_prefix(sa):
    # Verify exact ICAO-9303 SignedAttributes ASN.1 DER prefix bytes sa[0..42].
    assert sa[GEN ** 0] == 49
    assert sa[GEN ** 1] == 72
    assert sa[GEN ** 2] == 48
    assert sa[GEN ** 3] == 21
    assert sa[GEN ** 4] == 6
    assert sa[GEN ** 5] == 9
    assert sa[GEN ** 6] == 42
    assert sa[GEN ** 7] == 134
    assert sa[GEN ** 8] == 72
    assert sa[GEN ** 9] == 134
    assert sa[GEN ** 10] == 247
    assert sa[GEN ** 11] == 13
    assert sa[GEN ** 12] == 1
    assert sa[GEN ** 13] == 9
    assert sa[GEN ** 14] == 3
    assert sa[GEN ** 15] == 49
    assert sa[GEN ** 16] == 8
    assert sa[GEN ** 17] == 6
    assert sa[GEN ** 18] == 6
    assert sa[GEN ** 19] == 103
    assert sa[GEN ** 20] == 129
    assert sa[GEN ** 21] == 8
    assert sa[GEN ** 22] == 1
    assert sa[GEN ** 23] == 1
    assert sa[GEN ** 24] == 1
    assert sa[GEN ** 25] == 48
    assert sa[GEN ** 26] == 47
    assert sa[GEN ** 27] == 6
    assert sa[GEN ** 28] == 9
    assert sa[GEN ** 29] == 42
    assert sa[GEN ** 30] == 134
    assert sa[GEN ** 31] == 72
    assert sa[GEN ** 32] == 134
    assert sa[GEN ** 33] == 247
    assert sa[GEN ** 34] == 13
    assert sa[GEN ** 35] == 1
    assert sa[GEN ** 36] == 9
    assert sa[GEN ** 37] == 4
    assert sa[GEN ** 38] == 49
    assert sa[GEN ** 39] == 34
    assert sa[GEN ** 40] == 4
    assert sa[GEN ** 41] == 32
    return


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
    rem_n = alu_add(rem, U64_MAX_M1)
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

    # Enforce all pinned policy and trust-anchor constants against caller-supplied args.
    assert ptr[GEN ** 0] == K_SERVICE_DOMAIN_0
    assert ptr[GEN ** 1] == K_SERVICE_DOMAIN_1
    assert ptr[GEN ** 2] == K_SERVICE_SCOPE_0
    assert ptr[GEN ** 3] == K_SERVICE_SCOPE_1
    ref_date = ptr[GEN ** 4]
    assert ptr[GEN ** 5] == K_MIN_AGE
    assert ptr[GEN ** 6] == K_POLICY_ID_0
    assert ptr[GEN ** 7] == K_POLICY_ID_1
    assert ptr[GEN ** 8] == K_CSCA_ROOT_0
    assert ptr[GEN ** 9] == K_CSCA_ROOT_1

    # 1. Allocate all HeapBufs before any function call (zkdsl rule).
    dg1 = HeapBuf(93)
    ec = HeapBuf(61)
    sa = HeapBuf(74)
    dg1_w = HeapBuf(8)
    ec_w = HeapBuf(8)
    sa_w = HeapBuf(8)
    dg1_b = HeapBuf(32)
    ec_b = HeapBuf(32)
    rsa_n = HeapBuf(18)
    rsa_sig = HeapBuf(18)
    sibs = HeapBuf(32)
    hint_witness(dg1[0:93], "zkp_dg1")
    hint_witness(ec[0:61], "zkp_econtent")
    hint_witness(sa[0:74], "zkp_signed_attrs")
    zkp_check_bytes(dg1, 93)
    zkp_check_bytes(ec, 61)
    zkp_check_bytes(sa, 74)

    # Validate ICAO-9303 ASN.1 DER prefixes for DG1, eContent, and SignedAttributes.
    assert dg1[GEN ** 0] == 97
    assert dg1[GEN ** 1] == 91
    assert dg1[GEN ** 2] == 95
    assert dg1[GEN ** 3] == 31
    assert dg1[GEN ** 4] == 88
    zkp_assert_ec_prefix(ec)
    zkp_assert_sa_prefix(sa)

    # Bind reference_date_yyyymmdd to Ring-0 anchor block header timestamp (header[16]).
    ref_ymd = StackBuf(3)
    hint_witness(ref_ymd, "zkp_ref_ymd")
    ref_year = ref_ymd[0]
    ref_month = ref_ymd[1]
    ref_day = ref_ymd[2]
    _, ry_lo = u64_sub_b(ref_year, 1970, 0)
    assert ry_lo == 0
    _, ry_hi = u64_sub_b(ref_year, 10000, 0)
    assert ry_hi == 1
    zkp_assert_valid_date(ref_year, ref_month, ref_day)
    assert zkp_make_yyyymmdd(ref_year, ref_month, ref_day) == ref_date

    anchor_ts = zkp_get_anchor_timestamp()
    ref_days = zkp_days_from_civil(ref_year, ref_month, ref_day)
    day_start = zkp_mul_const_u64(ref_days, SECONDS_PER_DAY)
    day_end = alu_add(day_start, SECONDS_PER_DAY)
    _, ts_lo_br = u64_sub_b(anchor_ts, day_start, 0)
    assert ts_lo_br == 0
    _, ts_hi_br = u64_sub_b(anchor_ts, day_end, 0)
    assert ts_hi_br == 1

    # Dynamic century pivot from ref_year: if dob_yy <= ref_yy then ref_century*100 else (ref_century-1)*100.
    ref_century = zkp_div100_u64(ref_year)
    ref_yy, _ = u64_sub_b(ref_year, zkp_mul_const_u64(ref_century, 100), 0)

    # Parse & validate DOB at mrz[57..63] = dg1[62..68].
    dob_yy, dob_mm, dob_dd = zkp_parse_yymmdd(dg1 * (GEN ** 62))
    _, dob_gt_ref = u64_sub_b(ref_yy, dob_yy, 0)
    dob_cent = alu_add(ref_century, U64_MAX_M1) if dob_gt_ref == 1 else ref_century
    dob_yyyy = alu_add(zkp_mul_const_u64(dob_cent, 100), dob_yy)
    zkp_assert_valid_date(dob_yyyy, dob_mm, dob_dd)
    dob_full = zkp_make_yyyymmdd(dob_yyyy, dob_mm, dob_dd)

    # Age check using pinned K_MIN_AGE: dob_full + K_MIN_AGE * 10000 <= ref_date.
    age_cutoff = alu_add(dob_full, const(K_MIN_AGE * 10000))
    _, age_br = u64_sub_b(ref_date, age_cutoff, 0)
    assert age_br == 0

    # Parse, validate, and check expiry at mrz[65..71] = dg1[70..76]: 2000+YY, MM, DD >= ref_date.
    exp_yy, exp_mm, exp_dd = zkp_parse_yymmdd(dg1 * (GEN ** 70))
    exp_yyyy = alu_add(2000, exp_yy)
    zkp_assert_valid_date(exp_yyyy, exp_mm, exp_dd)
    exp_full = zkp_make_yyyymmdd(exp_yyyy, exp_mm, exp_dd)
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
    hint_witness(rsa_n[0:18], "zkp_rsa_n")
    hint_witness(rsa_sig[0:18], "zkp_rsa_sig")
    rsa_verify_pkcs1_sha256(rsa_sig, rsa_n, sa_w)

    # 6. Repack 18x120-bit LE limbs of rsa_n into 16x128-bit BE cells, compute
    #    dsc_leaf = Keccak-256(N_be), and verify depth-16 CSCA Merkle inclusion
    #    directly against the pinned constant root (K_CSCA_ROOT_0, K_CSCA_ROOT_1).
    lo0, hi0 = rsa_split_f128(rsa_n[GEN ** 0])
    lo1, hi1 = rsa_split_f128(rsa_n[GEN ** 1])
    lo2, hi2 = rsa_split_f128(rsa_n[GEN ** 2])
    lo3, hi3 = rsa_split_f128(rsa_n[GEN ** 3])
    lo4, hi4 = rsa_split_f128(rsa_n[GEN ** 4])
    lo5, hi5 = rsa_split_f128(rsa_n[GEN ** 5])
    lo6, hi6 = rsa_split_f128(rsa_n[GEN ** 6])
    lo7, hi7 = rsa_split_f128(rsa_n[GEN ** 7])
    lo8, hi8 = rsa_split_f128(rsa_n[GEN ** 8])
    lo9, hi9 = rsa_split_f128(rsa_n[GEN ** 9])
    lo10, hi10 = rsa_split_f128(rsa_n[GEN ** 10])
    lo11, hi11 = rsa_split_f128(rsa_n[GEN ** 11])
    lo12, hi12 = rsa_split_f128(rsa_n[GEN ** 12])
    lo13, hi13 = rsa_split_f128(rsa_n[GEN ** 13])
    lo14, hi14 = rsa_split_f128(rsa_n[GEN ** 14])
    lo15, hi15 = rsa_split_f128(rsa_n[GEN ** 15])
    lo16, hi16 = rsa_split_f128(rsa_n[GEN ** 16])
    lo17, _ = rsa_split_f128(rsa_n[GEN ** 17])
    leaf = StackBuf(2)
    n0 = zkp_bswap128((lo16) + 18446744073709551616 * (hi16 + alu_shl(alu_and(lo17, 255), 56)))
    n1 = zkp_bswap128((alu_and(alu_shr(hi14, 48), 255) + alu_shl(alu_and(lo15, 72057594037927935), 8)) + 18446744073709551616 * (alu_shr(lo15, 56) + alu_shl(hi15, 8)))
    n2 = zkp_bswap128((alu_and(alu_shr(hi13, 40), 65535) + alu_shl(alu_and(lo14, 281474976710655), 16)) + 18446744073709551616 * (alu_shr(lo14, 48) + alu_shl(alu_and(hi14, 281474976710655), 16)))
    n3 = zkp_bswap128((alu_and(alu_shr(hi12, 32), 16777215) + alu_shl(alu_and(lo13, 1099511627775), 24)) + 18446744073709551616 * (alu_shr(lo13, 40) + alu_shl(alu_and(hi13, 1099511627775), 24)))
    n4 = zkp_bswap128((alu_and(alu_shr(hi11, 24), 4294967295) + alu_shl(alu_and(lo12, 4294967295), 32)) + 18446744073709551616 * (alu_shr(lo12, 32) + alu_shl(alu_and(hi12, 4294967295), 32)))
    n5 = zkp_bswap128((alu_and(alu_shr(hi10, 16), 1099511627775) + alu_shl(alu_and(lo11, 16777215), 40)) + 18446744073709551616 * (alu_shr(lo11, 24) + alu_shl(alu_and(hi11, 16777215), 40)))
    n6 = zkp_bswap128((alu_and(alu_shr(hi9, 8), 281474976710655) + alu_shl(alu_and(lo10, 65535), 48)) + 18446744073709551616 * (alu_shr(lo10, 16) + alu_shl(alu_and(hi10, 65535), 48)))
    n7 = zkp_bswap128((hi8 + alu_shl(alu_and(lo9, 255), 56)) + 18446744073709551616 * (alu_shr(lo9, 8) + alu_shl(alu_and(hi9, 255), 56)))
    n8 = zkp_bswap128((alu_shr(lo7, 56) + alu_shl(hi7, 8)) + 18446744073709551616 * (lo8))
    n9 = zkp_bswap128((alu_shr(lo6, 48) + alu_shl(alu_and(hi6, 281474976710655), 16)) + 18446744073709551616 * (alu_and(alu_shr(hi6, 48), 255) + alu_shl(alu_and(lo7, 72057594037927935), 8)))
    n10 = zkp_bswap128((alu_shr(lo5, 40) + alu_shl(alu_and(hi5, 1099511627775), 24)) + 18446744073709551616 * (alu_and(alu_shr(hi5, 40), 65535) + alu_shl(alu_and(lo6, 281474976710655), 16)))
    n11 = zkp_bswap128((alu_shr(lo4, 32) + alu_shl(alu_and(hi4, 4294967295), 32)) + 18446744073709551616 * (alu_and(alu_shr(hi4, 32), 16777215) + alu_shl(alu_and(lo5, 1099511627775), 24)))
    n12 = zkp_bswap128((alu_shr(lo3, 24) + alu_shl(alu_and(hi3, 16777215), 40)) + 18446744073709551616 * (alu_and(alu_shr(hi3, 24), 4294967295) + alu_shl(alu_and(lo4, 4294967295), 32)))
    n13 = zkp_bswap128((alu_shr(lo2, 16) + alu_shl(alu_and(hi2, 65535), 48)) + 18446744073709551616 * (alu_and(alu_shr(hi2, 16), 1099511627775) + alu_shl(alu_and(lo3, 16777215), 40)))
    n14 = zkp_bswap128((alu_shr(lo1, 8) + alu_shl(alu_and(hi1, 255), 56)) + 18446744073709551616 * (alu_and(alu_shr(hi1, 8), 281474976710655) + alu_shl(alu_and(lo2, 65535), 48)))
    n15 = zkp_bswap128((lo0) + 18446744073709551616 * (hi0 + alu_shl(alu_and(lo1, 255), 56)))
    keccak_cells([n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14, n15], leaf)

    idx_w = StackBuf(1)
    hint_witness(idx_w, "zkp_csca_idx")
    assert alu_and(idx_w[0], 65535) == idx_w[0]
    hint_witness(sibs[0:32], "zkp_csca_sibs")
    rt0, rt1 = zkp_csca_merkle_step(leaf[0], leaf[1], idx_w[0], sibs, 16)
    assert rt0 == K_CSCA_ROOT_0
    assert rt1 == K_CSCA_ROOT_1

    # 7. Emit privacy-preserving scoped uniqueness nullifier bound to pinned domain/scope.
    #    Uses dg1_hash (NO raw MRZ/DOB/nationality leaked!).
    dg1_h0, dg1_h1 = sha256_words_to_le_cells(dg1_w)
    nf = StackBuf(2)
    keccak_cells([DOM_ZKPASSPORT_NULL, dg1_h0, dg1_h1, K_SERVICE_DOMAIN_0, K_SERVICE_DOMAIN_1, K_SERVICE_SCOPE_0, K_SERVICE_SCOPE_1], nf)
    abi_nf = StackBuf(3)
    abi_nf[0] = ECALL_ZKP_EMIT_NULL
    abi_nf[1] = nf[0]
    abi_nf[2] = nf[1]
    ecall(addr(abi_nf))

    # 8. Emit private CredentialNote { caller, policy_id, domain, scope, rand }.
    rnd = StackBuf(1)
    hint_witness(rnd, "zkp_note_rand")
    nh = StackBuf(2)
    keccak_cells([DOM_CRED_NOTE, f0, f1, K_POLICY_ID_0, K_POLICY_ID_1, K_SERVICE_DOMAIN_0, K_SERVICE_DOMAIN_1, K_SERVICE_SCOPE_0, K_SERVICE_SCOPE_1, rnd[0]], nh)
    abi_nh = StackBuf(5)
    abi_nh[0] = ECALL_ZKP_EMIT_NOTE
    abi_nh[1] = nh[0]
    abi_nh[2] = nh[1]
    ecall(addr(abi_nh))

    # 9. Emit unconstrained off-circuit `pq-notes` Keccak-CTR+MAC encrypted credential log
    #    linked to CredentialNote (matching v6 MessageDelivery::onchain_unconstrained()).
    log_buf = StackBuf(12)
    hint_witness(log_buf, "zkp_pq_log")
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
