# RSA-2048 PKCS#1 v1.5 (e = 65537, SHA-256) verification in zkdsl (Ring-1).
#
# Strictly write-once memory layout!
# Integers in [0, 2^2048) are represented as 16 little-endian 128-bit F128 limbs in HeapBuf(16):
#   x = sum_{i=0..15} x[GEN ** i] * 2^(128 * i).
# Exact 256-bit partial products use `mulmod([a_i, 0], [b_j, 0], [0, 0], [0, 0], prod)` where
# modulus p = 0 selects 2^256 (RowShape::p8). Since (2^128 - 1)^2 < 2^256, zero wraparound occurs.
#
# Each 16x16 product writes each cell (i, j) of m_lo[256] and m_hi[256] exactly once.
# Squaring uses symmetry (16 diagonal + 120 off-diagonal = 136 mulmods instead of 256),
# mirroring (i, j) into (j, i), giving 392 mulmods per squaring and 512 for the final multiply:
#   16 * 392 + 512 = 6,784 mulmod rows total (< 2^13 = 8,192!).
#
# Normalization walks each column k = 0..31 diagonally using pointer step GEN**15
# ((i, j) -> (i+1, j-1)), accumulating in write-once scalar registers (s_lo, s_hi, cy) and
# writing each normalized 128-bit limb norm[k] exactly once!

RSA_POW2_64 = 18446744073709551616
RSA_U64_MAX = 18446744073709551615

# PKCS#1 v1.5 SHA-256 DigestInfo block constants (little-endian 128-bit limbs 2..15):
# EM = 0x00 || 0x01 || 0xFF^202 || 0x00 || 3031300d060960864801650304020105000420 || digest32
RSA_PKCS1_LIMB2 = 17311307915503190108708326976532775968
RSA_PKCS1_LIMB3 = 340282366920938463463374607427476402480
RSA_PKCS1_LIMB_FF = 340282366920938463463374607431768211455
RSA_PKCS1_LIMB15 = 10384593717069655257060992658440191


def rsa_split_f128(x):
    l = StackBuf(2)
    hint_f128_limbs(l, x)
    assert_in_k(l[0], l[1])
    assert l[0] + RSA_POW2_64 * l[1] == x
    return l[0], l[1]


def rsa_mul_row(a_i, b_ptr, lo_p, hi_p, rem):
    op_a = StackBuf(2)
    op_b = StackBuf(2)
    op_z = StackBuf(2)
    prod = StackBuf(2)
    op_a[0] = a_i
    op_a[1] = 0
    op_b[0] = b_ptr[1]
    op_b[1] = 0
    op_z[0] = 0
    op_z[1] = 0
    mulmod(op_a, op_b, op_z, op_z, prod)
    lo_p[1] = prod[0]
    hi_p[1] = prod[1]
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return
    rsa_mul_row(a_i, b_ptr * GEN, lo_p * GEN, hi_p * GEN, rem_n)
    return


def rsa_mul_outer(a_ptr, b, lo_p, hi_p, rem):
    rsa_mul_row(a_ptr[1], b, lo_p, hi_p, 16)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return
    rsa_mul_outer(a_ptr * GEN, b, lo_p * (GEN ** 16), hi_p * (GEN ** 16), rem_n)
    return


def rsa_sq_offdiag(a_i, a_j_ptr, lo_ij, hi_ij, lo_ji, hi_ji, rem):
    op_a = StackBuf(2)
    op_b = StackBuf(2)
    op_z = StackBuf(2)
    prod = StackBuf(2)
    op_a[0] = a_i
    op_a[1] = 0
    op_b[0] = a_j_ptr[1]
    op_b[1] = 0
    op_z[0] = 0
    op_z[1] = 0
    mulmod(op_a, op_b, op_z, op_z, prod)
    lo_ij[1] = prod[0]
    hi_ij[1] = prod[1]
    lo_ji[1] = prod[0]
    hi_ji[1] = prod[1]
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return
    rsa_sq_offdiag(a_i, a_j_ptr * GEN, lo_ij * GEN, hi_ij * GEN, lo_ji * (GEN ** 16), hi_ji * (GEN ** 16), rem_n)
    return


def rsa_sq_outer(a_ptr, lo_diag, hi_diag, rem):
    # Diagonal entry (i, i) written once.
    op_a = StackBuf(2)
    op_z = StackBuf(2)
    prod = StackBuf(2)
    a_i = a_ptr[1]
    op_a[0] = a_i
    op_a[1] = 0
    op_z[0] = 0
    op_z[1] = 0
    mulmod(op_a, op_a, op_z, op_z, prod)
    lo_diag[1] = prod[0]
    hi_diag[1] = prod[1]
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return
    # Off-diagonal entries (i, j) and symmetric (j, i) for j = i+1..15.
    rsa_sq_offdiag(a_i, a_ptr * GEN, lo_diag * GEN, hi_diag * GEN, lo_diag * (GEN ** 16), hi_diag * (GEN ** 16), rem_n)
    rsa_sq_outer(a_ptr * GEN, lo_diag * (GEN ** 17), hi_diag * (GEN ** 17), rem_n)
    return


def rsa_diag_sum(ptr, s_lo, s_hi, cy, rem):
    # Step diagonally from (i, j) to (i + 1, j - 1) using GEN**15.
    w0, w1 = rsa_split_f128(ptr[1])
    t0, c0 = alu_addc(s_lo, w0, 0)
    t1, c1 = alu_addc(s_hi, w1, c0)
    nc = alu_add(cy, c1)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return t0, t1, nc
    r0, r1, rc = rsa_diag_sum(ptr * (GEN ** 15), t0, t1, nc, rem_n)
    return r0, r1, rc


def rsa_init_col(cin, add_r, k, r_p):
    if add_r == 1:
        _, lt16 = u64_sub_b(k, 16, 0)
        if lt16 == 1:
            rw0, rw1 = rsa_split_f128(r_p[1])
            s_lo, rc0 = alu_addc(cin, rw0, 0)
            s_hi, s_cy = alu_addc(0, rw1, rc0)
            return s_lo, s_hi, s_cy
        return cin, 0, 0
    return cin, 0, 0


def rsa_add_diag_if_nz(ptr, s_lo, s_hi, s_cy, cnt):
    if cnt == 0:
        return s_lo, s_hi, s_cy
    r0, r1, rc = rsa_diag_sum(ptr, s_lo, s_hi, s_cy, cnt)
    return r0, r1, rc


def rsa_next_lo(k, lo_start, lo_cnt):
    _, k_lt_15 = u64_sub_b(k, 15, 0)
    if k_lt_15 == 1:
        return lo_start * GEN, alu_add(lo_cnt, 1)
    return lo_start * (GEN ** 16), alu_add(lo_cnt, RSA_U64_MAX)


def rsa_next_hi(k, hi_start, hi_cnt):
    if k == 0:
        return 1, 1
    _, k_lt_16 = u64_sub_b(k, 16, 0)
    if k_lt_16 == 1:
        return hi_start * GEN, alu_add(hi_cnt, 1)
    return hi_start * (GEN ** 16), alu_add(hi_cnt, RSA_U64_MAX)


def rsa_norm_step(m_lo, m_hi, lo_start, hi_start, lo_cnt, hi_cnt, k, cin, out_p, add_r, r_p):
    # Accumulate optional remainder limb r[k] (when add_r == 1 and k < 16).
    s0, s1, sc = rsa_init_col(cin, add_r, k, r_p)
    # Sum all m_lo[i, j] with i + j == k (lo_cnt > 0 for k = 0..30).
    t0, t1, tc = rsa_add_diag_if_nz(m_lo * lo_start, s0, s1, sc, lo_cnt)
    # Sum all m_hi[i, j] with i + j == k - 1 (hi_cnt > 0 for k = 1..31).
    u0, u1, uc = rsa_add_diag_if_nz(m_hi * hi_start, t0, t1, tc, hi_cnt)

    out_p[1] = u0 + RSA_POW2_64 * u1
    if k == 31:
        assert uc == 0
        return

    nxt_lo_start, nxt_lo_cnt = rsa_next_lo(k, lo_start, lo_cnt)
    nxt_hi_start, nxt_hi_cnt = rsa_next_hi(k, hi_start, hi_cnt)
    rsa_norm_step(m_lo, m_hi, nxt_lo_start, nxt_hi_start, nxt_lo_cnt, nxt_hi_cnt, alu_add(k, 1), uc, out_p * GEN, add_r, r_p * GEN)
    return


def rsa_lt_step(a_p, b_p, br_in, rem):
    # Checks a < b using borrow: starts with br_in = 1 (equivalent to b - 1 - a >= 0).
    a0, a1 = rsa_split_f128(a_p[1])
    b0, b1 = rsa_split_f128(b_p[1])
    _, br0 = u64_sub_b(b0, a0, br_in)
    _, br1 = u64_sub_b(b1, a1, br0)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        assert br1 == 0
        return
    rsa_lt_step(a_p * GEN, b_p * GEN, br1, rem_n)
    return


def rsa_assert_lt_2048(a, b):
    rsa_lt_step(a, b, 1, 16)
    return


def rsa_check_rhs_eq(lhs_norm, q, n, r):
    r_lo = HeapBuf(256)
    r_hi = HeapBuf(256)
    rhs_norm = HeapBuf(32)
    rsa_assert_lt_2048(r, n)
    rsa_mul_outer(q, n, r_lo, r_hi, 16)
    rsa_norm_step(r_lo, r_hi, 1, 1, 1, 0, 0, 0, rhs_norm, 1, r)
    for ig in mul_range(1, GEN ** 32):
        assert lhs_norm[ig] == rhs_norm[ig]
    return


def rsa_sqmod_2048(a, n):
    q = HeapBuf(16)
    r = HeapBuf(16)
    l_lo = HeapBuf(256)
    l_hi = HeapBuf(256)
    lhs_norm = HeapBuf(32)
    hint_witness(q[0:16], "rsa_q")
    hint_witness(r[0:16], "rsa_r")
    rsa_sq_outer(a, l_lo, l_hi, 16)
    rsa_norm_step(l_lo, l_hi, 1, 1, 1, 0, 0, 0, lhs_norm, 0, r)
    rsa_check_rhs_eq(lhs_norm, q, n, r)
    return r


def rsa_mulmod_2048(a, b, n):
    q = HeapBuf(16)
    r = HeapBuf(16)
    l_lo = HeapBuf(256)
    l_hi = HeapBuf(256)
    lhs_norm = HeapBuf(32)
    hint_witness(q[0:16], "rsa_q")
    hint_witness(r[0:16], "rsa_r")
    rsa_mul_outer(a, b, l_lo, l_hi, 16)
    rsa_norm_step(l_lo, l_hi, 1, 1, 1, 0, 0, 0, lhs_norm, 0, r)
    rsa_check_rhs_eq(lhs_norm, q, n, r)
    return r


def rsa_sq_loop(cur, n, rem):
    nxt = rsa_sqmod_2048(cur, n)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return nxt
    res = rsa_sq_loop(nxt, n, rem_n)
    return res


def rsa_verify_pkcs1_sha256(sig, n, digest_words):
    # Verify sig^65537 mod n == PKCS#1 v1.5 SHA-256 DigestInfo block for digest_words (8 BE u32 words).
    rsa_assert_lt_2048(sig, n)
    # 16 squarings -> sig^(2^16) mod n
    s_pow = rsa_sq_loop(sig, n, 16)
    # 1 multiply -> sig^(2^16 + 1) = sig^65537 mod n
    em = rsa_mulmod_2048(s_pow, sig, n)

    # Check digest words in limbs 0 and 1 (big-endian bytes packed into LE 128-bit limbs).
    d0 = digest_words[GEN ** 0]
    d1 = digest_words[GEN ** 1]
    d2 = digest_words[GEN ** 2]
    d3 = digest_words[GEN ** 3]
    d4 = digest_words[GEN ** 4]
    d5 = digest_words[GEN ** 5]
    d6 = digest_words[GEN ** 6]
    d7 = digest_words[GEN ** 7]
    exp0_lo = alu_shl(d6, 32) + d7
    exp0_hi = alu_shl(d4, 32) + d5
    exp1_lo = alu_shl(d2, 32) + d3
    exp1_hi = alu_shl(d0, 32) + d1
    assert em[GEN ** 0] == exp0_lo + RSA_POW2_64 * exp0_hi
    assert em[GEN ** 1] == exp1_lo + RSA_POW2_64 * exp1_hi

    # Check fixed PKCS#1 v1.5 SHA-256 DigestInfo header & 0x00 || 0x01 || 0xFF^202 || 0x00 padding.
    assert em[GEN ** 2] == RSA_PKCS1_LIMB2
    assert em[GEN ** 3] == RSA_PKCS1_LIMB3
    for i in unroll(4, 15):
        assert em[GEN ** i] == RSA_PKCS1_LIMB_FF
    assert em[GEN ** 15] == RSA_PKCS1_LIMB15
    return
