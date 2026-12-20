# RSA-2048 PKCS#1 v1.5 (e = 65537, SHA-256) verification in zkdsl (Ring-1).
#
# O(n) Fiat-Shamir polynomial verification over F_p where p = 2^256 - 189 (prime).
# Reduces 6,784 schoolbook mulmods (~1.22M cycles) down to 1,309 mulmods!
#
# Integers in [0, 2^2048) are stored as 18 little-endian 120-bit limbs in single F128 cells:
#   x = sum_{i=0..17} x[GEN ** i] * B^i,   B = 2^120.
# Range checks: x[0..16] < 2^120, x[17] < 2^8 = 256, and shifted carries u_k < 2^128.
#
# For each of the 17 modular steps (16 squarings + 1 multiply):
#   a_t * b_t = q_t * n + r_t   (0 <= r_t < n)
# with exact limbwise identity:
#   d_k + c_{k-1} = B * c_k  (k = 0..33),   d_34 + c_33 = 0,
#   where c_k = u_k - BIAS,  BIAS = 2^127,  0 <= u_k < 2^128.
# Bound check (zero wraparound mod p = 2^256 - 189):
#   |d_k| <= 18 * (2^120 - 1)^2 < 2^245,  |B * c_k| <= 2^247,  |c_{k-1}| <= 2^127
#   => |d_k + c_{k-1} - B * c_k| < 2^248 << p / 2.
#
# After range-checking all limbs and carries and absorbing (n, sig, q_0..16, r_0..16, u_0..16)
# into a Keccak-256 Fiat-Shamir sponge, we derive a 248-bit challenge z < 2^248 < p and check:
#   A_t(z) * B_t(z) == Q_t(z) * N(z) + R_t(z) + (B - z) * (U_t(z) - BIAS * G(z))   (mod p)
# where G(z) = sum_{k=0..33} z^k (mod p).

RSA_POW2_64 = 18446744073709551616
RSA_U64_MAX = 18446744073709551615
RSA_MASK56 = 72057594037927935

# Prime p = 2^256 - 189 in two 128-bit LE limbs.
RSA_P_0 = 340282366920938463463374607431768211267
RSA_P_1 = 340282366920938463463374607431768211455
RSA_B = 1329227995784915872903807060280344576
RSA_CARRY_BIAS = 170141183460469231731687303715884105728

# Domain tag for Fiat-Shamir transcript ("rsa2048-fs-v1").
RSA_FS_DOM_0 = 3918754140976725755745624224626
RSA_FS_DOM_1 = 0

# PKCS#1 v1.5 SHA-256 DigestInfo 18x120-bit LE limb constants (verified against vectors.json).
RSA_PKCS1_DIGESTINFO_PREFIX = 7647461641930153836689651401760
RSA_PKCS1_L3 = 1329227995784915872831802454060107273
RSA_PKCS1_FF = 1329227995784915872903807060280344575
RSA_PKCS1_L16 = 10384593717069655257060992658440191


def rsa_split_f128(x):
    l = StackBuf(2)
    hint_f128_limbs(l, x)
    assert_in_k(l[0], l[1])
    assert l[0] + RSA_POW2_64 * l[1] == x
    return l[0], l[1]


def rsa_mm_add(a0, a1, b0, b1, c0, c1):
    # (a * b + c) mod p
    a = StackBuf(2)
    b = StackBuf(2)
    c = StackBuf(2)
    p = StackBuf(2)
    out = StackBuf(2)
    a[0] = a0
    a[1] = a1
    b[0] = b0
    b[1] = b1
    c[0] = c0
    c[1] = c1
    p[0] = RSA_P_0
    p[1] = RSA_P_1
    mulmod(a, b, c, p, out)
    return out[0], out[1]


def rsa_mm_sub(a0, a1, b0, b1, c0, c1):
    # Precondition: c <= p. Computes (a * b - c) mod p.
    a = StackBuf(2)
    b = StackBuf(2)
    c = StackBuf(2)
    p = StackBuf(2)
    out = StackBuf(2)
    a[0] = a0
    a[1] = a1
    b[0] = b0
    b[1] = b1
    c[0] = c0
    c[1] = c1
    p[0] = RSA_P_0
    p[1] = RSA_P_1
    mulmod(a, b, c, p, out, 1)
    return out[0], out[1]


def rsa_check_18_limbs(buf):
    # Range-check buf[0..16] < 2^120 and buf[17] < 2^8 = 256.
    for i in unroll(0, 17):
        _, hi = rsa_split_f128(buf[GEN ** i])
        assert alu_and(hi, RSA_MASK56) == hi
    top = buf[GEN ** 17]
    assert alu_and(top, 255) == top
    return


def rsa_check_34_carries(buf):
    # Range-check shifted carries u_k < 2^128.
    for i in unroll(0, 34):
        _, _ = rsa_split_f128(buf[GEN ** i])
    return


def rsa_lt_step(a_p, b_p, br_in, rem):
    # Checks a < b using borrow starting with br_in = 1 (equivalent to b - 1 - a >= 0).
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


def rsa_assert_lt_18(a, b):
    rsa_lt_step(a, b, 1, 18)
    return


def rsa_absorb18(h0, h1, buf):
    nxt = StackBuf(2)
    keccak_cells([h0, h1, buf[GEN ** 0], buf[GEN ** 1], buf[GEN ** 2], buf[GEN ** 3], buf[GEN ** 4], buf[GEN ** 5], buf[GEN ** 6], buf[GEN ** 7], buf[GEN ** 8], buf[GEN ** 9], buf[GEN ** 10], buf[GEN ** 11], buf[GEN ** 12], buf[GEN ** 13], buf[GEN ** 14], buf[GEN ** 15], buf[GEN ** 16], buf[GEN ** 17]], nxt)
    return nxt[0], nxt[1]


def rsa_absorb34(h0, h1, buf):
    m0, m1 = rsa_absorb18(h0, h1, buf)
    nxt = StackBuf(2)
    b2 = buf * (GEN ** 18)
    keccak_cells([m0, m1, b2[GEN ** 0], b2[GEN ** 1], b2[GEN ** 2], b2[GEN ** 3], b2[GEN ** 4], b2[GEN ** 5], b2[GEN ** 6], b2[GEN ** 7], b2[GEN ** 8], b2[GEN ** 9], b2[GEN ** 10], b2[GEN ** 11], b2[GEN ** 12], b2[GEN ** 13], b2[GEN ** 14], b2[GEN ** 15]], nxt)
    return nxt[0], nxt[1]


def rsa_absorb_steps(h0, h1, n_buf, q_p, r_p, u_p, rem):
    rsa_check_18_limbs(q_p)
    rsa_check_18_limbs(r_p)
    rsa_assert_lt_18(r_p, n_buf)
    rsa_check_34_carries(u_p)
    a0, a1 = rsa_absorb18(h0, h1, q_p)
    b0, b1 = rsa_absorb18(a0, a1, r_p)
    c0, c1 = rsa_absorb34(b0, b1, u_p)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return c0, c1
    d0, d1 = rsa_absorb_steps(c0, c1, n_buf, q_p * (GEN ** 18), r_p * (GEN ** 18), u_p * (GEN ** 34), rem_n)
    return d0, d1


def rsa_fill_zpows(zp, z0, z1, p0, p1, g0, g1, rem):
    np0, np1 = rsa_mm_add(p0, p1, z0, z1, 0, 0)
    zp[GEN ** 0] = np0
    zp[GEN ** 1] = np1
    ng0, ng1 = rsa_mm_add(1, 0, g0, g1, np0, np1)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return ng0, ng1
    rg0, rg1 = rsa_fill_zpows(zp * (GEN ** 2), z0, z1, np0, np1, ng0, ng1, rem_n)
    return rg0, rg1


def rsa_eval_loop(ptr, zp, acc0, acc1, rem):
    n0, n1 = rsa_mm_add(ptr[1], 0, zp[1], zp[GEN], acc0, acc1)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return n0, n1
    r0, r1 = rsa_eval_loop(ptr * GEN, zp * (GEN ** 2), n0, n1, rem_n)
    return r0, r1


def rsa_eval_poly(ptr, z_pows, n_minus_1):
    # Evaluate sum_{k=0..n_minus_1} ptr[k] * z^k (mod p).
    # z_pows[0..2] holds (1, 0); loop runs k = 1..n_minus_1.
    r0, r1 = rsa_eval_loop(ptr * GEN, z_pows * (GEN ** 2), ptr[1], 0, n_minus_1)
    return r0, r1


def rsa_check_step(a0, a1, b0, b1, n0, n1, q_p, r_p, u_p, z_pows, bsz0, bsz1, bg0, bg1):
    q0, q1 = rsa_eval_poly(q_p, z_pows, 17)
    r0, r1 = rsa_eval_poly(r_p, z_pows, 17)
    u0, u1 = rsa_eval_poly(u_p, z_pows, 33)
    c0, c1 = rsa_mm_sub(u0, u1, 1, 0, bg0, bg1)
    ab0, ab1 = rsa_mm_add(a0, a1, b0, b1, 0, 0)
    qnr0, qnr1 = rsa_mm_add(q0, q1, n0, n1, r0, r1)
    rhs0, rhs1 = rsa_mm_add(bsz0, bsz1, c0, c1, qnr0, qnr1)
    assert ab0 == rhs0
    assert ab1 == rhs1
    return r0, r1


def rsa_check_sq_loop(cur0, cur1, n0, n1, q_p, r_p, u_p, z_pows, bsz0, bsz1, bg0, bg1, rem):
    nxt0, nxt1 = rsa_check_step(cur0, cur1, cur0, cur1, n0, n1, q_p, r_p, u_p, z_pows, bsz0, bsz1, bg0, bg1)
    rem_n = alu_add(rem, RSA_U64_MAX)
    if rem_n == 0:
        return nxt0, nxt1
    res0, res1 = rsa_check_sq_loop(nxt0, nxt1, n0, n1, q_p * (GEN ** 18), r_p * (GEN ** 18), u_p * (GEN ** 34), z_pows, bsz0, bsz1, bg0, bg1, rem_n)
    return res0, res1


def rsa_verify_pkcs1_sha256(sig, n, digest_words):
    # Verify sig^65537 mod n == PKCS#1 v1.5 SHA-256 DigestInfo block for digest_words (8 BE u32 words).
    # Allocate all HeapBufs up front before any function calls (zkdsl rule).
    qs = HeapBuf(306)
    rs = HeapBuf(306)
    us = HeapBuf(578)
    z_pows = HeapBuf(68)

    hint_witness(qs[0:306], "rsa_q")
    hint_witness(rs[0:306], "rsa_r")
    hint_witness(us[0:578], "rsa_u")

    # 1. Range-check n and sig, enforce sig < n.
    rsa_check_18_limbs(n)
    rsa_check_18_limbs(sig)
    rsa_assert_lt_18(sig, n)

    # 2. Absorb (RSA_FS_DOM, n, sig, q_0..16, r_0..16, u_0..16) and range-check every step.
    h0, h1 = rsa_absorb18(RSA_FS_DOM_0, RSA_FS_DOM_1, n)
    h2, h3 = rsa_absorb18(h0, h1, sig)
    fh0, fh1 = rsa_absorb_steps(h2, h3, n, qs, rs, us, 17)

    # 3. Mask top byte so challenge z < 2^248 << p = 2^256 - 189 (>242-bit soundness).
    z0 = fh0
    fh1_lo, fh1_hi = rsa_split_f128(fh1)
    z1 = fh1_lo + RSA_POW2_64 * alu_and(fh1_hi, RSA_MASK56)

    # 4. Precompute z^0..z^33 (mod p) and G(z) = sum_{k=0..33} z^k (mod p).
    z_pows[GEN ** 0] = 1
    z_pows[GEN ** 1] = 0
    geom0, geom1 = rsa_fill_zpows(z_pows * (GEN ** 2), z0, z1, 1, 0, 1, 0, 33)

    # 5. Precompute (B - z) mod p and (BIAS * G(z)) mod p.
    bsz0, bsz1 = rsa_mm_sub(RSA_B, 0, 1, 0, z0, z1)
    bg0, bg1 = rsa_mm_add(RSA_CARRY_BIAS, 0, geom0, geom1, 0, 0)

    # 6. Evaluate N(z) and sig(z), then verify all 16 squarings + 1 final multiply in O(n).
    n0, n1 = rsa_eval_poly(n, z_pows, 17)
    s0, s1 = rsa_eval_poly(sig, z_pows, 17)
    sp0, sp1 = rsa_check_sq_loop(s0, s1, n0, n1, qs, rs, us, z_pows, bsz0, bsz1, bg0, bg1, 16)
    _, _ = rsa_check_step(sp0, sp1, s0, s1, n0, n1, qs * (GEN ** 288), rs * (GEN ** 288), us * (GEN ** 544), z_pows, bsz0, bsz1, bg0, bg1)

    # 7. Check final remainder r_16 (at offset 16 * 18 = 288) against PKCS#1 v1.5 SHA-256 DigestInfo.
    em = rs * (GEN ** 288)
    d0 = digest_words[GEN ** 0]
    d1 = digest_words[GEN ** 1]
    d2 = digest_words[GEN ** 2]
    d3 = digest_words[GEN ** 3]
    d4 = digest_words[GEN ** 4]
    d5 = digest_words[GEN ** 5]
    d6 = digest_words[GEN ** 6]
    d7 = digest_words[GEN ** 7]

    # Pack 256-bit BE digest (d0..d7) into 18x120-bit LE limbs 0, 1, 2:
    d4_lo = alu_and(d4, 16777215)   # low 24 bits of d4 (bits 96..120)
    d4_hi = alu_shr(d4, 24)         # high 8 bits of d4 (bits 120..128)
    d2_lo = alu_and(d2, 16777215)   # low 24 bits of d2 (bits 160..184)
    d2_hi = alu_shr(d2, 24)         # high 8 bits of d2 (bits 184..192)
    d0_lo = alu_and(d0, 65535)      # low 16 bits of d0 (bits 224..240)
    d0_hi = alu_shr(d0, 16)         # high 16 bits of d0 (bits 240..256)

    exp0_lo = alu_shl(d6, 32) + d7
    exp0_hi = alu_shl(d4_lo, 32) + d5
    exp1_lo = d4_hi + alu_shl(d3, 8) + alu_shl(d2_lo, 40)
    exp1_hi = d2_hi + alu_shl(d1, 8) + alu_shl(d0_lo, 40)
    assert em[GEN ** 0] == exp0_lo + RSA_POW2_64 * exp0_hi
    assert em[GEN ** 1] == exp1_lo + RSA_POW2_64 * exp1_hi
    assert em[GEN ** 2] == d0_hi + const(RSA_PKCS1_DIGESTINFO_PREFIX * 65536)

    # Check fixed PKCS#1 v1.5 SHA-256 DigestInfo header & 0x00 || 0x01 || 0xFF^202 || 0x00 padding.
    assert em[GEN ** 3] == RSA_PKCS1_L3
    for i in unroll(4, 16):
        assert em[GEN ** i] == RSA_PKCS1_FF
    assert em[GEN ** 16] == RSA_PKCS1_L16
    assert em[GEN ** 17] == 0
    return
