# Scenario 2: PQ Ethereum Signature Claim (`EthSigClaim`) Ring-1 contract.
#
# Self-contained zkdsl (zero external `aztec-zkvm` file includes, zero AES-256-CBC).
# Optimizations:
# - Uses secp256k1 GLV endomorphism to split (u1, u2) into four <128-bit signed scalars
#   (halving doublings 256 -> 128!).
# - Uses a 16-entry O(1) HeapBuf lookup table + fused `ec_dbl_add(R, Pt)` (5 mulmods
#   per iteration instead of 7!).
# - Emits the ClaimNote encrypted log unconstrained off-circuit (`pq-notes` Keccak-CTR+MAC
#   via `hint_witness` -> `ECALL_EMIT_LOG`), matching v6 `MessageDelivery::onchain_unconstrained()`.
#
# Entry ABI (`EntryAbi::Buffer`):
#   caller `(f0, f1)` = authenticated `acct_signed` (leanSPHINCS) address (`msg_sender`)
#   `ptr[0..8]` = `[expected_addr_0, expected_addr_1, nonce, msg_len, msg_c0, msg_c1, msg_c2, msg_c3]`
#   `len_g == GEN ** 8`, `ret_len_g == GEN`

POW2_64 = 18446744073709551616
U64_MAX = 18446744073709551615
U32_MAX = 4294967295

# secp256k1 domain parameters (256-bit LE as two 128-bit cells and four 64-bit limbs)
SECP_P_0 = 340282366920938463463374607427473243183
SECP_P_1 = 340282366920938463463374607431768211455
SECP_P_W0 = 18446744069414583343
SECP_P_W1 = 18446744073709551615
SECP_P_W2 = 18446744073709551615
SECP_P_W3 = 18446744073709551615

SECP_N_0 = 248144347276217270074328348468568277313
SECP_N_1 = 340282366920938463463374607431768211454

# (SECP256K1_N >> 1) + 1 for strict low-S check: sig_s <= N/2  <=>  sig_s < HALF_N_P1
SECP_HALF_N_P1_0 = 124072173638108635037164174234284138657
SECP_HALF_N_P1_1 = 170141183460469231731687303715884105727

SECP_GX_0 = 3468390537006497937951914270391801752
SECP_GX_1 = 161825202758953104525843685720298294023
SECP_GY_0 = 336417762351022071123394393598455764152
SECP_GY_1 = 96009999919712310848645357523629574312

# secp256k1 GLV endomorphism constants: phi(x, y) = (BETA * x mod P, y) = LAM * (x, y)
SECP_BETA_0 = 208607208479958882273995761269651866094
SECP_BETA_1 = 163377774027435252675399434744334922985
SECP_LAM_0 = 24165657730997595933903783803893300594
SECP_LAM_1 = 110843475976877322087978384319386379354
GLV_GX2_0 = 179654851023858145960320611165373239243
GLV_GX2_1 = 250792540600747156071647132394575635237

# EIP-191 prefix: b"\x19Ethereum Signed Message:\n" (26 bytes)
PFX_W0 = 8459293254955058457
PFX_W1 = 7234309766868312173
PFX_W2 = 7306916068917071136
PFX_W3_BASE = 2618

# Byte-swap masks
BSWAP_M8 = 71777214294589695
BSWAP_M16 = 281470681808895


@inline
def u64_sub_b(a, b, br):
    d, c = alu_addc(a, b + U64_MAX, 1 + br)
    return d, 1 + c


def is_zero(x):
    l0, l1 = f128_unpack(x)
    return (1 if l1 == 0 else 0) if l0 == 0 else 0


@inline
def eq2(a0, a1, b0, b1):
    return is_zero(a0 + b0) * is_zero(a1 + b1)


def ec_emit_nullifier(nf0, nf1):
    abi = StackBuf(3)
    abi[0] = EC_TAG_EMIT_NULLIFIER
    abi[1] = nf0
    abi[2] = nf1
    ecall(addr(abi))
    return


def ec_emit_note(nh0, nh1):
    abi = StackBuf(5)
    abi[0] = EC_TAG_EMIT_NOTE
    abi[1] = nh0
    abi[2] = nh1
    ecall(addr(abi))
    return abi[3], abi[4]


def ec_emit_unconstrained_log(u0, u1):
    # 6 fields = 12 cells: [tag, ct0, ct1, ct2, ct3, mac] (off-circuit pq-notes Keccak-CTR+MAC)
    log_buf = StackBuf(12)
    hint_witness(log_buf, "eth_pq_log")
    abi = StackBuf(6)
    abi[0] = EC_TAG_EMIT_LOG
    abi[1] = addr(log_buf)
    abi[2] = 6
    abi[3] = 1
    abi[4] = u0
    abi[5] = u1
    ecall(addr(abi))
    return


# ---- 256-bit unsigned arithmetic & secp256k1 field ops ----

def f128_unpack(x):
    l = StackBuf(2)
    hint_f128_limbs(l, x)
    assert_in_k(l[0], l[1])
    assert l[0] + POW2_64 * l[1] == x
    return l[0], l[1]


def u256_lt(a0, a1, b0, b1):
    al0, al1 = f128_unpack(a0)
    ah0, ah1 = f128_unpack(a1)
    bl0, bl1 = f128_unpack(b0)
    bh0, bh1 = f128_unpack(b1)
    _, br0 = u64_sub_b(al0, bl0, 0)
    _, br1 = u64_sub_b(al1, bl1, br0)
    _, br2 = u64_sub_b(ah0, bh0, br1)
    _, br3 = u64_sub_b(ah1, bh1, br2)
    return br3


def u256_add_mod_p(a0, a1, b0, b1):
    al0, al1 = f128_unpack(a0)
    ah0, ah1 = f128_unpack(a1)
    bl0, bl1 = f128_unpack(b0)
    bh0, bh1 = f128_unpack(b1)
    s0, c0 = alu_addc(al0, bl0, 0)
    s1, c1 = alu_addc(al1, bl1, c0)
    s2, c2 = alu_addc(ah0, bh0, c1)
    s3, cy = alu_addc(ah1, bh1, c2)
    t0, br0 = u64_sub_b(s0, SECP_P_W0, 0)
    t1, br1 = u64_sub_b(s1, SECP_P_W1, br0)
    t2, br2 = u64_sub_b(s2, SECP_P_W2, br1)
    t3, br = u64_sub_b(s3, SECP_P_W3, br2)
    use_t = cy + (1 + cy) * (1 + br)
    r0 = s0 + use_t * (s0 + t0)
    r1 = s1 + use_t * (s1 + t1)
    r2 = s2 + use_t * (s2 + t2)
    r3 = s3 + use_t * (s3 + t3)
    return r0 + POW2_64 * r1, r2 + POW2_64 * r3


def u256_dbl_mod_p(a0, a1):
    al0, al1 = f128_unpack(a0)
    ah0, ah1 = f128_unpack(a1)
    s0, c0 = alu_addc(al0, al0, 0)
    s1, c1 = alu_addc(al1, al1, c0)
    s2, c2 = alu_addc(ah0, ah0, c1)
    s3, cy = alu_addc(ah1, ah1, c2)
    t0, br0 = u64_sub_b(s0, SECP_P_W0, 0)
    t1, br1 = u64_sub_b(s1, SECP_P_W1, br0)
    t2, br2 = u64_sub_b(s2, SECP_P_W2, br1)
    t3, br = u64_sub_b(s3, SECP_P_W3, br2)
    use_t = cy + (1 + cy) * (1 + br)
    r0 = s0 + use_t * (s0 + t0)
    r1 = s1 + use_t * (s1 + t1)
    r2 = s2 + use_t * (s2 + t2)
    r3 = s3 + use_t * (s3 + t3)
    return r0 + POW2_64 * r1, r2 + POW2_64 * r3


def u256_sub_mod_p(a0, a1, b0, b1):
    al0, al1 = f128_unpack(a0)
    ah0, ah1 = f128_unpack(a1)
    bl0, bl1 = f128_unpack(b0)
    bh0, bh1 = f128_unpack(b1)
    d0, br0 = u64_sub_b(al0, bl0, 0)
    d1, br1 = u64_sub_b(al1, bl1, br0)
    d2, br2 = u64_sub_b(ah0, bh0, br1)
    d3, br = u64_sub_b(ah1, bh1, br2)
    p0, c0 = alu_addc(d0, SECP_P_W0, 0)
    p1, c1 = alu_addc(d1, SECP_P_W1, c0)
    p2, c2 = alu_addc(d2, SECP_P_W2, c1)
    p3, _ = alu_addc(d3, SECP_P_W3, c2)
    r0 = d0 + br * (d0 + p0)
    r1 = d1 + br * (d1 + p1)
    r2 = d2 + br * (d2 + p2)
    r3 = d3 + br * (d3 + p3)
    return r0 + POW2_64 * r1, r2 + POW2_64 * r3


def mm_add(a0, a1, b0, b1, c0, c1, p0, p1):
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
    p[0] = p0
    p[1] = p1
    mulmod(a, b, c, p, out)
    return out[0], out[1]


def mm_sub(a0, a1, b0, b1, c0, c1, p0, p1):
    # Precondition: c <= p. Computes (a*b - c) mod p.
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
    p[0] = p0
    p[1] = p1
    mulmod(a, b, c, p, out, 1)
    return out[0], out[1]


def bswap64(x):
    x1 = alu_and(alu_shr(x, 8), BSWAP_M8) + alu_shl(alu_and(x, BSWAP_M8), 8)
    x2 = alu_and(alu_shr(x1, 16), BSWAP_M16) + alu_shl(alu_and(x1, BSWAP_M16), 16)
    return alu_shr(x2, 32) + alu_shl(alu_and(x2, U32_MAX), 32)


def u256_to_be_cells(x0, x1):
    w0, w1 = f128_unpack(x0)
    w2, w3 = f128_unpack(x1)
    return bswap64(w3) + POW2_64 * bswap64(w2), bswap64(w1) + POW2_64 * bswap64(w0)


# ---- EIP-191 variable-length hashing (1 <= msg_len <= 64) ----

def check_cell_zero_past(cell, rem):
    if rem == 0:
        assert cell == 0
        return
    if rem == 16:
        return
    l0, l1 = f128_unpack(cell)
    _, b8 = u64_sub_b(rem, 8, 0)
    if b8 == 1:
        assert l1 == 0
        assert alu_shr(l0, alu_shl(rem, 3)) == 0
    else:
        r2, _ = u64_sub_b(rem, 8, 0)
        if r2 != 0:
            assert alu_shr(l1, alu_shl(r2, 3)) == 0
        else:
            assert l1 == 0
    return


def mask_msg_tail(c0, c1, c2, c3, msg_len):
    _, b16 = u64_sub_b(msg_len, 16, 0)
    if b16 == 1:
        check_cell_zero_past(c0, msg_len)
        assert c1 == 0
        assert c2 == 0
        assert c3 == 0
        return
    _, b32 = u64_sub_b(msg_len, 32, 0)
    if b32 == 1:
        r, _ = u64_sub_b(msg_len, 16, 0)
        check_cell_zero_past(c1, r)
        assert c2 == 0
        assert c3 == 0
        return
    _, b48 = u64_sub_b(msg_len, 48, 0)
    if b48 == 1:
        r, _ = u64_sub_b(msg_len, 32, 0)
        check_cell_zero_past(c2, r)
        assert c3 == 0
        return
    r, _ = u64_sub_b(msg_len, 48, 0)
    check_cell_zero_past(c3, r)
    return


def keccak_eip191_branch(eip, total_len, lo: Const, hi: Const):
    if const(lo == hi):
        out = StackBuf(2)
        keccak_cells(eip[0:const((lo + 15) // 16)], out, len=lo)
        return out[0], out[1]
    mid = const((lo + hi) // 2)
    _, br = u64_sub_b(total_len, const(mid + 1), 0)
    if br == 1:
        return keccak_eip191_branch(eip, total_len, lo, mid)
    return keccak_eip191_branch(eip, total_len, const(mid + 1), hi)


def compute_eip191_digest(c0, c1, c2, c3, msg_len):
    assert_in_k(msg_len, 0)
    _, br_lo = u64_sub_b(msg_len, 1, 0)
    assert br_lo == 0
    _, br_hi = u64_sub_b(64, msg_len, 0)
    assert br_hi == 0
    mask_msg_tail(c0, c1, c2, c3, msg_len)

    mw0, mw1 = f128_unpack(c0)
    mw2, mw3 = f128_unpack(c1)
    mw4, mw5 = f128_unpack(c2)
    mw6, mw7 = f128_unpack(c3)

    _, is_1d = u64_sub_b(msg_len, 10, 0)
    pfx3 = StackBuf(1)
    sh = StackBuf(1)
    rsh = StackBuf(1)
    tlen = StackBuf(1)
    if is_1d == 1:
        pfx3[0] = alu_add(PFX_W3_BASE, alu_shl(alu_add(48, msg_len), 16))
        sh[0] = 24
        rsh[0] = 40
        tlen[0] = alu_add(27, msg_len)
    else:
        dig = StackBuf(2)
        hint_witness(dig, "eth_len_digits")
        t = dig[0]
        o = dig[1]
        assert_in_k(t, 0)
        assert_in_k(o, 0)
        _, b_o = u64_sub_b(o, 10, 0)
        assert b_o == 1
        _, b_t_lo = u64_sub_b(t, 1, 0)
        assert b_t_lo == 0
        _, b_t_hi = u64_sub_b(t, 7, 0)
        assert b_t_hi == 1
        assert alu_add(alu_add(alu_shl(t, 3), alu_shl(t, 1)), o) == msg_len
        pfx3[0] = alu_add(PFX_W3_BASE, alu_add(alu_shl(alu_add(48, t), 16), alu_shl(alu_add(48, o), 24)))
        sh[0] = 32
        rsh[0] = 32
        tlen[0] = alu_add(28, msg_len)

    shb = sh[0]
    rshb = rsh[0]
    ew3 = pfx3[0] + alu_shl(mw0, shb)
    ew4 = alu_shr(mw0, rshb) + alu_shl(mw1, shb)
    ew5 = alu_shr(mw1, rshb) + alu_shl(mw2, shb)
    ew6 = alu_shr(mw2, rshb) + alu_shl(mw3, shb)
    ew7 = alu_shr(mw3, rshb) + alu_shl(mw4, shb)
    ew8 = alu_shr(mw4, rshb) + alu_shl(mw5, shb)
    ew9 = alu_shr(mw5, rshb) + alu_shl(mw6, shb)
    ew10 = alu_shr(mw6, rshb) + alu_shl(mw7, shb)
    ew11 = alu_shr(mw7, rshb)

    eip = HeapBuf(6)
    eip[1] = PFX_W0 + POW2_64 * PFX_W1
    eip[GEN] = PFX_W2 + POW2_64 * ew3
    eip[GEN ** 2] = ew4 + POW2_64 * ew5
    eip[GEN ** 3] = ew6 + POW2_64 * ew7
    eip[GEN ** 4] = ew8 + POW2_64 * ew9
    eip[GEN ** 5] = ew10 + POW2_64 * ew11

    if is_1d == 1:
        return keccak_eip191_branch(eip, tlen[0], 28, 36)
    return keccak_eip191_branch(eip, tlen[0], 38, 92)


# ---- Checked 128-bit bit decomposition & GLV affine secp256k1 EC ops ----

def check_bits_128(bits_p, cell):
    bvals = HeapBuf(16)
    for bp in mul_range(1, GEN ** 16):
        src = bits_p * bp ** 8
        acc = 0
        for k in unroll(0, 8):
            bk = src[GEN ** k]
            assert bk * bk == bk
            if const(k == 0):
                acc = bk
            else:
                acc = acc + bk * GEN ** k
        bvals[bp] = acc
    lo = bvals[1]
    hi = bvals[GEN ** 8]
    for j in unroll(1, 8):
        lo = lo + bvals[GEN ** j] * GEN ** const(8 * j)
        hi = hi + bvals[GEN ** const(8 + j)] * GEN ** const(8 * j)
    assert lo + POW2_64 * hi == cell
    return


def ec_neg(x0, x1, y0, y1, inf):
    if inf == 1:
        return 0, 0, 0, 0, 1
    if is_zero(y0) * is_zero(y1) == 1:
        return x0, x1, 0, 0, 0
    ny0, ny1 = u256_sub_mod_p(0, 0, y0, y1)
    return x0, x1, ny0, ny1, 0


def ec_dbl(x10, x11, y10, y11):
    yz = is_zero(y10) * is_zero(y11)
    if yz == 1:
        return 0, 0, 0, 0, 1
    xsq0, xsq1 = mm_add(x10, x11, x10, x11, 0, 0, SECP_P_0, SECP_P_1)
    txsq0, txsq1 = u256_dbl_mod_p(xsq0, xsq1)
    num0, num1 = u256_add_mod_p(txsq0, txsq1, xsq0, xsq1)
    den0, den1 = u256_dbl_mod_p(y10, y11)
    lam = StackBuf(2)
    hint_witness(lam, "ec_lam")
    assert u256_lt(lam[0], lam[1], SECP_P_0, SECP_P_1) == 1
    lhs0, lhs1 = mm_add(lam[0], lam[1], den0, den1, 0, 0, SECP_P_0, SECP_P_1)
    assert lhs0 == num0
    assert lhs1 == num1
    twox0, twox1 = u256_dbl_mod_p(x10, x11)
    x30, x31 = mm_sub(lam[0], lam[1], lam[0], lam[1], twox0, twox1, SECP_P_0, SECP_P_1)
    dx0, dx1 = u256_sub_mod_p(x10, x11, x30, x31)
    y30, y31 = mm_sub(lam[0], lam[1], dx0, dx1, y10, y11, SECP_P_0, SECP_P_1)
    return x30, x31, y30, y31, 0


def ec_add_nz(x10, x11, y10, y11, x20, x21, y20, y21):
    # Complete affine addition for non-infinity points.
    eq_x = eq2(x10, x11, x20, x21)
    if eq_x == 1:
        eq_y = eq2(y10, y11, y20, y21)
        if eq_y == 1:
            return ec_dbl(x10, x11, y10, y11)
        return 0, 0, 0, 0, 1
    dx0, dx1 = u256_sub_mod_p(x20, x21, x10, x11)
    dy0, dy1 = u256_sub_mod_p(y20, y21, y10, y11)
    lam = StackBuf(2)
    hint_witness(lam, "ec_lam")
    assert u256_lt(lam[0], lam[1], SECP_P_0, SECP_P_1) == 1
    lhs0, lhs1 = mm_add(lam[0], lam[1], dx0, dx1, 0, 0, SECP_P_0, SECP_P_1)
    assert lhs0 == dy0
    assert lhs1 == dy1
    sx0, sx1 = u256_add_mod_p(x10, x11, x20, x21)
    x30, x31 = mm_sub(lam[0], lam[1], lam[0], lam[1], sx0, sx1, SECP_P_0, SECP_P_1)
    d30, d31 = u256_sub_mod_p(x10, x11, x30, x31)
    y30, y31 = mm_sub(lam[0], lam[1], d30, d31, y10, y11, SECP_P_0, SECP_P_1)
    return x30, x31, y30, y31, 0


def ec_add_opt(x10, x11, y10, y11, inf1, x20, x21, y20, y21, inf2):
    if inf1 == 1:
        return x20, x21, y20, y21, inf2
    if inf2 == 1:
        return x10, x11, y10, y11, 0
    return ec_add_nz(x10, x11, y10, y11, x20, x21, y20, y21)


def ec_dbl_add(x10, x11, y10, y11, x20, x21, y20, y21):
    # Fused 2P + Q = (P + Q) + P for non-infinity P, Q with P.x != Q.x (5 mulmods vs 7!).
    dx0, dx1 = u256_sub_mod_p(x20, x21, x10, x11)
    dy0, dy1 = u256_sub_mod_p(y20, y21, y10, y11)
    l1 = StackBuf(2)
    hint_witness(l1, "ec_lam")
    assert u256_lt(l1[0], l1[1], SECP_P_0, SECP_P_1) == 1
    chk1_0, chk1_1 = mm_add(l1[0], l1[1], dx0, dx1, 0, 0, SECP_P_0, SECP_P_1)
    assert chk1_0 == dy0
    assert chk1_1 == dy1

    sx0, sx1 = u256_add_mod_p(x10, x11, x20, x21)
    x30, x31 = mm_sub(l1[0], l1[1], l1[0], l1[1], sx0, sx1, SECP_P_0, SECP_P_1)

    if eq2(x30, x31, x10, x11) == 1:
        # Rare degenerate case: S.x == P.x -> compute y3 and fall back to ec_add_nz(S, P).
        y30, y31 = mm_sub(l1[0], l1[1], 0, 0, y10, y11, SECP_P_0, SECP_P_1)
        return ec_add_nz(x30, x31, y30, y31, x10, x11, y10, y11)

    # Normal path: (lam1 + lam2) * (x1 - x3) == 2 * y1 (mod P) — skips computing y3 completely!
    d13_0, d13_1 = u256_sub_mod_p(x10, x11, x30, x31)
    two_y0, two_y1 = u256_dbl_mod_p(y10, y11)
    l2 = StackBuf(2)
    hint_witness(l2, "ec_lam")
    assert u256_lt(l2[0], l2[1], SECP_P_0, SECP_P_1) == 1
    ls0, ls1 = u256_add_mod_p(l1[0], l1[1], l2[0], l2[1])
    chk2_0, chk2_1 = mm_add(ls0, ls1, d13_0, d13_1, 0, 0, SECP_P_0, SECP_P_1)
    assert chk2_0 == two_y0
    assert chk2_1 == two_y1

    s13_0, s13_1 = u256_add_mod_p(x10, x11, x30, x31)
    x40, x41 = mm_sub(l2[0], l2[1], l2[0], l2[1], s13_0, s13_1, SECP_P_0, SECP_P_1)
    d14_0, d14_1 = u256_sub_mod_p(x10, x11, x40, x41)
    y40, y41 = mm_sub(l2[0], l2[1], d14_0, d14_1, y10, y11, SECP_P_0, SECP_P_1)
    return x40, x41, y40, y41, 0


def glv_check_split(u0, u1, s1, k1, s2, k2):
    # Verify u ≡ (-1)^s1 * k1 + (-1)^s2 * k2 * LAM (mod N) with s1, s2 ∈ {0, 1}, k1, k2 < 2^128.
    assert s1 * (1 + s1) == 0
    assert s2 * (1 + s2) == 0
    t1 = StackBuf(2)
    if s1 == 0:
        t1[0] = k1
        t1[1] = 0
    else:
        n10, n11 = mm_sub(0, 0, 0, 0, k1, 0, SECP_N_0, SECP_N_1)
        t1[0] = n10
        t1[1] = n11
    k2l0, k2l1 = mm_add(k2, 0, SECP_LAM_0, SECP_LAM_1, 0, 0, SECP_N_0, SECP_N_1)
    t2 = StackBuf(2)
    if s2 == 0:
        t2[0] = k2l0
        t2[1] = k2l1
    else:
        n20, n21 = mm_sub(0, 0, 0, 0, k2l0, k2l1, SECP_N_0, SECP_N_1)
        t2[0] = n20
        t2[1] = n21
    sum0, sum1 = mm_add(1, 0, t1[0], t1[1], t2[0], t2[1], SECP_N_0, SECP_N_1)
    assert sum0 == u0
    assert sum1 == u1
    return


def glv_tbl_set(tx0, tx1, ty0, ty1, tinf, idx_g: Const, x0, x1, y0, y1, inf):
    tx0[idx_g] = x0
    tx1[idx_g] = x1
    ty0[idx_g] = y0
    ty1[idx_g] = y1
    tinf[idx_g] = inf
    return


def glv_tbl_add(tx0, tx1, ty0, ty1, tinf, dst_g: Const, src_g: Const, px0, px1, py0, py1):
    ax0, ax1, ay0, ay1, ainf = ec_add_opt(tx0[src_g], tx1[src_g], ty0[src_g], ty1[src_g], tinf[src_g], px0, px1, py0, py1, 0)
    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, dst_g, ax0, ax1, ay0, ay1, ainf)
    return


def glv_sign_pt(x0, x1, y0, y1, s):
    if s == 1:
        nx0, nx1, ny0, ny1, ninf = ec_neg(x0, x1, y0, y1, 0)
        return nx0, nx1, ny0, ny1, ninf
    return x0, x1, y0, y1, 0


def shamir_glv_mul(u10, u11, u20, u21, qx0, qx1, qy0, qy1):
    # 4-scalar 128-bit GLV Shamir's trick: R = u1*G + u2*Q in ONLY 128 iterations!
    gs = StackBuf(8)
    hint_witness(gs, "glv_split")
    s1 = gs[0]
    k1 = gs[1]
    s2 = gs[2]
    k2 = gs[3]
    s3 = gs[4]
    k3 = gs[5]
    s4 = gs[6]
    k4 = gs[7]
    glv_check_split(u10, u11, s1, k1, s2, k2)
    glv_check_split(u20, u21, s3, k3, s4, k4)

    # Signed base points: P0=±G, P1=±phi(G), P2=±Q, P3=±phi(Q)
    p0x0, p0x1, p0y0, p0y1, _ = glv_sign_pt(SECP_GX_0, SECP_GX_1, SECP_GY_0, SECP_GY_1, s1)
    p1x0, p1x1, p1y0, p1y1, _ = glv_sign_pt(GLV_GX2_0, GLV_GX2_1, SECP_GY_0, SECP_GY_1, s2)
    qpx0, qpx1 = mm_add(SECP_BETA_0, SECP_BETA_1, qx0, qx1, 0, 0, SECP_P_0, SECP_P_1)
    p2x0, p2x1, p2y0, p2y1, _ = glv_sign_pt(qx0, qx1, qy0, qy1, s3)
    p3x0, p3x1, p3y0, p3y1, _ = glv_sign_pt(qpx0, qpx1, qy0, qy1, s4)

    # Build 16-entry subset lookup table in 5 parallel HeapBuf(16) arrays (O(1) read!).
    tx0 = HeapBuf(16)
    tx1 = HeapBuf(16)
    ty0 = HeapBuf(16)
    ty1 = HeapBuf(16)
    tinf = HeapBuf(16)
    bk1 = HeapBuf(128)
    bk2 = HeapBuf(128)
    bk3 = HeapBuf(128)
    bk4 = HeapBuf(128)
    st = HeapBuf(645)  # 129 entries * 5 cells

    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, 1, 0, 0, 0, 0, 1)
    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, GEN ** 1, p0x0, p0x1, p0y0, p0y1, 0)
    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, GEN ** 2, p1x0, p1x1, p1y0, p1y1, 0)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 3, GEN ** 1, p1x0, p1x1, p1y0, p1y1)
    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, GEN ** 4, p2x0, p2x1, p2y0, p2y1, 0)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 5, GEN ** 1, p2x0, p2x1, p2y0, p2y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 6, GEN ** 2, p2x0, p2x1, p2y0, p2y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 7, GEN ** 3, p2x0, p2x1, p2y0, p2y1)
    glv_tbl_set(tx0, tx1, ty0, ty1, tinf, GEN ** 8, p3x0, p3x1, p3y0, p3y1, 0)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 9, GEN ** 1, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 10, GEN ** 2, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 11, GEN ** 3, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 12, GEN ** 4, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 13, GEN ** 5, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 14, GEN ** 6, p3x0, p3x1, p3y0, p3y1)
    glv_tbl_add(tx0, tx1, ty0, ty1, tinf, GEN ** 15, GEN ** 7, p3x0, p3x1, p3y0, p3y1)

    # Checked 128-bit decompositions of the 4 half-scalars.
    hint_decompose_bits(bk1, k1, 128)
    check_bits_128(bk1, k1)
    hint_decompose_bits(bk2, k2, 128)
    check_bits_128(bk2, k2)
    hint_decompose_bits(bk3, k3, 128)
    check_bits_128(bk3, k3)
    hint_decompose_bits(bk4, k4, 128)
    check_bits_128(bk4, k4)

    # 128-step MSB-to-LSB fused 2R + Pt loop.
    st[1] = 0
    st[GEN] = 0
    st[GEN ** 2] = 0
    st[GEN ** 3] = 0
    st[GEN ** 4] = 1

    for r in mul_range(1, GEN ** 128):
        cur = st * r ** 5
        nxt = cur * GEN ** 5
        pos = GEN ** 127 / r
        b1 = bk1[pos]
        b2 = bk2[pos]
        b3 = bk3[pos]
        b4 = bk4[pos]
        g1 = GEN if b1 == 1 else 1
        g2 = GEN ** 2 if b2 == 1 else 1
        g3 = GEN ** 4 if b3 == 1 else 1
        g4 = GEN ** 8 if b4 == 1 else 1
        idx_g = g1 * g2 * g3 * g4

        rx0 = cur[1]
        rx1 = cur[GEN]
        ry0 = cur[GEN ** 2]
        ry1 = cur[GEN ** 3]
        rinf = cur[GEN ** 4]
        px0 = tx0[idx_g]
        px1 = tx1[idx_g]
        py0 = ty0[idx_g]
        py1 = ty1[idx_g]
        pinf = tinf[idx_g]

        if rinf == 1:
            nxt[1] = px0
            nxt[GEN] = px1
            nxt[GEN ** 2] = py0
            nxt[GEN ** 3] = py1
            nxt[GEN ** 4] = pinf
        else:
            if pinf == 1:
                dx0, dx1, dy0, dy1, di = ec_dbl(rx0, rx1, ry0, ry1)
                nxt[1] = dx0
                nxt[GEN] = dx1
                nxt[GEN ** 2] = dy0
                nxt[GEN ** 3] = dy1
                nxt[GEN ** 4] = di
            else:
                if eq2(rx0, rx1, px0, px1) == 0:
                    ax0, ax1, ay0, ay1, ai = ec_dbl_add(rx0, rx1, ry0, ry1, px0, px1, py0, py1)
                    nxt[1] = ax0
                    nxt[GEN] = ax1
                    nxt[GEN ** 2] = ay0
                    nxt[GEN ** 3] = ay1
                    nxt[GEN ** 4] = ai
                else:
                    dx0, dx1, dy0, dy1, di = ec_dbl(rx0, rx1, ry0, ry1)
                    ax0, ax1, ay0, ay1, ai = ec_add_opt(dx0, dx1, dy0, dy1, di, px0, px1, py0, py1, 0)
                    nxt[1] = ax0
                    nxt[GEN] = ax1
                    nxt[GEN ** 2] = ay0
                    nxt[GEN ** 3] = ay1
                    nxt[GEN ** 4] = ai

    last = st * GEN ** 640
    return last[1], last[GEN], last[GEN ** 2], last[GEN ** 3], last[GEN ** 4]


# ---- Main Contract Entry ----

def entry(f0, f1, ptr, len_g, ret_len_g, tag, self0, self1):
    assert len_g == GEN ** 8
    assert ret_len_g == GEN

    ea0 = ptr[1]
    ea1 = ptr[GEN]
    nonce = ptr[GEN ** 2]
    msg_len = ptr[GEN ** 3]
    mc0 = ptr[GEN ** 4]
    mc1 = ptr[GEN ** 5]
    mc2 = ptr[GEN ** 6]
    mc3 = ptr[GEN ** 7]

    ea1_lo, ea1_hi = f128_unpack(ea1)
    assert ea1_hi == 0
    assert alu_shr(ea1_lo, 32) == 0

    # 1. Real EIP-191 digest in Ring-1 using native Keccak-256.
    z0, z1 = compute_eip191_digest(mc0, mc1, mc2, mc3, msg_len)

    # 2. Load ECDSA witness: (pub_x, pub_y, sig_r, sig_s, w).
    wit = StackBuf(10)
    hint_witness(wit, "eth_sig_wit")
    qx0 = wit[0]
    qx1 = wit[1]
    qy0 = wit[2]
    qy1 = wit[3]
    r0 = wit[4]
    r1 = wit[5]
    s0 = wit[6]
    s1 = wit[7]
    w0 = wit[8]
    w1 = wit[9]

    # 3. Canonical bounds: 1 <= r < N, 1 <= s <= N/2 (low-S), qx < P, qy < P, 1 <= w < N.
    assert is_zero(r0) * is_zero(r1) == 0
    assert u256_lt(r0, r1, SECP_N_0, SECP_N_1) == 1
    assert is_zero(s0) * is_zero(s1) == 0
    assert u256_lt(s0, s1, SECP_HALF_N_P1_0, SECP_HALF_N_P1_1) == 1
    assert u256_lt(qx0, qx1, SECP_P_0, SECP_P_1) == 1
    assert u256_lt(qy0, qy1, SECP_P_0, SECP_P_1) == 1
    assert is_zero(w0) * is_zero(w1) == 0
    assert u256_lt(w0, w1, SECP_N_0, SECP_N_1) == 1

    # 4. On-curve check: Q.y^2 mod P == (Q.x^3 + 7) mod P.
    y2_0, y2_1 = mm_add(qy0, qy1, qy0, qy1, 0, 0, SECP_P_0, SECP_P_1)
    x2_0, x2_1 = mm_add(qx0, qx1, qx0, qx1, 0, 0, SECP_P_0, SECP_P_1)
    x3_0, x3_1 = mm_add(x2_0, x2_1, qx0, qx1, 7, 0, SECP_P_0, SECP_P_1)
    assert y2_0 == x3_0
    assert y2_1 == x3_1

    # 5. Verify w = s^-1 mod N, compute u1 = z*w mod N, u2 = r*w mod N.
    one0, one1 = mm_add(s0, s1, w0, w1, 0, 0, SECP_N_0, SECP_N_1)
    assert one0 == 1
    assert one1 == 0
    zb0, zb1 = u256_to_be_cells(z0, z1)
    u10, u11 = mm_add(zb0, zb1, w0, w1, 0, 0, SECP_N_0, SECP_N_1)
    u20, u21 = mm_add(r0, r1, w0, w1, 0, 0, SECP_N_0, SECP_N_1)

    # 6. GLV 4-scalar 128-bit Shamir multiplication with fused 2R + Pt.
    rx0, rx1, _, _, rinf = shamir_glv_mul(u10, u11, u20, u21, qx0, qx1, qy0, qy1)
    assert rinf == 0
    xmod0, xmod1 = mm_add(rx0, rx1, 1, 0, 0, 0, SECP_N_0, SECP_N_1)
    assert xmod0 == r0
    assert xmod1 == r1

    # 7. Recover Ethereum address Keccak-256(pub_x_be || pub_y_be)[12..32] == expected.
    pxb0, pxb1 = u256_to_be_cells(qx0, qx1)
    pyb0, pyb1 = u256_to_be_cells(qy0, qy1)
    ah = StackBuf(2)
    keccak_cells([pxb0, pxb1, pyb0, pyb1], ah)
    _, ah0_hi = f128_unpack(ah[0])
    ah1_lo, ah1_hi = f128_unpack(ah[1])
    rec0 = alu_shr(ah0_hi, 32) + alu_shl(ah1_lo, 32) + POW2_64 * (alu_shr(ah1_lo, 32) + alu_shl(ah1_hi, 32))
    rec1 = alu_shr(ah1_hi, 32)
    assert rec0 == ea0
    assert rec1 == ea1

    # 8. Emit scoped uniqueness nullifier.
    nf = StackBuf(2)
    keccak_cells([K_ETH_CLAIM_0, K_ETH_CLAIM_1, ea0, ea1, z0, z1, nonce, 0], nf)
    ec_emit_nullifier(nf[0], nf[1])

    # 9. Emit private ClaimNote.
    nh = StackBuf(2)
    keccak_cells([K_CLAIM_NOTE_0, K_CLAIM_NOTE_1, f0, f1, ea0, ea1, z0, z1, nonce, 0], nh)
    un0, un1 = ec_emit_note(nh[0], nh[1])

    # 10. Emit unconstrained off-circuit pq-notes encrypted ClaimNote log.
    ec_emit_unconstrained_log(un0, un1)

    rb = StackBuf(1)
    rb[0] = 1
    abi_rb = StackBuf(3)
    abi_rb[0] = EC_TAG_RETURN_BUFFER
    abi_rb[1] = addr(rb)
    abi_rb[2] = GEN
    ecall(addr(abi_rb))
    return
