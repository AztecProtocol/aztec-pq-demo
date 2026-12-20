# Scenario 2: PQ Ethereum Signature Claim (`EthSigClaim`) Ring-1 contract.
#
# Assembled in `eth_sig.rs` after `types.py`, `integers.py`, `aes.py`, and
# domain/ecall constants (identical pattern to `ring_kernel::mike_bench::dsl`).
#
# Entry ABI (`EntryAbi::Buffer`):
#   caller `(f0, f1)` = authenticated `acct_signed` (leanSPHINCS) address (`msg_sender`)
#   `ptr[0..8]` = `[expected_addr_0, expected_addr_1, nonce, msg_len, msg_c0, msg_c1, msg_c2, msg_c3]`
#   `len_g == GEN ** 8`, `ret_len_g == GEN`
#
# Private witness streams:
#   - `eth_sig_wit`: `[pub_x0, pub_x1, pub_y0, pub_y1, sig_r0, sig_r1, sig_s0, sig_s1, w0, w1]`
#   - `eth_len_digits`: `[tens, ones]` (used when `10 <= msg_len <= 64`)
#   - `ec_lam`: streamed 2-cell slope hints `(lam0, lam1)` verified by `mulmod` mod `SECP256K1_P`
#   - `self_log_secret`: `[sec0, sec1, sec_idx, 0]` for AES-256-CBC encrypted ClaimNote log
from snark_lib import *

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

# EIP-191 prefix: b"\x19Ethereum Signed Message:\n" (26 bytes)
PFX_W0 = 8459293254955058457
PFX_W1 = 7234309766868312173
PFX_W2 = 7306916068917071136
PFX_W3_BASE = 2618

# Byte-swap masks
BSWAP_M8 = 71777214294589695
BSWAP_M16 = 281470681808895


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


def pack_pair_masked(c1):
    l1 = StackBuf(2)
    hint_f128_limbs(l1, c1)
    assert_in_k(l1[0], l1[1])
    assert l1[0] + POW2_64 * l1[1] == c1
    tb = alu_shr(l1[1], 56)
    l1_m = alu_and(l1[1], 72057594037927935)
    c1m = l1[0] + POW2_64 * l1_m
    return c1m, tb


def pack_8b(p):
    acc = p[1]
    for b in unroll(1, 8):
        acc = acc + p[GEN ** b] * const(2 ** (8 * b))
    return acc


def pack_ov31(tbs_p):
    lo_acc = pack_8b(tbs_p) + POW2_64 * pack_8b(tbs_p * GEN ** 8)
    hi_acc = pack_8b(tbs_p * GEN ** 16)
    for b in unroll(24, 31):
        hi_acc = hi_acc + tbs_p[GEN ** b] * const(2 ** (8 * (b - 16)))
    return lo_acc, hi_acc


def emit_packed_cells_rt(tag0, tag1, cells, full_pairs_g, has_odd, pairs_g, ov_fields, n_fields, n_fields_g, linked, u0, u1):
    fields = HeapBuf(n_fields_g * n_fields_g)
    tbs = HeapBuf(62)
    fields[1] = tag0
    fields[GEN] = tag1
    for ip in mul_range(1, full_pairs_g):
        c2 = ip * ip
        fields[GEN ** 2 * c2] = cells[c2]
        c1m, tb = pack_pair_masked(cells[c2 * GEN])
        fields[GEN ** 3 * c2] = c1m
        tbs[ip] = tb
    if has_odd == 1:
        c2 = full_pairs_g * full_pairs_g
        fields[GEN ** 2 * c2] = cells[c2]
        fields[GEN ** 3 * c2] = 0
        tbs[full_pairs_g] = 0
    end_b = GEN ** 31 if ov_fields == 1 else GEN ** 62
    rem_g = end_b / pairs_g
    if rem_g != 1:
        tbs_tail = tbs * pairs_g
        for zp in mul_range(1, rem_g):
            tbs_tail[zp] = 0
    p2 = pairs_g * pairs_g
    lo0, hi0 = pack_ov31(tbs)
    fields[GEN ** 2 * p2] = lo0
    fields[GEN ** 3 * p2] = hi0
    if ov_fields == 2:
        lo1, hi1 = pack_ov31(tbs * GEN ** 31)
        fields[GEN ** 4 * p2] = lo1
        fields[GEN ** 5 * p2] = hi1
    abi = StackBuf(6)
    abi[0] = EC_TAG_EMIT_LOG
    abi[1] = fields
    abi[2] = n_fields
    abi[3] = linked
    abi[4] = u0
    abi[5] = u1
    ecall(addr(abi))
    return


@inline
def emit_packed_cells(tag0, tag1, cells, n_cells: Const, linked, u0, u1):
    pairs = const((n_cells + 1) // 2)
    has_odd = const(n_cells % 2)
    full_pairs = const(n_cells // 2)
    ov_fields = const((pairs + 30) // 31)
    n_fields = const(1 + pairs + ov_fields)
    emit_packed_cells_rt(tag0, tag1, cells, GEN ** full_pairs, has_odd, GEN ** pairs, ov_fields, n_fields, GEN ** n_fields, linked, u0, u1)
    return


def encrypt_and_emit_note(aes, s0, s1, idx, pt, pt_cells: Const, linked, u0, u1):
    body = HeapBuf(GEN ** const(pt_cells + 1))
    hdr = HeapBuf(1)
    ct = HeapBuf(GEN ** const(pt_cells + 2))
    t0, t1 = kh4(K_LTAG_0, K_LTAG_1, s0, s1, idx, 0)
    k0, k1 = kh4(K_AESK_0, K_AESK_1, s0, s1, t0, t1)
    hi0, _ = kh4(K_AEHI_0, K_AEHI_1, s0, s1, t0, t1)
    bi0, _ = kh4(K_AEBI_0, K_AEBI_1, s0, s1, t0, t1)
    for i in unroll(0, pt_cells):
        body[GEN ** i] = pt[GEN ** i]
    body[GEN ** pt_cells] = 21351050473470648687898014583954083856
    hdr[1] = const((16 * (pt_cells + 1)) // 256 + ((16 * (pt_cells + 1)) % 256) * 256) + 18682169164286817601910762760959819776
    rk = aes_key_schedule(aes, k0, k1)
    aes_cbc_encrypt(aes, rk, hi0, hdr, GEN, ct)
    aes_cbc_encrypt(aes, rk, bi0, body, GEN ** const(pt_cells + 1), ct * GEN)
    emit_packed_cells(t0, t1, ct, const(pt_cells + 2), linked, u0, u1)
    return


def kh4(k0, k1, a0, a1, b0, b1):
    raw = StackBuf(2)
    keccak_cells([k0, k1, a0, a1, b0, b1], raw)
    return raw[0], raw[1]


# ---- 256-bit unsigned arithmetic & secp256k1 field ops (0 mulmods for add/sub/cmp) ----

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
    # Precondition: 0 <= a, b < SECP256K1_P. Result guaranteed in [0, P).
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
    # Subtract P iff cy == 1 or br == 0 (since s = a + b < 2P < 2^256 + P).
    use_t = cy + (1 + cy) * (1 + br)
    r0 = s0 + use_t * (s0 + t0)
    r1 = s1 + use_t * (s1 + t1)
    r2 = s2 + use_t * (s2 + t2)
    r3 = s3 + use_t * (s3 + t3)
    return r0 + POW2_64 * r1, r2 + POW2_64 * r3


def u256_sub_mod_p(a0, a1, b0, b1):
    # Precondition: 0 <= a, b < SECP256K1_P. Result guaranteed in [0, P).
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
    # Swap 8 bytes of a u64 word using parallel masks.
    x1 = alu_and(alu_shr(x, 8), BSWAP_M8) + alu_shl(alu_and(x, BSWAP_M8), 8)
    x2 = alu_and(alu_shr(x1, 16), BSWAP_M16) + alu_shl(alu_and(x1, BSWAP_M16), 16)
    return alu_shr(x2, 32) + alu_shl(alu_and(x2, U32_MAX), 32)


def u256_to_be_cells(x0, x1):
    w0, w1 = f128_unpack(x0)
    w2, w3 = f128_unpack(x1)
    return bswap64(w3) + POW2_64 * bswap64(w2), bswap64(w1) + POW2_64 * bswap64(w0)


# ---- EIP-191 variable-length hashing (1 <= msg_len <= 64) ----

def check_cell_zero_past(cell, rem):
    # Soundly verify all bytes at index >= rem (0 <= rem <= 16) inside `cell` are zero.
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
    # Verify bytes at index >= msg_len across the 4 message cells (64 bytes) are zero.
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
    # Verify 1 <= msg_len <= 64 and all trailing message bytes are zero.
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


# ---- Checked 256-bit bit decomposition & secp256k1 affine EC ops ----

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


def ec_dbl(x10, x11, y10, y11):
    # Complete affine doubling on secp256k1 (a = 0) with witnessed slope checked by mulmod mod P.
    # Uses 4 mulmods (x^2, lam*2y == 3x^2, x3 = lam^2 - 2x, y3 = lam*(x - x3) - y).
    yz = is_zero(y10) * is_zero(y11)
    if yz == 1:
        return 0, 0, 0, 0, 1
    xsq0, xsq1 = mm_add(x10, x11, x10, x11, 0, 0, SECP_P_0, SECP_P_1)
    txsq0, txsq1 = u256_add_mod_p(xsq0, xsq1, xsq0, xsq1)
    num0, num1 = u256_add_mod_p(txsq0, txsq1, xsq0, xsq1)
    den0, den1 = u256_add_mod_p(y10, y11, y10, y11)
    lam = StackBuf(2)
    hint_witness(lam, "ec_lam")
    assert u256_lt(lam[0], lam[1], SECP_P_0, SECP_P_1) == 1
    lhs0, lhs1 = mm_add(lam[0], lam[1], den0, den1, 0, 0, SECP_P_0, SECP_P_1)
    assert lhs0 == num0
    assert lhs1 == num1
    twox0, twox1 = u256_add_mod_p(x10, x11, x10, x11)
    x30, x31 = mm_sub(lam[0], lam[1], lam[0], lam[1], twox0, twox1, SECP_P_0, SECP_P_1)
    dx0, dx1 = u256_sub_mod_p(x10, x11, x30, x31)
    y30, y31 = mm_sub(lam[0], lam[1], dx0, dx1, y10, y11, SECP_P_0, SECP_P_1)
    return x30, x31, y30, y31, 0


def ec_add(x10, x11, y10, y11, x20, x21, y20, y21):
    # Complete affine addition on secp256k1 handling P1 == P2 (dbl) and P1 == -P2 (O).
    # Distinct-x case uses 3 mulmods (lam*(x2-x1) == y2-y1, x3 = lam^2 - (x1+x2), y3 = lam*(x1-x3) - y1).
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


def shamir_mul(u10, u11, u20, u21, qx0, qx1, qy0, qy1):
    # Full 256-bit Shamir's trick R = u1*G + u2*Q with checked bit decompositions.
    bu1 = HeapBuf(256)
    bu2 = HeapBuf(256)
    hint_decompose_bits(bu1, u10, 128)
    hint_decompose_bits(bu1 * GEN ** 128, u11, 128)
    check_bits_128(bu1, u10)
    check_bits_128(bu1 * GEN ** 128, u11)
    hint_decompose_bits(bu2, u20, 128)
    hint_decompose_bits(bu2 * GEN ** 128, u21, 128)
    check_bits_128(bu2, u20)
    check_bits_128(bu2 * GEN ** 128, u21)

    gqx0, gqx1, gqy0, gqy1, gq_inf = ec_add(SECP_GX_0, SECP_GX_1, SECP_GY_0, SECP_GY_1, qx0, qx1, qy0, qy1)

    # Accumulator state: 257 entries of 5 cells (x0, x1, y0, y1, inf).
    st = HeapBuf(1285)
    st[1] = 0
    st[GEN] = 0
    st[GEN ** 2] = 0
    st[GEN ** 3] = 0
    st[GEN ** 4] = 1

    for r in mul_range(1, GEN ** 256):
        cur = st * r ** 5
        nxt = cur * GEN ** 5
        pos = GEN ** 255 / r
        b1 = bu1[pos]
        b2 = bu2[pos]
        rx0 = cur[1]
        rx1 = cur[GEN]
        ry0 = cur[GEN ** 2]
        ry1 = cur[GEN ** 3]
        rinf = cur[GEN ** 4]

        # Double step (skip when accumulator is point at infinity O).
        dx = StackBuf(5)
        if rinf == 1:
            dx[0] = 0
            dx[1] = 0
            dx[2] = 0
            dx[3] = 0
            dx[4] = 1
        else:
            tx0, tx1, ty0, ty1, ti = ec_dbl(rx0, rx1, ry0, ry1)
            dx[0] = tx0
            dx[1] = tx1
            dx[2] = ty0
            dx[3] = ty1
            dx[4] = ti

        # Select table point P = b1*G + b2*Q.
        pt = StackBuf(5)
        if b1 == 0:
            if b2 == 0:
                pt[0] = 0
                pt[1] = 0
                pt[2] = 0
                pt[3] = 0
                pt[4] = 1
            else:
                pt[0] = qx0
                pt[1] = qx1
                pt[2] = qy0
                pt[3] = qy1
                pt[4] = 0
        else:
            if b2 == 0:
                pt[0] = SECP_GX_0
                pt[1] = SECP_GX_1
                pt[2] = SECP_GY_0
                pt[3] = SECP_GY_1
                pt[4] = 0
            else:
                pt[0] = gqx0
                pt[1] = gqx1
                pt[2] = gqy0
                pt[3] = gqy1
                pt[4] = gq_inf

        # Add step handling O on either side.
        if pt[4] == 1:
            nxt[1] = dx[0]
            nxt[GEN] = dx[1]
            nxt[GEN ** 2] = dx[2]
            nxt[GEN ** 3] = dx[3]
            nxt[GEN ** 4] = dx[4]
        else:
            if dx[4] == 1:
                nxt[1] = pt[0]
                nxt[GEN] = pt[1]
                nxt[GEN ** 2] = pt[2]
                nxt[GEN ** 3] = pt[3]
                nxt[GEN ** 4] = 0
            else:
                ax0, ax1, ay0, ay1, ai = ec_add(dx[0], dx[1], dx[2], dx[3], pt[0], pt[1], pt[2], pt[3])
                nxt[1] = ax0
                nxt[GEN] = ax1
                nxt[GEN ** 2] = ay0
                nxt[GEN ** 3] = ay1
                nxt[GEN ** 4] = ai

    last = st * GEN ** 1280
    return last[1], last[GEN], last[GEN ** 2], last[GEN ** 3], last[GEN ** 4]


# ---- Main Contract Entry ----

def entry(f0, f1, ptr, len_g, ret_len_g, tag, self0, self1):
    assert len_g == GEN ** 8
    assert ret_len_g == GEN

    # Read signed call arguments bound by `acct_signed` (leanSPHINCS).
    ea0 = ptr[1]
    ea1 = ptr[GEN]
    nonce = ptr[GEN ** 2]
    msg_len = ptr[GEN ** 3]
    mc0 = ptr[GEN ** 4]
    mc1 = ptr[GEN ** 5]
    mc2 = ptr[GEN ** 6]
    mc3 = ptr[GEN ** 7]

    # Assert expected_eth_addr fits in 20 bytes (upper 12 bytes of ea1 are 0).
    ea1_lo, ea1_hi = f128_unpack(ea1)
    assert ea1_hi == 0
    assert alu_shr(ea1_lo, 32) == 0

    # 1. Compute real EIP-191 digest inside Ring-1 using native Keccak-256.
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

    # 3. Range checks: 1 <= r < N, 1 <= s <= N/2 (low-S), qx < P, qy < P, 1 <= w < N.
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
    # Convert 32-byte digest from LE byte cells to 256-bit big-endian integer scalar for ECDSA.
    zb0, zb1 = u256_to_be_cells(z0, z1)
    u10, u11 = mm_add(zb0, zb1, w0, w1, 0, 0, SECP_N_0, SECP_N_1)
    u20, u21 = mm_add(r0, r1, w0, w1, 0, 0, SECP_N_0, SECP_N_1)

    # 6. Full 256-bit Shamir scalar multiplication R = u1*G + u2*Q.
    rx0, rx1, _, _, rinf = shamir_mul(u10, u11, u20, u21, qx0, qx1, qy0, qy1)
    assert rinf == 0
    xmod0, xmod1 = mm_add(rx0, rx1, 1, 0, 0, 0, SECP_N_0, SECP_N_1)
    assert xmod0 == r0
    assert xmod1 == r1

    # 7. Derive Ethereum address Keccak-256(pub_x_be || pub_y_be)[12..32] and assert == expected.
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

    # 8. Emit scoped uniqueness nullifier bound to domain + eth_addr + eip191_digest + nonce.
    nf = StackBuf(2)
    keccak_cells([K_ETH_CLAIM_0, K_ETH_CLAIM_1, ea0, ea1, z0, z1, nonce, 0], nf)
    ec_emit_nullifier(nf[0], nf[1])

    # 9. Emit private ClaimNote bound to caller + eth_addr + eip191_digest + nonce.
    nh = StackBuf(2)
    keccak_cells([K_CLAIM_NOTE_0, K_CLAIM_NOTE_1, f0, f1, ea0, ea1, z0, z1, nonce, 0], nh)
    un0, un1 = ec_emit_note(nh[0], nh[1])

    # 10. Emit AES-256-CBC encrypted ClaimNote log linked to emitted note.
    aes = aes_tables()
    sec = StackBuf(4)
    hint_witness(sec, "self_log_secret")
    pt = HeapBuf(8)
    pt[1] = f0
    pt[GEN] = f1
    pt[GEN ** 2] = ea0
    pt[GEN ** 3] = ea1
    pt[GEN ** 4] = z0
    pt[GEN ** 5] = z1
    pt[GEN ** 6] = nonce
    pt[GEN ** 7] = 0
    encrypt_and_emit_note(aes, sec[0], sec[1], sec[2], pt, 8, 1, un0, un1)

    rb = StackBuf(1)
    rb[0] = 1
    abi_rb = StackBuf(3)
    abi_rb[0] = EC_TAG_RETURN_BUFFER
    abi_rb[1] = addr(rb)
    abi_rb[2] = GEN
    ecall(addr(abi_rb))
    return
