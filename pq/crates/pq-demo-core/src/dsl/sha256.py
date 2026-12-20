# FIPS 180-4 SHA-256 in zkdsl (Ring-1) using native u64 ALU ops masked to 32 bits.
#
# All byte buffers use HeapBuf multiplicative indexing: buf[GEN ** i] holds byte i in [0, 255].
# All 32-bit word buffers use HeapBuf multiplicative indexing: w[GEN ** i] holds word i in [0, 2^32 - 1].

SHA256_MASK32 = 4294967295

SHA256_H0 = 1779033703
SHA256_H1 = 3144134277
SHA256_H2 = 1013904242
SHA256_H3 = 2773480762
SHA256_H4 = 1359893119
SHA256_H5 = 2600822924
SHA256_H6 = 528734635
SHA256_H7 = 1541459225


def sha256_k_table():
    k = HeapBuf(64)
    k[GEN ** 0] = 1116352408
    k[GEN ** 1] = 1899447441
    k[GEN ** 2] = 3049323471
    k[GEN ** 3] = 3921009573
    k[GEN ** 4] = 961987163
    k[GEN ** 5] = 1508970993
    k[GEN ** 6] = 2453635748
    k[GEN ** 7] = 2870763221
    k[GEN ** 8] = 3624381080
    k[GEN ** 9] = 310598401
    k[GEN ** 10] = 607225278
    k[GEN ** 11] = 1426881987
    k[GEN ** 12] = 1925078388
    k[GEN ** 13] = 2162078206
    k[GEN ** 14] = 2614888103
    k[GEN ** 15] = 3248222580
    k[GEN ** 16] = 3835390401
    k[GEN ** 17] = 4022224774
    k[GEN ** 18] = 264347078
    k[GEN ** 19] = 604807628
    k[GEN ** 20] = 770255983
    k[GEN ** 21] = 1249150122
    k[GEN ** 22] = 1555081692
    k[GEN ** 23] = 1996064986
    k[GEN ** 24] = 2554220882
    k[GEN ** 25] = 2821834349
    k[GEN ** 26] = 2952996808
    k[GEN ** 27] = 3210313671
    k[GEN ** 28] = 3336571891
    k[GEN ** 29] = 3584528711
    k[GEN ** 30] = 113926993
    k[GEN ** 31] = 338241895
    k[GEN ** 32] = 666307205
    k[GEN ** 33] = 773529912
    k[GEN ** 34] = 1294757372
    k[GEN ** 35] = 1396182291
    k[GEN ** 36] = 1695183700
    k[GEN ** 37] = 1986661051
    k[GEN ** 38] = 2177026350
    k[GEN ** 39] = 2456956037
    k[GEN ** 40] = 2730485921
    k[GEN ** 41] = 2820302411
    k[GEN ** 42] = 3259730800
    k[GEN ** 43] = 3345764771
    k[GEN ** 44] = 3516065817
    k[GEN ** 45] = 3600352804
    k[GEN ** 46] = 4094571909
    k[GEN ** 47] = 275423344
    k[GEN ** 48] = 430227734
    k[GEN ** 49] = 506948616
    k[GEN ** 50] = 659060556
    k[GEN ** 51] = 883997877
    k[GEN ** 52] = 958139571
    k[GEN ** 53] = 1322822218
    k[GEN ** 54] = 1537002063
    k[GEN ** 55] = 1747873779
    k[GEN ** 56] = 1955562222
    k[GEN ** 57] = 2024104815
    k[GEN ** 58] = 2227730452
    k[GEN ** 59] = 2361852424
    k[GEN ** 60] = 2428436474
    k[GEN ** 61] = 2756734187
    k[GEN ** 62] = 3204031479
    k[GEN ** 63] = 3329325298
    return k


@inline
def sha_add32(a, b):
    return alu_and(alu_add(a, b), SHA256_MASK32)


@inline
def sha_rotr(x, n: Const):
    return alu_shr(x, n) + alu_shl(alu_and(x, const((2 ** n) - 1)), const(32 - n))


@inline
def sha_ch(x, y, z):
    return alu_and(x, y) + alu_and(x + SHA256_MASK32, z)


@inline
def sha_maj(x, y, z):
    return alu_and(x, y) + alu_and(x, z) + alu_and(y, z)


@inline
def sha_bsig0(x):
    return sha_rotr(x, 2) + sha_rotr(x, 13) + sha_rotr(x, 22)


@inline
def sha_bsig1(x):
    return sha_rotr(x, 6) + sha_rotr(x, 11) + sha_rotr(x, 25)


@inline
def sha_ssig0(x):
    return sha_rotr(x, 7) + sha_rotr(x, 18) + alu_shr(x, 3)


@inline
def sha_ssig1(x):
    return sha_rotr(x, 17) + sha_rotr(x, 19) + alu_shr(x, 10)


def sha256_expand_step(wp, rem):
    s0 = sha_ssig0(wp[GEN])
    s1 = sha_ssig1(wp[GEN ** 14])
    wp[GEN ** 16] = sha_add32(sha_add32(wp[1], s0), sha_add32(wp[GEN ** 9], s1))
    rem_n = alu_add(rem, 18446744073709551615)
    if rem_n == 0:
        return
    sha256_expand_step(wp * GEN, rem_n)
    return


def sha256_round_step(kp, wp, a, b, c, d, e, f, g, h, rem):
    t1 = sha_add32(sha_add32(h, sha_bsig1(e)), sha_add32(sha_ch(e, f, g), sha_add32(kp[1], wp[1])))
    t2 = sha_add32(sha_bsig0(a), sha_maj(a, b, c))
    na = sha_add32(t1, t2)
    ne = sha_add32(d, t1)
    rem_n = alu_add(rem, 18446744073709551615)
    if rem_n == 0:
        return na, a, b, c, ne, e, f, g
    r0, r1, r2, r3, r4, r5, r6, r7 = sha256_round_step(kp * GEN, wp * GEN, na, a, b, c, ne, e, f, g, rem_n)
    return r0, r1, r2, r3, r4, r5, r6, r7


def sha256_compress(k_tab, h_in, blk_words, h_out):
    # Copy 16-word input block into 64-word schedule buffer and expand to 64 words.
    w = HeapBuf(64)
    for ig in mul_range(1, GEN ** 16):
        w[ig] = blk_words[ig]
    sha256_expand_step(w, 48)
    a0 = h_in[GEN ** 0]
    b0 = h_in[GEN ** 1]
    c0 = h_in[GEN ** 2]
    d0 = h_in[GEN ** 3]
    e0 = h_in[GEN ** 4]
    f0 = h_in[GEN ** 5]
    g0 = h_in[GEN ** 6]
    h0 = h_in[GEN ** 7]
    a, b, c, d, e, f, g, h = sha256_round_step(k_tab, w, a0, b0, c0, d0, e0, f0, g0, h0, 64)
    h_out[GEN ** 0] = sha_add32(a0, a)
    h_out[GEN ** 1] = sha_add32(b0, b)
    h_out[GEN ** 2] = sha_add32(c0, c)
    h_out[GEN ** 3] = sha_add32(d0, d)
    h_out[GEN ** 4] = sha_add32(e0, e)
    h_out[GEN ** 5] = sha_add32(f0, f)
    h_out[GEN ** 6] = sha_add32(g0, g)
    h_out[GEN ** 7] = sha_add32(h0, h)
    return


def sha256_init_state(h_buf):
    h_buf[GEN ** 0] = SHA256_H0
    h_buf[GEN ** 1] = SHA256_H1
    h_buf[GEN ** 2] = SHA256_H2
    h_buf[GEN ** 3] = SHA256_H3
    h_buf[GEN ** 4] = SHA256_H4
    h_buf[GEN ** 5] = SHA256_H5
    h_buf[GEN ** 6] = SHA256_H6
    h_buf[GEN ** 7] = SHA256_H7
    return


def sha256_pack_block_words(padded_bytes, words_out):
    # Pack 64 bytes (big-endian) from padded_bytes into 16 32-bit words in words_out.
    for i in unroll(0, 16):
        b0 = padded_bytes[GEN ** const(4 * i)]
        b1 = padded_bytes[GEN ** const(4 * i + 1)]
        b2 = padded_bytes[GEN ** const(4 * i + 2)]
        b3 = padded_bytes[GEN ** const(4 * i + 3)]
        words_out[GEN ** i] = alu_shl(b0, 24) + alu_shl(b1, 16) + alu_shl(b2, 8) + b3
    return


def sha256_pad_copy(src, padded, idx, msg_len, total_len):
    # Copy src[idx] if idx < msg_len, 0x80 if idx == msg_len, else 0.
    # All callers pass msg_len <= 119 (total_len = 64 or 128).
    _, br = u64_sub_b(idx, msg_len, 0)
    if br == 1:
        b = src[1]
        assert alu_and(b, 255) == b
        padded[1] = b
    else:
        if idx == msg_len:
            padded[1] = 128
        else:
            padded[1] = 0
    nxt = alu_add(idx, 1)
    if nxt == total_len:
        return
    sha256_pad_copy(src * GEN, padded * GEN, nxt, msg_len, total_len)
    return


def sha256_hash_bytes_le119(k_tab, msg_bytes, msg_len, out_words):
    # Full FIPS 180-4 SHA-256 over msg_bytes[0..msg_len] for any 0 <= msg_len <= 119.
    # Writes 8 big-endian 32-bit words into out_words[GEN**0 .. GEN**7].
    # Check msg_len <= 119 (i.e. msg_len < 120).
    _, ok120 = u64_sub_b(msg_len, 120, 0)
    assert ok120 == 1
    _, is_one_blk = u64_sub_b(msg_len, 56, 0)
    padded = HeapBuf(128)
    bit_len = alu_shl(msg_len, 3)
    h0 = HeapBuf(8)
    h1 = HeapBuf(8)
    bw0 = HeapBuf(16)
    bw1 = HeapBuf(16)
    sha256_init_state(h0)
    if is_one_blk == 1:
        sha256_pad_copy(msg_bytes, padded, 0, msg_len, 56)
        # 64-bit big-endian bit length at bytes 56..64 (msg_len <= 55 => bit_len <= 440 < 2^16).
        for j in unroll(56, 62):
            padded[GEN ** j] = 0
        padded[GEN ** 62] = alu_and(alu_shr(bit_len, 8), 255)
        padded[GEN ** 63] = alu_and(bit_len, 255)
        sha256_pack_block_words(padded, bw0)
        sha256_compress(k_tab, h0, bw0, out_words)
    else:
        sha256_pad_copy(msg_bytes, padded, 0, msg_len, 120)
        # 64-bit big-endian bit length at bytes 120..128 (msg_len <= 119 => bit_len <= 952 < 2^16).
        for j in unroll(120, 126):
            padded[GEN ** j] = 0
        padded[GEN ** 126] = alu_and(alu_shr(bit_len, 8), 255)
        padded[GEN ** 127] = alu_and(bit_len, 255)
        sha256_pack_block_words(padded, bw0)
        sha256_compress(k_tab, h0, bw0, h1)
        sha256_pack_block_words(padded * (GEN ** 64), bw1)
        sha256_compress(k_tab, h1, bw1, out_words)
    return


def sha256_words_to_bytes(words, out_bytes):
    # Unpack 8 32-bit big-endian words into 32 bytes in out_bytes[GEN**0 .. GEN**31].
    for i in unroll(0, 8):
        w = words[GEN ** i]
        out_bytes[GEN ** const(4 * i)] = alu_and(alu_shr(w, 24), 255)
        out_bytes[GEN ** const(4 * i + 1)] = alu_and(alu_shr(w, 16), 255)
        out_bytes[GEN ** const(4 * i + 2)] = alu_and(alu_shr(w, 8), 255)
        out_bytes[GEN ** const(4 * i + 3)] = alu_and(w, 255)
    return


def sha256_words_to_le_cells(words):
    # Pack 32-byte digest (8 big-endian u32 words) into 2 little-endian 128-bit F128 cells
    # matching `keccak_cells` / `fr_to_cells` layout (bytes[0..16] LE in c0, [16..32] in c1).
    b = HeapBuf(32)
    sha256_words_to_bytes(words, b)
    lo0 = b[GEN ** 0] + alu_shl(b[GEN ** 1], 8) + alu_shl(b[GEN ** 2], 16) + alu_shl(b[GEN ** 3], 24) + alu_shl(b[GEN ** 4], 32) + alu_shl(b[GEN ** 5], 40) + alu_shl(b[GEN ** 6], 48) + alu_shl(b[GEN ** 7], 56)
    lo1 = b[GEN ** 8] + alu_shl(b[GEN ** 9], 8) + alu_shl(b[GEN ** 10], 16) + alu_shl(b[GEN ** 11], 24) + alu_shl(b[GEN ** 12], 32) + alu_shl(b[GEN ** 13], 40) + alu_shl(b[GEN ** 14], 48) + alu_shl(b[GEN ** 15], 56)
    hi0 = b[GEN ** 16] + alu_shl(b[GEN ** 17], 8) + alu_shl(b[GEN ** 18], 16) + alu_shl(b[GEN ** 19], 24) + alu_shl(b[GEN ** 20], 32) + alu_shl(b[GEN ** 21], 40) + alu_shl(b[GEN ** 22], 48) + alu_shl(b[GEN ** 23], 56)
    hi1 = b[GEN ** 24] + alu_shl(b[GEN ** 25], 8) + alu_shl(b[GEN ** 26], 16) + alu_shl(b[GEN ** 27], 24) + alu_shl(b[GEN ** 28], 32) + alu_shl(b[GEN ** 29], 40) + alu_shl(b[GEN ** 30], 48) + alu_shl(b[GEN ** 31], 56)
    return lo0 + 18446744073709551616 * lo1, hi0 + 18446744073709551616 * hi1
