#!/usr/bin/env python3
"""Generate deterministic, self-verified cryptographic test fixtures shared by v6 and PQ.

Produces fixtures/crypto-vectors/vectors.json covering:
  1. Private Token Transfer (Alice/Bob seeds, initial balance 1000, default amount 250)
  2. Ethereum EIP-191 personal_sign + secp256k1 low-S ECDSA + negative vectors
  3. ICAO-9303 TD3 Passport (DG1 MRZ -> SHA-256 -> DER LDS eContent -> SHA-256 ->
     DER CMS SignedAttributes -> SHA-256 -> RSA-2048 PKCS#1 v1.5 (e=65537) ->
     depth-16 Keccak-256 CSCA Merkle tree) + negative vectors
"""
import hashlib
import json
import os
import random
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


# --- Pure-Python Ethereum Keccak-256 (original Keccak padding 0x01, NOT SHA3 0x06) ---
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
MASK64 = (1 << 64) - 1


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def _keccak_f1600(s):
    for rc in RC:
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        s = [s[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(s[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                s[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
        s[0] ^= rc
    return s


def keccak256(data: bytes) -> bytes:
    rate = 136
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] ^= 0x80
    s = [0] * 25
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(buf[off + 8 * i: off + 8 * i + 8], "little")
        s = _keccak_f1600(s)
    out = b"".join(s[i].to_bytes(8, "little") for i in range(4))
    return out


def self_check_keccak():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# --- Minimal ASN.1 DER helpers for ICAO-9303 LDS & CMS ---
def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_len(len(content)) + content


def der_oid(oid_bytes: bytes) -> bytes:
    return der_tlv(0x06, oid_bytes)


# OIDs (DER value bytes)
OID_SHA256 = bytes.fromhex("608648016503040201")          # 2.16.840.1.101.3.4.2.1
OID_LDS_SECURITY_OBJ = bytes.fromhex("678108010101")      # 2.23.136.1.1.1
OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")    # 1.2.840.113549.1.9.3
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")  # 1.2.840.113549.1.9.4


def build_icao_lds_econtent(dg1_hash: bytes) -> tuple[bytes, int]:
    """Build ASN.1 DER LDSSecurityObject (ICAO-9303) containing SHA-256(DG1)."""
    # LDSSecurityObject ::= SEQUENCE {
    #   version INTEGER (0),
    #   hashAlgorithm AlgorithmIdentifier (sha256, NULL),
    #   dataGroupHashValues SEQUENCE OF DataGroupHash { dataGroupNumber INTEGER (1), dataGroupHashValue OCTET STRING }
    # }
    version = der_tlv(0x02, b"\x00")
    hash_alg = der_tlv(0x30, der_oid(OID_SHA256) + der_tlv(0x05, b""))
    dg1_entry = der_tlv(0x30, der_tlv(0x02, b"\x01") + der_tlv(0x04, dg1_hash))
    dg_list = der_tlv(0x30, dg1_entry)
    econtent = der_tlv(0x30, version + hash_alg + dg_list)
    idx = econtent.find(dg1_hash)
    assert idx >= 0 and econtent[idx: idx + 32] == dg1_hash
    return econtent, idx


def build_cms_signed_attrs(econtent_hash: bytes) -> tuple[bytes, int]:
    """Build ASN.1 DER CMS SignedAttributes SET (tag 0x31) containing SHA-256(eContent)."""
    ct_attr = der_tlv(0x30, der_oid(OID_CONTENT_TYPE) + der_tlv(0x31, der_oid(OID_LDS_SECURITY_OBJ)))
    md_attr = der_tlv(0x30, der_oid(OID_MESSAGE_DIGEST) + der_tlv(0x31, der_tlv(0x04, econtent_hash)))
    signed_attrs = der_tlv(0x31, ct_attr + md_attr)
    idx = signed_attrs.find(econtent_hash)
    assert idx >= 0 and signed_attrs[idx: idx + 32] == econtent_hash
    return signed_attrs, idx


def make_td3_mrz(nationality: str, surname: str, given: str, doc_no: str, dob: str, sex: str, exp: str) -> bytes:
    """Build a valid 93-byte ICAO-9303 TD3 MRZ (wrapped in DG1 header 61 5B 5F 1F 58 = 93 bytes).
    Wait: raw TD3 MRZ text itself is 88 bytes (2 lines x 44 chars); DG1 TLV is 93 bytes (61 5B 5F 1F 58 + 88 bytes)."""
    assert len(dob) == 6 and len(exp) == 6 and len(nationality) == 3

    def check_digit(s: str) -> str:
        weights = [7, 3, 1]
        total = 0
        for i, ch in enumerate(s):
            if "0" <= ch <= "9":
                v = ord(ch) - ord("0")
            elif "A" <= ch <= "Z":
                v = ord(ch) - ord("A") + 10
            elif ch == "<":
                v = 0
            else:
                raise ValueError(f"bad mrz char: {ch}")
            total += v * weights[i % 3]
        return str(total % 10)

    names = f"{surname}<<{given}".ljust(39, "<")[:39]
    line1 = f"P<{nationality}{names}"
    assert len(line1) == 44

    doc_padded = doc_no.ljust(9, "<")[:9]
    doc_cd = check_digit(doc_padded)
    dob_cd = check_digit(dob)
    exp_cd = check_digit(exp)
    opt = "".ljust(14, "<")
    opt_cd = check_digit(opt)
    composite_cd = check_digit(doc_padded + doc_cd + dob + dob_cd + exp + exp_cd + opt + opt_cd)
    line2 = f"{doc_padded}{doc_cd}{nationality}{dob}{dob_cd}{sex}{exp}{exp_cd}{opt}{opt_cd}{composite_cd}"
    assert len(line2) == 44

    mrz88 = (line1 + line2).encode("ascii")
    # DG1 TLV header for ICAO-9303 TD3: tag 0x61 len 0x5B, tag 0x5F1F len 0x58, followed by 88-byte MRZ = 93 bytes total
    dg1 = bytes.fromhex("615b5f1f58") + mrz88
    assert len(dg1) == 93
    return dg1


def build_keccak_merkle_tree(leaves: list[bytes], depth: int):
    size = 1 << depth
    assert len(leaves) <= size
    padded = list(leaves) + [bytes(32)] * (size - len(leaves))
    # For memory efficiency on depth 16, build bottom-up directly (65536 leaves is tiny).
    levels = [padded]
    cur = padded
    for _ in range(depth):
        nxt = [keccak256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)]
        levels.append(nxt)
        cur = nxt
    root = cur[0]
    return root, levels


def merkle_proof(levels, index: int) -> list[bytes]:
    siblings = []
    idx = index
    for lvl in levels[:-1]:
        siblings.append(lvl[idx ^ 1])
        idx >>= 1
    return siblings


def verify_merkle_proof(leaf: bytes, index: int, siblings: list[bytes], root: bytes) -> bool:
    cur = leaf
    idx = index
    for sib in siblings:
        if idx & 1 == 0:
            cur = keccak256(cur + sib)
        else:
            cur = keccak256(sib + cur)
        idx >>= 1
    return cur == root


def generate_token_vector():
    return {
        "alice_secret_hex": "0x" + hashlib.sha256(b"aztec-pq-demo/alice/v1").hexdigest(),
        "bob_secret_hex": "0x" + hashlib.sha256(b"aztec-pq-demo/bob/v1").hexdigest(),
        "initial_balance": 1000,
        "default_transfer_amount": 250,
        "expected_change_amount": 750,
        "token_name": "DemoToken",
        "token_symbol": "DMT",
        "token_decimals": 18,
    }


def generate_eth_sig_vector():
    SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    SECP256K1_HALF_N = SECP256K1_N >> 1
    SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

    sk_int = int.from_bytes(hashlib.sha256(b"aztec-pq-demo/eth-signer/v1").digest(), "big") % (SECP256K1_N - 1) + 1
    priv = ec.derive_private_key(sk_int, ec.SECP256K1())
    pub = priv.public_key().public_numbers()
    pub_x = pub.x.to_bytes(32, "big")
    pub_y = pub.y.to_bytes(32, "big")

    # Verify point is on secp256k1: y^2 = x^3 + 7 mod p
    assert (pub.y * pub.y - (pub.x ** 3 + 7)) % SECP256K1_P == 0

    eth_address = keccak256(pub_x + pub_y)[12:32]

    message = b"Authorize Aztec claim #1"
    eip191_prefix = f"\x19Ethereum Signed Message:\n{len(message)}".encode("ascii")
    eip191_payload = eip191_prefix + message
    digest = keccak256(eip191_payload)

    # Deterministic nonce via RFC6979-like SHA-256 loop for reproducible signature
    # Wait: verify with cryptography Prehashed(SHA256) requires passing exact 32-byte digest!
    # ECDSA signing over the raw 32-byte digest:
    # We implement RFC-style deterministic k signing directly so r, s are reproducible across runs.
    def sign_raw_digest_deterministic(priv_int: int, z_bytes: bytes) -> tuple[int, int, int]:
        z = int.from_bytes(z_bytes, "big") % SECP256K1_N
        Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
        Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

        def pt_add(P, Q):
            if P is None:
                return Q
            if Q is None:
                return P
            x1, y1 = P
            x2, y2 = Q
            if x1 == x2:
                if (y1 + y2) % SECP256K1_P == 0:
                    return None
                lam = (3 * x1 * x1) * pow(2 * y1, -1, SECP256K1_P) % SECP256K1_P
            else:
                lam = (y2 - y1) * pow(x2 - x1, -1, SECP256K1_P) % SECP256K1_P
            x3 = (lam * lam - x1 - x2) % SECP256K1_P
            y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
            return (x3, y3)

        def pt_mul(k, P):
            R = None
            A = P
            while k > 0:
                if k & 1:
                    R = pt_add(R, A)
                A = pt_add(A, A)
                k >>= 1
            return R

        ctr = 0
        while True:
            k = int.from_bytes(
                hashlib.sha256(priv_int.to_bytes(32, "big") + z_bytes + ctr.to_bytes(4, "big")).digest(),
                "big",
            ) % (SECP256K1_N - 1) + 1
            R = pt_mul(k, (Gx, Gy))
            assert R is not None
            r = R[0] % SECP256K1_N
            if r == 0:
                ctr += 1
                continue
            s = pow(k, -1, SECP256K1_N) * (z + r * priv_int) % SECP256K1_N
            if s == 0:
                ctr += 1
                continue
            v = R[1] & 1
            if s > SECP256K1_HALF_N:
                s = SECP256K1_N - s
                v ^= 1
            return r, s, v

    r, s, v = sign_raw_digest_deterministic(sk_int, digest)
    assert 1 <= r < SECP256K1_N
    assert 1 <= s <= SECP256K1_HALF_N

    # Cross-verify using OpenSSL/cryptography library!
    der_sig = utils.encode_dss_signature(r, s)
    priv.public_key().verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    sig_rs = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    nonce = 1

    # Negative vectors
    bad_r = ((r ^ 1) % (SECP256K1_N - 1) or 1).to_bytes(32, "big") + s.to_bytes(32, "big")
    bad_s = r.to_bytes(32, "big") + ((s ^ 1) % SECP256K1_HALF_N or 1).to_bytes(32, "big")
    high_s = r.to_bytes(32, "big") + (SECP256K1_N - s).to_bytes(32, "big")
    wrong_addr = bytearray(eth_address)
    wrong_addr[-1] ^= 1
    off_curve_y = ((pub.y + 1) % SECP256K1_P).to_bytes(32, "big")
    assert (int.from_bytes(off_curve_y, "big") ** 2 - (pub.x ** 3 + 7)) % SECP256K1_P != 0

    return {
        "private_key_hex": "0x" + sk_int.to_bytes(32, "big").hex(),
        "pub_x_hex": "0x" + pub_x.hex(),
        "pub_y_hex": "0x" + pub_y.hex(),
        "eth_address_hex": "0x" + eth_address.hex(),
        "message": message.decode("ascii"),
        "message_hex": "0x" + message.hex(),
        "msg_len": len(message),
        "eip191_payload_hex": "0x" + eip191_payload.hex(),
        "eip191_digest_hex": "0x" + digest.hex(),
        "sig_r_hex": "0x" + r.to_bytes(32, "big").hex(),
        "sig_s_hex": "0x" + s.to_bytes(32, "big").hex(),
        "sig_rs_hex": "0x" + sig_rs.hex(),
        "recovery_id": v,
        "nonce": nonce,
        "domain_tag": "aztec-pq-demo/eth-sig-claim/v1",
        "negatives": {
            "bad_r_sig_hex": "0x" + bad_r.hex(),
            "bad_s_sig_hex": "0x" + bad_s.hex(),
            "high_s_sig_hex": "0x" + high_s.hex(),
            "wrong_eth_address_hex": "0x" + bytes(wrong_addr).hex(),
            "off_curve_pub_y_hex": "0x" + off_curve_y.hex(),
            "tampered_message": "Authorize Aztec claim #2",
        },
    }


def _det_rsa2048_key():
    """Generate a reproducible RSA-2048 keypair (e=65537) using Python's prime gen seeded deterministically."""
    rng = random.Random(int.from_bytes(hashlib.sha256(b"aztec-pq-demo/dsc-rsa2048/v1").digest(), "big"))

    def is_probable_prime(n: int, k: int = 32) -> bool:
        if n < 2:
            return False
        for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
            if n == sp:
                return True
            if n % sp == 0:
                return False
        d = n - 1
        r = 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(k):
            a = rng.randrange(2, n - 2)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits: int) -> int:
        while True:
            cand = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
            if cand % 65537 == 1:
                continue
            if is_probable_prime(cand):
                return cand

    e = 65537
    p = gen_prime(1024)
    q = gen_prime(1024)
    while q == p or (p * q).bit_length() != 2048:
        q = gen_prime(1024)
    if p < q:
        p, q = q, p
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = pow(q, -1, p)
    pub_nums = rsa.RSAPublicNumbers(e, n)
    priv_nums = rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub_nums)
    return priv_nums.private_key()


def generate_icao_passport_vector():
    priv = _det_rsa2048_key()
    pub = priv.public_key()
    pub_nums = pub.public_numbers()
    assert pub_nums.e == 65537
    assert pub_nums.n.bit_length() == 2048
    n_bytes = pub_nums.n.to_bytes(256, "big")

    def build_passport(dob: str, exp: str, nationality: str, doc_no: str):
        dg1 = make_td3_mrz(nationality, "EXAMPLE", "ALICE", doc_no, dob, "F", exp)
        dg1_hash = hashlib.sha256(dg1).digest()
        econtent, dg1_hash_off = build_icao_lds_econtent(dg1_hash)
        econtent_hash = hashlib.sha256(econtent).digest()
        signed_attrs, econtent_hash_off = build_cms_signed_attrs(econtent_hash)
        signed_attrs_hash = hashlib.sha256(signed_attrs).digest()
        sig = priv.sign(signed_attrs, padding.PKCS1v15(), hashes.SHA256())
        assert len(sig) == 256
        # Cross-verify with cryptography library
        pub.verify(sig, signed_attrs, padding.PKCS1v15(), hashes.SHA256())
        # Verify raw modular exponentiation matches exact PKCS#1 v1.5 DigestInfo block
        digest_info_prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        expected_em = b"\x00\x01" + (b"\xff" * 202) + b"\x00" + digest_info_prefix + signed_attrs_hash
        assert len(expected_em) == 256
        sig_int = int.from_bytes(sig, "big")
        recovered = pow(sig_int, 65537, pub_nums.n).to_bytes(256, "big")
        assert recovered == expected_em
        return {
            "dg1_hex": "0x" + dg1.hex(),
            "dg1_len": len(dg1),
            "mrz_ascii": dg1[5:].decode("ascii"),
            "dg1_hash_hex": "0x" + dg1_hash.hex(),
            "econtent_hex": "0x" + econtent.hex(),
            "econtent_len": len(econtent),
            "econtent_dg1_hash_offset": dg1_hash_off,
            "econtent_hash_hex": "0x" + econtent_hash.hex(),
            "signed_attrs_hex": "0x" + signed_attrs.hex(),
            "signed_attrs_len": len(signed_attrs),
            "signed_attrs_econtent_hash_offset": econtent_hash_off,
            "signed_attrs_hash_hex": "0x" + signed_attrs_hash.hex(),
            "rsa_signature_hex": "0x" + sig.hex(),
            "expected_pkcs1_em_hex": "0x" + expected_em.hex(),
        }

    # Current reference date for fixture: 2026-12-20
    valid = build_passport(dob="950615", exp="320101", nationality="GBR", doc_no="L898902C3")
    underage = build_passport(dob="150615", exp="320101", nationality="GBR", doc_no="L898902C4")
    expired = build_passport(dob="950615", exp="200101", nationality="GBR", doc_no="L898902C5")

    # Build depth-16 Keccak-256 CSCA/DSC Merkle tree
    dsc_leaf = keccak256(n_bytes)
    other_leaf_0 = keccak256(b"aztec-pq-demo/other-dsc-0")
    other_leaf_1 = keccak256(b"aztec-pq-demo/other-dsc-1")
    leaf_index = 42
    leaves = [keccak256(f"aztec-pq-demo/dsc-slot-{i}".encode("ascii")) for i in range(64)]
    leaves[leaf_index] = dsc_leaf
    csca_root, levels = build_keccak_merkle_tree(leaves, depth=16)
    siblings = merkle_proof(levels, leaf_index)
    assert verify_merkle_proof(dsc_leaf, leaf_index, siblings, csca_root)

    # Negative: tampered DG1 byte, flipped RSA sig bit, bad Merkle sibling
    tampered_dg1 = bytearray(bytes.fromhex(valid["dg1_hex"][2:]))
    tampered_dg1[10] ^= 1
    tampered_sig = bytearray(bytes.fromhex(valid["rsa_signature_hex"][2:]))
    tampered_sig[-1] ^= 1
    bad_sibling = bytearray(siblings[0])
    bad_sibling[0] ^= 1
    bad_siblings = [bytes(bad_sibling)] + siblings[1:]
    assert not verify_merkle_proof(dsc_leaf, leaf_index, bad_siblings, csca_root)

    return {
        "reference_date_yyyymmdd": 20261220,
        "min_age": 18,
        "service_domain": "demo.aztec.network",
        "service_scope": "age-18-credential",
        "dsc_rsa_e": 65537,
        "dsc_rsa_n_hex": "0x" + n_bytes.hex(),
        "dsc_leaf_hex": "0x" + dsc_leaf.hex(),
        "csca_merkle_depth": 16,
        "csca_leaf_index": leaf_index,
        "csca_merkle_root_hex": "0x" + csca_root.hex(),
        "csca_merkle_siblings_hex": ["0x" + s.hex() for s in siblings],
        "valid": valid,
        "negatives": {
            "underage": underage,
            "expired": expired,
            "tampered_dg1_hex": "0x" + bytes(tampered_dg1).hex(),
            "tampered_rsa_signature_hex": "0x" + bytes(tampered_sig).hex(),
            "bad_merkle_sibling0_hex": "0x" + bytes(bad_sibling).hex(),
        },
        "domain_tag": "aztec-pq-demo/zkpassport-claim/v1",
    }


def main():
    self_check_keccak()
    out = {
        "version": 1,
        "token": generate_token_vector(),
        "eth_sig": generate_eth_sig_vector(),
        "zkpassport_icao": generate_icao_passport_vector(),
    }
    out_path = os.path.join(os.path.dirname(__file__), "vectors.json")
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"Wrote verified vectors to {out_path}")
    print(f"  eth_address:     {out['eth_sig']['eth_address_hex']}")
    print(f"  eip191_digest:   {out['eth_sig']['eip191_digest_hex']}")
    print(f"  dsc_leaf:        {out['zkpassport_icao']['dsc_leaf_hex']}")
    print(f"  csca_root:       {out['zkpassport_icao']['csca_merkle_root_hex']}")
    print(f"  valid dg1_len:   {out['zkpassport_icao']['valid']['dg1_len']}")
    print(f"  econtent_len:    {out['zkpassport_icao']['valid']['econtent_len']}")
    print(f"  signed_attrs_len:{out['zkpassport_icao']['valid']['signed_attrs_len']}")


if __name__ == "__main__":
    main()
