use aztec::macros::aztec;

#[aztec]
pub contract EthSigClaim {
    use aztec::{
        macros::{functions::external, notes::note, storage::storage},
        messages::delivery::MessageDelivery,
        note::{constants::MAX_NOTES_PER_PAGE, note_viewer_options::NoteViewerOptions},
        protocol::{
            address::AztecAddress,
            hash::poseidon2_hash,
            traits::{Deserialize, Packable, Serialize},
        },
        state_vars::{Owned, PrivateSet},
    };
    use keccak256::keccak256;

    // Big-endian ASCII encoding of "aztec-pq-demo/eth-sig-claim/v1" (30 bytes, fits in BN254 Field).
    global DOMAIN_ETH_CLAIM: Field = 0x617a7465632d70712d64656d6f2f6574682d7369672d636c61696d2f7631;

    // "\x19Ethereum Signed Message:\n" (26 bytes)
    global EIP191_PREFIX: [u8; 26] = [
        0x19, 0x45, 0x74, 0x68, 0x65, 0x72, 0x65, 0x75, 0x6d, 0x20, 0x53, 0x69, 0x67,
        0x6e, 0x65, 0x64, 0x20, 0x4d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x3a, 0x0a,
    ];

    // Maximum message length accepted by claim_with_eth_sig.
    global MAX_MSG_LEN: u32 = 64;
    // 26-byte prefix + up to 2 ASCII decimal length digits + 64-byte message = 92 bytes (single Keccak-256 block).
    global MAX_EIP191_PAYLOAD_LEN: u32 = 92;

    // secp256k1 curve order n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    global SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];

    // secp256k1 half-order n/2 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
    global SECP256K1_HALF_N: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
    ];

    /// Private claim receipt stored in the caller's PrivateSet.
    /// Packed into 4 BN254 Fields (well within PRIVATE_LOG_CIPHERTEXT_LEN).
    #[derive(Deserialize, Eq, Packable, Serialize)]
    #[note]
    pub struct ClaimNote {
        pub eth_address: Field,
        pub msg_hash_lo: Field,
        pub msg_hash_hi: Field,
        pub nonce: Field,
    }

    #[storage]
    struct Storage<Context> {
        claims: Owned<PrivateSet<ClaimNote, Context>, Context>,
    }

    #[contract_library_method]
    fn is_non_zero_32(x: [u8; 32]) -> bool {
        let mut non_zero = false;
        for i in 0..32 {
            if x[i] != 0 {
                non_zero = true;
            }
        }
        non_zero
    }

    /// Returns true iff big-endian a < b.
    #[contract_library_method]
    fn lt_be_32(a: [u8; 32], b: [u8; 32]) -> bool {
        let mut decided = false;
        let mut less = false;
        for i in 0..32 {
            if !decided {
                if a[i] < b[i] {
                    less = true;
                    decided = true;
                } else if a[i] > b[i] {
                    decided = true;
                }
            }
        }
        less
    }

    /// Returns true iff big-endian a <= b.
    #[contract_library_method]
    fn le_be_32(a: [u8; 32], b: [u8; 32]) -> bool {
        !lt_be_32(b, a)
    }

    #[contract_library_method]
    fn bytes20_to_field_be(bytes: [u8; 20]) -> Field {
        let mut acc: Field = 0;
        for i in 0..20 {
            acc = acc * 256 + (bytes[i] as Field);
        }
        acc
    }

    /// Splits a 32-byte big-endian hash into (lo_16_bytes_field, hi_16_bytes_field).
    #[contract_library_method]
    fn split_bytes32_be(bytes: [u8; 32]) -> (Field, Field) {
        let mut hi: Field = 0;
        let mut lo: Field = 0;
        for i in 0..16 {
            hi = hi * 256 + (bytes[i] as Field);
            lo = lo * 256 + (bytes[i + 16] as Field);
        }
        (lo, hi)
    }

    /// Computes EIP-191 personal_sign digest:
    /// keccak256("\x19Ethereum Signed Message:\n" || ascii_decimal(msg_len) || message[0..msg_len])
    #[contract_library_method]
    fn compute_eip191_digest(message: [u8; 64], msg_len: u32) -> [u8; 32] {
        assert((msg_len > 0) & (msg_len <= MAX_MSG_LEN), "msg_len must be in 1..=64");

        let mut payload: [u8; MAX_EIP191_PAYLOAD_LEN] = [0; MAX_EIP191_PAYLOAD_LEN];
        for i in 0..26 {
            payload[i] = EIP191_PREFIX[i];
        }

        let is_two_digit = msg_len >= 10;
        let prefix_len: u32 = if is_two_digit { 28 } else { 27 };
        if is_two_digit {
            payload[26] = 0x30 + ((msg_len / 10) as u8);
            payload[27] = 0x30 + ((msg_len % 10) as u8);
        } else {
            payload[26] = 0x30 + (msg_len as u8);
        }

        for i in 0..64 {
            if i < msg_len {
                if is_two_digit {
                    payload[28 + i] = message[i];
                } else {
                    payload[27 + i] = message[i];
                }
            }
        }

        keccak256(payload, prefix_len + msg_len)
    }

    /// Recovers the 20-byte Ethereum address keccak256(pub_key_x || pub_key_y)[12..32].
    #[contract_library_method]
    fn pubkey_to_eth_address(pub_key_x: [u8; 32], pub_key_y: [u8; 32]) -> [u8; 20] {
        let mut pub_bytes: [u8; 64] = [0; 64];
        for i in 0..32 {
            pub_bytes[i] = pub_key_x[i];
            pub_bytes[32 + i] = pub_key_y[i];
        }
        let pub_hash = keccak256(pub_bytes, 64);
        let mut addr: [u8; 20] = [0; 20];
        for i in 0..20 {
            addr[i] = pub_hash[12 + i];
        }
        addr
    }

    /// Verifies an EIP-191 personal_sign secp256k1 signature (low-S enforced) and expected Ethereum address.
    /// Returns the 32-byte EIP-191 digest on success.
    #[contract_library_method]
    fn verify_eth_sig_claim(
        pub_key_x: [u8; 32],
        pub_key_y: [u8; 32],
        signature: [u8; 64],
        message: [u8; 64],
        msg_len: u32,
        expected_eth_address: [u8; 20],
    ) -> [u8; 32] {
        let digest = compute_eip191_digest(message, msg_len);

        let mut r: [u8; 32] = [0; 32];
        let mut s: [u8; 32] = [0; 32];
        for i in 0..32 {
            r[i] = signature[i];
            s[i] = signature[32 + i];
        }

        // Enforce canonical bounds: 1 <= r < n and 1 <= s <= n/2 (low-S malleability protection).
        assert(is_non_zero_32(r), "sig r must be non-zero");
        assert(lt_be_32(r, SECP256K1_N), "sig r must be < n");
        assert(is_non_zero_32(s), "sig s must be non-zero");
        assert(le_be_32(s, SECP256K1_HALF_N), "sig s must be low-S (<= n/2)");

        // Verify secp256k1 ECDSA signature over EIP-191 digest.
        let sig_valid = std::ecdsa_secp256k1::verify_signature(pub_key_x, pub_key_y, signature, digest);
        assert(sig_valid, "invalid secp256k1 signature");

        // Bind public key to expected Ethereum address.
        let recovered_addr = pubkey_to_eth_address(pub_key_x, pub_key_y);
        assert(recovered_addr == expected_eth_address, "eth address mismatch");

        digest
    }

    #[contract_library_method]
    fn compute_claim_nullifier(
        expected_eth_address: [u8; 20],
        digest: [u8; 32],
        nonce: Field,
    ) -> (Field, Field, Field, Field) {
        let eth_addr_field = bytes20_to_field_be(expected_eth_address);
        let (digest_lo, digest_hi) = split_bytes32_be(digest);
        let nullifier = poseidon2_hash([DOMAIN_ETH_CLAIM, eth_addr_field, digest_lo, digest_hi, nonce]);
        (nullifier, eth_addr_field, digest_lo, digest_hi)
    }

    /// Claims ownership of an EIP-191 personal_sign attestation in private.
    ///
    /// Delivery mode (aztec-v6 §8.10):
    /// Because the recipient is always `self.msg_sender()` (self-send), we explicitly pin
    /// `MessageDelivery::onchain_unconstrained().via_address_derived_secret()`. This never
    /// consults HandshakeRegistry, avoids the recipient-revealing `non_interactive_handshake`
    /// that v6.1.0 triggers by default on constrained self-sends, emits no handshake trace,
    /// and is automatically discovered by the caller's own PXE without `registerSender`.
    #[external("private")]
    fn claim_with_eth_sig(
        pub_key_x: [u8; 32],
        pub_key_y: [u8; 32],
        signature: [u8; 64],
        message: [u8; 64],
        msg_len: u32,
        expected_eth_address: [u8; 20],
        nonce: Field,
    ) {
        let caller = self.msg_sender();
        let digest = verify_eth_sig_claim(
            pub_key_x,
            pub_key_y,
            signature,
            message,
            msg_len,
            expected_eth_address,
        );

        let (nullifier, eth_addr_field, digest_lo, digest_hi) =
            compute_claim_nullifier(expected_eth_address, digest, nonce);
        // Domain-separated by DOMAIN_ETH_CLAIM; not tied to a note hash (uniqueness nullifier).
        self.context.push_nullifier_unsafe(nullifier);

        let note = ClaimNote {
            eth_address: eth_addr_field,
            msg_hash_lo: digest_lo,
            msg_hash_hi: digest_hi,
            nonce,
        };
        self.storage.claims.at(caller).insert(note).deliver(
            MessageDelivery::onchain_unconstrained().via_address_derived_secret(),
        );
    }

    /// Returns the number of active ClaimNotes owned by `owner` in this PXE's view.
    #[external("utility")]
    unconstrained fn get_claim_count(owner: AztecAddress) -> u32 {
        let mut count: u32 = 0;
        let mut offset: u32 = 0;
        loop {
            let options = NoteViewerOptions::new().set_offset(offset);
            let notes = self.storage.claims.at(owner).view_notes(options);
            let len = notes.len();
            count += len;
            if len < MAX_NOTES_PER_PAGE {
                break;
            }
            offset += len;
        }
        count
    }

    // -------------------------------------------------------------------------
    // Pure Noir unit tests against fixtures/crypto-vectors/vectors.json
    // -------------------------------------------------------------------------
    mod tests {
        use super::{
            compute_claim_nullifier, compute_eip191_digest, pubkey_to_eth_address,
            verify_eth_sig_claim,
        };

        fn vector_pub_x() -> [u8; 32] {
            [
                0x0e, 0xeb, 0x2a, 0x1b, 0xc4, 0x44, 0xdd, 0xa4, 0x3c, 0xe5, 0x7a, 0x8c, 0x4c, 0x4e,
                0xce, 0x78, 0x93, 0xd3, 0xf3, 0x37, 0x9b, 0xd4, 0xb2, 0x6a, 0x9c, 0x01, 0x18, 0xe8,
                0x1e, 0x42, 0x58, 0x1f,
            ]
        }

        fn vector_pub_y() -> [u8; 32] {
            [
                0x26, 0xad, 0x55, 0x0e, 0x98, 0x14, 0x56, 0xbb, 0xea, 0xe5, 0xc2, 0x14, 0xc7, 0x0e,
                0x99, 0xf8, 0x64, 0x07, 0xa7, 0x57, 0x31, 0xef, 0x03, 0xdf, 0x1e, 0xbc, 0xd2, 0x68,
                0x9a, 0xd9, 0x3b, 0xcc,
            ]
        }

        fn vector_eth_address() -> [u8; 20] {
            [
                0x98, 0x7e, 0x50, 0x72, 0x19, 0x4a, 0xbc, 0x99, 0xb7, 0x54, 0xce, 0x5d, 0x62, 0xcb,
                0x13, 0x37, 0xbc, 0x76, 0xbc, 0x93,
            ]
        }

        fn vector_message_padded() -> [u8; 64] {
            // "Authorize Aztec claim #1" (24 bytes) zero-padded to 64.
            let mut msg: [u8; 64] = [0; 64];
            let raw: [u8; 24] = [
                0x41, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x7a, 0x65, 0x20, 0x41, 0x7a, 0x74, 0x65,
                0x63, 0x20, 0x63, 0x6c, 0x61, 0x69, 0x6d, 0x20, 0x23, 0x31,
            ];
            for i in 0..24 {
                msg[i] = raw[i];
            }
            msg
        }

        fn vector_digest() -> [u8; 32] {
            [
                0x68, 0x13, 0x8f, 0x51, 0x5a, 0x5c, 0xbb, 0x75, 0xc4, 0x06, 0xb2, 0x32, 0xcb, 0xdb,
                0xa5, 0x49, 0x77, 0x3c, 0xa5, 0xb1, 0x92, 0xf4, 0x8e, 0xad, 0x4c, 0x27, 0x00, 0xd6,
                0x7b, 0x7a, 0xe1, 0x26,
            ]
        }

        fn vector_sig_rs() -> [u8; 64] {
            [
                0xd7, 0xed, 0x08, 0x45, 0x9d, 0x59, 0xa6, 0x40, 0x34, 0xde, 0xaf, 0x44, 0x4b, 0xb6,
                0x71, 0x9a, 0xcf, 0x06, 0xf2, 0xb8, 0x61, 0x20, 0xee, 0x91, 0x79, 0x89, 0x6a, 0x79,
                0x53, 0x0f, 0x0d, 0x79, 0x64, 0x5d, 0xa1, 0xc1, 0x7c, 0x89, 0xf4, 0xe7, 0xc4, 0x33,
                0xed, 0x70, 0xc1, 0x1b, 0x46, 0x2f, 0x20, 0xdf, 0x15, 0x08, 0xe6, 0x0c, 0xb7, 0x72,
                0xd1, 0x92, 0xa6, 0x93, 0xb7, 0x00, 0x0d, 0xbe,
            ]
        }

        #[test]
        fn test_eip191_digest_matches_vector() {
            let digest = compute_eip191_digest(vector_message_padded(), 24);
            assert_eq(digest, vector_digest());
        }

        #[test]
        fn test_eip191_single_digit_length() {
            // "hello" (len 5) -> keccak256("\x19Ethereum Signed Message:\n5hello")
            let mut msg: [u8; 64] = [0; 64];
            msg[0] = 0x68; // h
            msg[1] = 0x65; // e
            msg[2] = 0x6c; // l
            msg[3] = 0x6c; // l
            msg[4] = 0x6f; // o
            let digest = compute_eip191_digest(msg, 5);
            // Reference digest checked independently via keccak256("\x19Ethereum Signed Message:\n5hello").
            let expected: [u8; 32] = [
                0x50, 0xb2, 0xc4, 0x3f, 0xd3, 0x91, 0x06, 0xba, 0xfb, 0xba, 0x0d, 0xa3, 0x4f, 0xc4,
                0x30, 0xe1, 0xf9, 0x1e, 0x3c, 0x96, 0xea, 0x2a, 0xce, 0xe2, 0xbc, 0x34, 0x11, 0x9f,
                0x92, 0xb3, 0x77, 0x50,
            ];
            assert_eq(digest, expected);
        }

        #[test]
        fn test_pubkey_to_eth_address_matches_vector() {
            let addr = pubkey_to_eth_address(vector_pub_x(), vector_pub_y());
            assert_eq(addr, vector_eth_address());
        }

        #[test]
        fn test_valid_eth_sig_claim_vector() {
            let digest = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                vector_sig_rs(),
                vector_message_padded(),
                24,
                vector_eth_address(),
            );
            assert_eq(digest, vector_digest());

            let (n1, _, _, _) = compute_claim_nullifier(vector_eth_address(), digest, 1);
            let (n2, _, _, _) = compute_claim_nullifier(vector_eth_address(), digest, 2);
            assert(n1 != n2);
        }

        #[test(should_fail)]
        fn test_reject_bad_r() {
            let mut sig = vector_sig_rs();
            sig[31] = 0x78; // flipped last byte of r per vectors.json negatives.bad_r_sig_hex
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                sig,
                vector_message_padded(),
                24,
                vector_eth_address(),
            );
        }

        #[test(should_fail)]
        fn test_reject_bad_s() {
            let mut sig = vector_sig_rs();
            sig[63] = 0xbf; // flipped last byte of s per vectors.json negatives.bad_s_sig_hex
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                sig,
                vector_message_padded(),
                24,
                vector_eth_address(),
            );
        }

        #[test(should_fail)]
        fn test_reject_high_s() {
            // high_s_sig_hex from vectors.json (n - s, valid ECDSA but malleable high-S)
            let high_s_sig: [u8; 64] = [
                0xd7, 0xed, 0x08, 0x45, 0x9d, 0x59, 0xa6, 0x40, 0x34, 0xde, 0xaf, 0x44, 0x4b, 0xb6,
                0x71, 0x9a, 0xcf, 0x06, 0xf2, 0xb8, 0x61, 0x20, 0xee, 0x91, 0x79, 0x89, 0x6a, 0x79,
                0x53, 0x0f, 0x0d, 0x79, 0x9b, 0xa2, 0x5e, 0x3e, 0x83, 0x76, 0x0b, 0x18, 0x3b, 0xcc,
                0x12, 0x8f, 0x3e, 0xe4, 0xb9, 0xcf, 0x99, 0xcf, 0xc7, 0xdd, 0xc9, 0x3b, 0xe8, 0xc8,
                0xee, 0x3f, 0xb7, 0xf9, 0x19, 0x36, 0x33, 0x83,
            ];
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                high_s_sig,
                vector_message_padded(),
                24,
                vector_eth_address(),
            );
        }

        #[test(should_fail)]
        fn test_reject_wrong_eth_address() {
            let mut wrong_addr = vector_eth_address();
            wrong_addr[19] = 0x92; // per vectors.json negatives.wrong_eth_address_hex
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                vector_sig_rs(),
                vector_message_padded(),
                24,
                wrong_addr,
            );
        }

        #[test(should_fail)]
        fn test_reject_off_curve_pubkey() {
            let mut bad_y = vector_pub_y();
            bad_y[31] = 0xcd; // per vectors.json negatives.off_curve_pub_y_hex
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                bad_y,
                vector_sig_rs(),
                vector_message_padded(),
                24,
                vector_eth_address(),
            );
        }

        #[test(should_fail)]
        fn test_reject_tampered_message() {
            let mut tampered = vector_message_padded();
            tampered[23] = 0x32; // "Authorize Aztec claim #2"
            let _ = verify_eth_sig_claim(
                vector_pub_x(),
                vector_pub_y(),
                vector_sig_rs(),
                tampered,
                24,
                vector_eth_address(),
            );
        }

        #[test(should_fail)]
        fn test_reject_zero_msg_len() {
            let _ = compute_eip191_digest(vector_message_padded(), 0);
        }

        #[test(should_fail)]
        fn test_reject_oversized_msg_len() {
            let _ = compute_eip191_digest(vector_message_padded(), 65);
        }
    }
}
