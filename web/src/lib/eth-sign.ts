import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import type { EthSigParams } from '../types';

export const DEFAULT_ETH_PRIVATE_KEY_HEX =
  '0x930942a1375dd2f031e5530f1f8f9823b9f1f833ea315e075d9f0c04cff48caf';
export const DEFAULT_ETH_MESSAGE = 'Authorize Aztec claim #1';
export const DEFAULT_ETH_NONCE = 1;

function bytesToHex(bytes: Uint8Array): string {
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string, expectedLen?: number): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex string length: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  if (expectedLen !== undefined && out.length !== expectedLen) {
    throw new Error(`Expected ${expectedLen} bytes, got ${out.length}`);
  }
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

/**
 * Generates a fresh CSPRNG secp256k1 private key (browser `crypto.getRandomValues`).
 */
export function generateRandomEthKey(): string {
  const sk = secp256k1.utils.randomPrivateKey();
  return bytesToHex(sk);
}

/**
 * Computes deterministic RFC-6979 low-S EIP-191 `personal_sign` signature matching
 * `fixtures/crypto-vectors/vectors.json` byte-for-byte on the default key & message.
 */
export function signEip191(message: string, privateKeyHex: string, nonce: number): EthSigParams {
  const skBytes = hexToBytes(privateKeyHex, 32);
  const msgBytes = new TextEncoder().encode(message);
  if (msgBytes.length > 64) {
    throw new Error(`Message must be <= 64 UTF-8 bytes (got ${msgBytes.length}).`);
  }

  // Uncompressed pubkey: 0x04 || x(32) || y(32)
  const pubUncompressed = secp256k1.getPublicKey(skBytes, false);
  const pubXY = pubUncompressed.slice(1, 65);
  const pubX = pubXY.slice(0, 32);
  const pubY = pubXY.slice(32, 64);

  // Ethereum address = keccak256(pub_x || pub_y)[12..32]
  const addrHash = keccak_256(pubXY);
  const ethAddr = addrHash.slice(12, 32);

  // EIP-191 digest = keccak256("\x19Ethereum Signed Message:\n" || decimal(len) || msg)
  const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${msgBytes.length}`);
  const payload = concatBytes(prefix, msgBytes);
  const digest = keccak_256(payload);

  // Low-S canonical RFC-6979 signature
  const sig = secp256k1.sign(digest, skBytes, { lowS: true });
  const compact = sig.toCompactRawBytes(); // 64 bytes: r(32) || s(32)
  const sigR = compact.slice(0, 32);
  const sigS = compact.slice(32, 64);

  return {
    message,
    nonce,
    privateKeyHex: bytesToHex(skBytes),
    pubXHex: bytesToHex(pubX),
    pubYHex: bytesToHex(pubY),
    ethAddressHex: bytesToHex(ethAddr),
    eip191DigestHex: bytesToHex(digest),
    sigRsHex: bytesToHex(compact),
    sigRHex: bytesToHex(sigR),
    sigSHex: bytesToHex(sigS),
  };
}
