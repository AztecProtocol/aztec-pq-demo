#!/usr/bin/env node
/**
 * Slices local Barretenberg CRS files from ~/.bb-crs into ../web/public/crs/
 * so browser bb.js can load them from same-origin /crs/ with zero external fetches.
 *
 * Minimal size verified across all 3 v6 scenarios (largest circuit:
 * private_kernel_init_4 = 99,512 gates < 2^17 = 131,072):
 *   - bn254_g1_compressed.dat: 2^17 (131,072) compressed BN254 G1 points = 4.0 MiB
 *     (Barretenberg encoding: big-endian 32-byte x with bit 255 = y & 1; verified
 *      byte-for-byte against https://crs.aztec-cdn.foundation/g1_compressed.dat
 *      and bb.srsInitSrs decompression.)
 *   - bn254_g2.dat:            128 bytes
 *   - grumpkin_g1_v2.flat.dat: 2^15 (32,768) uncompressed Grumpkin G1 points = 2.0 MiB
 * Total download: 6.0 MiB (down from 68 MiB uncompressed).
 *
 * In the browser worker, initialize Barretenberg with `skipSrsInit: true` and call:
 *   const res = await bb.srsInitSrs({ pointsBuf: g1, numPoints: bn254Points, g2Point: g2 });
 *   await bb.srsInitGrumpkinSrs({ pointsBuf: grumpkin, numPoints: grumpkinPoints });
 */
import { createHash } from 'node:crypto';
import {
  closeSync,
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

const SOURCE_DIR = process.env.BB_CRS_DIR ?? '/mnt/user-data/zac/.bb-crs';
const OUT_DIR = resolve(__dirname, '../../web/public/crs');

// BN254_SRS_CHUNK_POINTS in bb.js is 2^17 (131,072).
const BN254_G1_UNCOMPRESSED_POINT_BYTES = 64;
const BN254_G1_COMPRESSED_POINT_BYTES = 32;
const BN254_G1_POINTS = Number(process.env.BN254_G1_POINTS ?? 2 ** 17);
const BN254_G1_UNCOMPRESSED_BYTES = BN254_G1_POINTS * BN254_G1_UNCOMPRESSED_POINT_BYTES;
const BN254_G1_COMPRESSED_BYTES = BN254_G1_POINTS * BN254_G1_COMPRESSED_POINT_BYTES;

const BN254_G2_BYTES = 128;

// GRUMPKIN_SRS_POINTS in bb.js is 2^15 (32,768).
const GRUMPKIN_POINT_BYTES = 64;
const GRUMPKIN_POINTS = Number(process.env.GRUMPKIN_POINTS ?? 2 ** 15);
const GRUMPKIN_BYTES = GRUMPKIN_POINTS * GRUMPKIN_POINT_BYTES;

function compressBn254G1Slice(srcPath, dstPath, numPoints) {
  if (!existsSync(srcPath)) {
    throw new Error(`Missing source CRS file: ${srcPath}`);
  }
  const srcSize = statSync(srcPath).size;
  const rawBytes = numPoints * BN254_G1_UNCOMPRESSED_POINT_BYTES;
  if (srcSize < rawBytes) {
    throw new Error(`Source CRS file ${srcPath} is too small: ${srcSize} < ${rawBytes} bytes`);
  }

  // Note: bn254_g1.dat is >2 GiB so read only the required prefix via openSync/readSync.
  const fd = openSync(srcPath, 'r');
  const raw = Buffer.allocUnsafe(rawBytes);
  try {
    let offset = 0;
    while (offset < rawBytes) {
      const n = readSync(fd, raw, offset, rawBytes - offset, offset);
      if (n <= 0) {
        throw new Error(`Unexpected EOF reading ${srcPath} at offset ${offset}`);
      }
      offset += n;
    }
  } finally {
    closeSync(fd);
  }

  const compressed = Buffer.allocUnsafe(numPoints * BN254_G1_COMPRESSED_POINT_BYTES);
  for (let i = 0; i < numPoints; i++) {
    const srcOff = i * BN254_G1_UNCOMPRESSED_POINT_BYTES;
    const dstOff = i * BN254_G1_COMPRESSED_POINT_BYTES;
    raw.copy(compressed, dstOff, srcOff, srcOff + 32);
    if ((raw[srcOff + 63] & 1) === 1) {
      compressed[dstOff] |= 0x80;
    }
  }

  writeFileSync(dstPath, compressed);
  const sha256 = createHash('sha256').update(compressed).digest('hex');

  return {
    sourceSize: srcSize,
    bytes: compressed.length,
    uncompressedBytes: rawBytes,
    sha256,
  };
}

async function copySliceRange(srcPath, dstPath, start, byteLength) {
  if (!existsSync(srcPath)) {
    throw new Error(`Missing source CRS file: ${srcPath}`);
  }
  const srcSize = statSync(srcPath).size;
  if (srcSize < start + byteLength) {
    throw new Error(`Source CRS file ${srcPath} is too small: ${srcSize} < ${start + byteLength} bytes`);
  }

  const hash = createHash('sha256');
  let bytesWritten = 0;

  const reader = createReadStream(srcPath, { start, end: start + byteLength - 1 });
  reader.on('data', (chunk) => {
    hash.update(chunk);
    bytesWritten += chunk.length;
  });

  await pipeline(reader, createWriteStream(dstPath));

  if (bytesWritten !== byteLength) {
    throw new Error(`Expected ${byteLength} bytes written to ${dstPath}, got ${bytesWritten}`);
  }

  return {
    sourceSize: srcSize,
    bytes: bytesWritten,
    sha256: hash.digest('hex'),
  };
}

async function main() {
  if (!Number.isInteger(BN254_G1_POINTS) || BN254_G1_POINTS <= 0 || BN254_G1_POINTS % 2 ** 17 !== 0) {
    throw new Error(`BN254_G1_POINTS must be a positive multiple of 2^17 (131072), got ${BN254_G1_POINTS}`);
  }
  if (!Number.isInteger(GRUMPKIN_POINTS) || GRUMPKIN_POINTS < 2 ** 15) {
    throw new Error(`GRUMPKIN_POINTS must be an integer >= 2^15 (32768), got ${GRUMPKIN_POINTS}`);
  }

  mkdirSync(OUT_DIR, { recursive: true });

  // Remove legacy uncompressed bn254_g1.dat and bn254_g1.part* files.
  for (const name of readdirSync(OUT_DIR)) {
    if (name === 'bn254_g1.dat' || /^bn254_g1\.part\d+$/.test(name)) {
      rmSync(join(OUT_DIR, name), { force: true });
    }
  }

  const bn254G1Src = join(SOURCE_DIR, 'bn254_g1.dat');
  const bn254G2Src = join(SOURCE_DIR, 'bn254_g2.dat');
  const grumpkinSrc = join(SOURCE_DIR, 'grumpkin_g1_v2.flat.dat');

  console.log(`Preparing minimal compressed browser CRS assets in ${OUT_DIR} ...`);

  const g1 = compressBn254G1Slice(
    bn254G1Src,
    join(OUT_DIR, 'bn254_g1_compressed.dat'),
    BN254_G1_POINTS,
  );
  const g2 = await copySliceRange(bn254G2Src, join(OUT_DIR, 'bn254_g2.dat'), 0, BN254_G2_BYTES);
  const grumpkin = await copySliceRange(
    grumpkinSrc,
    join(OUT_DIR, 'grumpkin_g1_v2.flat.dat'),
    0,
    GRUMPKIN_BYTES,
  );

  const manifest = {
    bbJsVersion: '6.1.0',
    sourceDir: SOURCE_DIR,
    format: 'bn254-g1-compressed-32b-per-point',
    files: {
      bn254G1: {
        file: 'bn254_g1_compressed.dat',
        url: 'crs/bn254_g1_compressed.dat',
        compressed: true,
        points: BN254_G1_POINTS,
        bytesPerPoint: BN254_G1_COMPRESSED_POINT_BYTES,
        bytes: g1.bytes,
        uncompressedBytes: BN254_G1_UNCOMPRESSED_BYTES,
        sourceBytes: g1.sourceSize,
        sha256: g1.sha256,
        idbKey: 'aztecDemo_g1_131072',
      },
      bn254G2: {
        file: 'bn254_g2.dat',
        url: 'crs/bn254_g2.dat',
        points: 2,
        bytes: g2.bytes,
        sourceBytes: g2.sourceSize,
        sha256: g2.sha256,
        idbKey: 'aztecDemo_g2',
      },
      grumpkinG1: {
        file: 'grumpkin_g1_v2.flat.dat',
        url: 'crs/grumpkin_g1_v2.flat.dat',
        points: GRUMPKIN_POINTS,
        bytesPerPoint: GRUMPKIN_POINT_BYTES,
        bytes: grumpkin.bytes,
        sourceBytes: grumpkin.sourceSize,
        sha256: grumpkin.sha256,
        idbKey: 'aztecDemo_grumpkin_32768',
      },
    },
  };

  writeFileSync(join(OUT_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

  console.log(
    `  bn254_g1_compressed.dat: ${g1.bytes.toLocaleString()} bytes (${BN254_G1_POINTS.toLocaleString()} pts, decompresses to ${g1.uncompressedBytes.toLocaleString()} bytes)`,
  );
  console.log(`  bn254_g2.dat:            ${g2.bytes.toLocaleString()} bytes`);
  console.log(
    `  grumpkin_g1_v2.flat.dat: ${grumpkin.bytes.toLocaleString()} bytes (${GRUMPKIN_POINTS.toLocaleString()} pts)`,
  );
  console.log(
    `  Total download:          ${(g1.bytes + g2.bytes + grumpkin.bytes).toLocaleString()} bytes`,
  );
  console.log(`  manifest.json written.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
