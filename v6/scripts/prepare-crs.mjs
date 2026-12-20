#!/usr/bin/env node
/**
 * Slices local Barretenberg CRS files from ~/.bb-crs into ../web/public/crs/
 * so browser bb.js can load them from same-origin /crs/ with zero external fetches.
 *
 * How @aztec-foundation/bb.js@6.1.0 loads CRS in the browser:
 * - src/crs/browser/index.ts exports CachedNetCrs as Crs and CachedNetGrumpkinCrs as GrumpkinCrs.
 * - CachedNetCrs / CachedNetGrumpkinCrs IGNORE options.crsPath.
 * - On cache miss, NetCrs (src/crs/net_crs.ts) fetches from:
 *     Primary:  https://crs.aztec-cdn.foundation
 *     Fallback: https://crs.aztec-labs.com
 *   URLs:
 *     - /g1_compressed.dat   (32 bytes/point, Range: bytes=0-${numPoints * 32 - 1})
 *     - /g2.dat              (128 bytes)
 *     - /grumpkin_g1_v2.dat  (64 bytes/point, Range: bytes=0-${numPoints * 64 - 1})
 * - On cache hit, CachedNetCrs reads IndexedDB (idb-keyval):
 *     - 'g1Data'          (uncompressed BN254 G1, 64 bytes/point; sliced if larger than numPoints * 64)
 *     - 'g2Data'          (BN254 G2, 128 bytes)
 *     - 'grumpkinG1DataV2'(Grumpkin G1, 64 bytes/point)
 * - In the browser worker, initialize Barretenberg with `skipSrsInit: true` and call:
 *     await bb.srsInitSrs({ pointsBuf: g1, numPoints: bn254Points, g2Point: g2 });
 *     await bb.srsInitGrumpkinSrs({ pointsBuf: grumpkin, numPoints: grumpkinPoints });
 *   (or pre-seed idb-keyval keys 'g1Data', 'g2Data', 'grumpkinG1DataV2').
 */
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

const SOURCE_DIR = process.env.BB_CRS_DIR ?? '/mnt/user-data/zac/.bb-crs';
const OUT_DIR = resolve(__dirname, '../../web/public/crs');

// BN254_SRS_CHUNK_POINTS in bb.js is 2^17 (131,072).
// DEFAULT_BB_CRS_SIZE in bb.js is 2^19 (524,288).
// We slice 2^20 (1,048,576) uncompressed points = 64 MiB (exact multiple of 2^17),
// split into 4 x 16 MiB parts so GitHub Pages / git never sees a file > 16 MiB.
const BN254_G1_POINT_BYTES = 64;
const BN254_G1_POINTS = Number(process.env.BN254_G1_POINTS ?? 2 ** 20);
const BN254_G1_BYTES = BN254_G1_POINTS * BN254_G1_POINT_BYTES;
const BN254_G1_PART_BYTES = 16 * 1024 * 1024;

const BN254_G2_BYTES = 128;

// GRUMPKIN_SRS_POINTS in bb.js is 2^15 (32,768).
// Source grumpkin_g1_v2.flat.dat is 2^16 (65,536) uncompressed points = 4 MiB.
const GRUMPKIN_POINT_BYTES = 64;
const GRUMPKIN_POINTS = Number(process.env.GRUMPKIN_POINTS ?? 2 ** 16);
const GRUMPKIN_BYTES = GRUMPKIN_POINTS * GRUMPKIN_POINT_BYTES;

async function copySliceRange(srcPath, dstPath, start, byteLength, overallHash) {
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
    if (overallHash) {
      overallHash.update(chunk);
    }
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
  if (BN254_G1_BYTES % BN254_G1_PART_BYTES !== 0) {
    throw new Error(`BN254_G1_BYTES (${BN254_G1_BYTES}) must be an exact multiple of ${BN254_G1_PART_BYTES}`);
  }
  if (!Number.isInteger(GRUMPKIN_POINTS) || GRUMPKIN_POINTS < 2 ** 15) {
    throw new Error(`GRUMPKIN_POINTS must be an integer >= 2^15 (32768), got ${GRUMPKIN_POINTS}`);
  }

  mkdirSync(OUT_DIR, { recursive: true });

  // Remove monolithic bn254_g1.dat if present from previous runs.
  const legacyG1Path = join(OUT_DIR, 'bn254_g1.dat');
  if (existsSync(legacyG1Path)) {
    rmSync(legacyG1Path);
  }

  const bn254G1Src = join(SOURCE_DIR, 'bn254_g1.dat');
  const bn254G2Src = join(SOURCE_DIR, 'bn254_g2.dat');
  const grumpkinSrc = join(SOURCE_DIR, 'grumpkin_g1_v2.flat.dat');

  console.log(`Preparing browser CRS assets in ${OUT_DIR} ...`);

  const numParts = BN254_G1_BYTES / BN254_G1_PART_BYTES;
  const g1OverallHash = createHash('sha256');
  const g1Parts = [];
  const g1PartChecksums = [];
  let g1SourceSize = 0;

  for (let i = 0; i < numParts; i++) {
    const partName = `bn254_g1.part${i}`;
    const partRes = await copySliceRange(
      bn254G1Src,
      join(OUT_DIR, partName),
      i * BN254_G1_PART_BYTES,
      BN254_G1_PART_BYTES,
      g1OverallHash,
    );
    g1SourceSize = partRes.sourceSize;
    g1Parts.push(partName);
    g1PartChecksums.push({ file: partName, url: `crs/${partName}`, bytes: partRes.bytes, sha256: partRes.sha256 });
  }

  const g1Sha256 = g1OverallHash.digest('hex');
  const g2 = await copySliceRange(bn254G2Src, join(OUT_DIR, 'bn254_g2.dat'), 0, BN254_G2_BYTES);
  const grumpkin = await copySliceRange(grumpkinSrc, join(OUT_DIR, 'grumpkin_g1_v2.flat.dat'), 0, GRUMPKIN_BYTES);

  const manifest = {
    bbJsVersion: '6.1.0',
    sourceDir: SOURCE_DIR,
    format: 'uncompressed-64b-per-point',
    files: {
      bn254G1: {
        parts: g1Parts,
        partUrls: g1Parts.map((name) => `crs/${name}`),
        partBytes: BN254_G1_PART_BYTES,
        partChecksums: g1PartChecksums,
        points: BN254_G1_POINTS,
        bytesPerPoint: BN254_G1_POINT_BYTES,
        bytes: BN254_G1_BYTES,
        sourceBytes: g1SourceSize,
        sha256: g1Sha256,
        idbKey: 'g1Data',
      },
      bn254G2: {
        file: 'bn254_g2.dat',
        url: 'crs/bn254_g2.dat',
        points: 2,
        bytes: g2.bytes,
        sourceBytes: g2.sourceSize,
        sha256: g2.sha256,
        idbKey: 'g2Data',
      },
      grumpkinG1: {
        file: 'grumpkin_g1_v2.flat.dat',
        url: 'crs/grumpkin_g1_v2.flat.dat',
        points: GRUMPKIN_POINTS,
        bytesPerPoint: GRUMPKIN_POINT_BYTES,
        bytes: grumpkin.bytes,
        sourceBytes: grumpkin.sourceSize,
        sha256: grumpkin.sha256,
        idbKey: 'grumpkinG1DataV2',
      },
    },
  };

  writeFileSync(join(OUT_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

  console.log(`  bn254_g1.part0..${numParts - 1}:       ${BN254_G1_BYTES.toLocaleString()} bytes total (${numParts} x ${BN254_G1_PART_BYTES.toLocaleString()} B, ${BN254_G1_POINTS.toLocaleString()} pts)`);
  console.log(`  bn254_g2.dat:            ${g2.bytes.toLocaleString()} bytes`);
  console.log(`  grumpkin_g1_v2.flat.dat: ${grumpkin.bytes.toLocaleString()} bytes (${GRUMPKIN_POINTS.toLocaleString()} pts)`);
  console.log(`  manifest.json written.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
