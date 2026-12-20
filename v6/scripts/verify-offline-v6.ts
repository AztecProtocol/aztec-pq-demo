#!/usr/bin/env -S node --experimental-strip-types
/**
 * Node 4a: Independently Verify Offline Aztec v6.1.0 Snapshot (`web/public/fixtures/v6-snapshot.json`)
 *
 * Runs with ZERO running local network:
 *   - Loads `web/public/fixtures/v6-snapshot.json` strictly into `OfflineAztecNode`.
 *   - Loads ALL contract artifacts strictly from `web/public/fixtures/artifacts/*.json`.
 *   - Boots a fresh ephemeral proving `EmbeddedWallet` (`proverEnabled: true`) backed
 *     strictly by `OfflineAztecNode`.
 *   - Registers all contracts & Alice (`schnorr_initializerless`, matching fixture.json
 *     bindAddress) and syncs Alice's 1000 token note from the snapshot logs.
 *   - Proves ALL 3 scenarios with real Chonk/ClientIVC proving:
 *       1. Token::transfer(bob, 123) — custom amount != 250!
 *       2. EthSigClaim::claim_with_eth_sig — shared vectors.json vector + dynamic message signing check!
 *       3. ZKPassportCredentials::claim_age_18 — fixture.json outer_count_5 capsule!
 *   - Verifies ALL generated Chonk proofs via `BBCircuitVerifier`.
 *   - Tampers 1 field in each of the 3 Chonk proofs and asserts `BBCircuitVerifier` REJECTS all 3.
 *
 * Usage:
 *   cd /mnt/user-data/zac/aztec-pq-demo/v6
 *   node --experimental-strip-types scripts/verify-offline-v6.ts
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { createConnection } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Work around missing `with { type: 'json' }` on dynamic JSON imports inside `@aztec-labs/accounts@6.1.0` lazy loaders.
registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith('.json') && !context.importAttributes?.type) {
      return nextLoad(url, { ...context, importAttributes: { ...context.importAttributes, type: 'json' } });
    }
    return nextLoad(url, context);
  },
});

import { loadContractArtifact, type NoirCompiledContract } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { CallAuthorizationRequest } from '@aztec-labs/aztec.js/authorization';
import { Contract } from '@aztec-labs/aztec.js/contracts';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { Capsule } from '@aztec-labs/aztec.js/tx';
import type { SendOptions } from '@aztec-labs/aztec.js/wallet';
import { BBCircuitVerifier } from '@aztec-labs/bb-prover/verifier';
import { Buffer32 } from '@aztec-labs/foundation/buffer';
import { keccak256 } from '@aztec-labs/foundation/crypto/keccak';
import { Secp256k1Signer } from '@aztec-labs/foundation/crypto/secp256k1-signer';
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254';
import { Point } from '@aztec-labs/foundation/curves/grumpkin';
import { createLogger } from '@aztec-labs/foundation/log';
import type { ExecutionHooks, PXE, TaggingSecretStrategy } from '@aztec-labs/pxe/server';
import { ContractInstanceWithAddressSchema } from '@aztec-labs/stdlib/contract';
import { GasSettings } from '@aztec-labs/stdlib/gas';
import { OnchainDeliveryMode } from '@aztec-labs/stdlib/logs';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { collectOffchainEffects, ExecutionPayload, mergeExecutionPayloads, Tx } from '@aztec-labs/stdlib/tx';
import { getGasLimits } from '@aztec-labs/wallet-sdk/base-wallet';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';

import { OfflineAztecNode, loadSnapshot, type V6Snapshot } from '../src/offline-node.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const V6_ROOT = resolve(__dirname, '..');
const DEMO_ROOT = resolve(V6_ROOT, '..');
const FIXTURES_DIR = join(DEMO_ROOT, 'web/public/fixtures');
const SNAPSHOT_PATH = join(FIXTURES_DIR, 'v6-snapshot.json');
const BB_BIN = process.env.BB_BINARY_PATH ?? '/mnt/user-data/zac/.aztec/versions/6.1.0/bin/aztec-bb';

const CUSTOM_TRANSFER_AMOUNT = 123n;
const DYNAMIC_ETH_MSG = 'Offline dynamic Aztec claim #99';
const DYNAMIC_ETH_NONCE = 99n;

interface SnapshotWithDemo extends V6Snapshot {
  demo: {
    generatedAt: string;
    anchorBlockNumber: number;
    anchorBlockHash: string;
    anchorTimestamp: string;
    nodeVersion: string;
    rollupVersion: number;
    l1ChainId: number;
    accounts: Record<
      'admin' | 'operator' | 'alice' | 'bob',
      { type: string; address: string; secret: string; salt: string; signingKey: string }
    >;
    taggingSecrets: {
      deployerToAlice: { label: string; point: { x: string; y: string; isInfinite: boolean } };
      aliceToBob: { label: string; point: { x: string; y: string; isInfinite: boolean } };
    };
    contracts: Record<
      'sponsoredFpc' | 'token' | 'ethSigClaim' | 'zkpassportRegistry' | 'zkpassportCredentials',
      Record<string, unknown> & { address: string; artifactFile: string }
    >;
    artifacts: Record<string, { file: string; rawBytes: number; compactBytes: number }>;
    aliceInitialTokenState: {
      balance: string;
      mintTxHash: string;
      deliveryMode: string;
      recipientRevealingHandshakes: number;
    };
    ethSig: {
      private_key_hex: string;
      pub_x_hex: string;
      pub_y_hex: string;
      eth_address_hex: string;
      message: string;
      message_hex: string;
      msg_len: number;
      eip191_digest_hex: string;
      sig_rs_hex: string;
      nonce: number;
    };
    zkpassport: {
      bbVersion: string;
      circuitVersion: string;
      circuitVersionPacked: string;
      circuit: string;
      nowTimestamp: number;
      certificateRegistryRoot: string;
      circuitRegistryRoot: string;
      bindAddress: string;
      bindChainId: number;
      vkeyFields: string[];
      vkeyHashBB: string;
      proof: string[];
      publicInputs: string[];
      capsuleSlot: string;
    };
  };
}

class OfflineEmbeddedWallet extends EmbeddedWallet {
  getPxe(): PXE {
    return this.pxe;
  }

  async proveOnly(
    executionPayload: ExecutionPayload,
    opts: Omit<SendOptions<undefined>, 'wait'>,
  ): Promise<{ tx: Tx; proveWallMs: number }> {
    const tStart = performance.now();
    await this.pxe.sync();
    const feeExecutionPayload = await opts.fee?.paymentMethod?.getExecutionPayload();
    const mergedPayload = feeExecutionPayload
      ? mergeExecutionPayloads([feeExecutionPayload, executionPayload])
      : executionPayload;
    const feeOptions = await this.completeFeeOptions({
      from: opts.from,
      feePayer: mergedPayload.feePayer,
      gasSettings: opts.fee?.gasSettings,
      forEstimation: true,
    });
    const simulationResult = await this.simulateViaEntrypoint(mergedPayload, {
      from: opts.from,
      feeOptions,
      additionalScopes: opts.additionalScopes,
      skipTxValidation: true,
      sendMessagesAs: opts.sendMessagesAs,
    });
    const offchainEffects = collectOffchainEffects(simulationResult.privateExecutionResult);
    const authWitnesses = await Promise.all(
      offchainEffects.map(async (effect) => {
        try {
          const authRequest = await CallAuthorizationRequest.fromFields(effect.data);
          return this.createAuthWit(authRequest.onBehalfOf, {
            consumer: effect.contractAddress,
            innerHash: authRequest.innerHash,
          });
        } catch {
          return undefined;
        }
      }),
    );
    for (const authwit of authWitnesses) {
      if (authwit) {
        mergedPayload.authWitnesses.push(authwit);
      }
    }
    const maxTxGasLimits = await this.getMaxTxGasLimits();
    const estimated = getGasLimits(simulationResult.gasUsed, maxTxGasLimits, this.estimatedGasPadding);
    const gasSettings = GasSettings.from({
      ...opts.fee?.gasSettings,
      maxFeesPerGas: feeOptions.gasSettings.maxFeesPerGas,
      maxPriorityFeesPerGas: feeOptions.gasSettings.maxPriorityFeesPerGas,
      gasLimits: opts.fee?.gasSettings?.gasLimits ?? estimated.gasLimits,
      teardownGasLimits: opts.fee?.gasSettings?.teardownGasLimits ?? estimated.teardownGasLimits,
    });
    const finalFeeOptions = { ...feeOptions, gasSettings };
    const txRequest = await this.createTxExecutionRequestFromPayloadAndFee(
      mergedPayload,
      opts.from,
      finalFeeOptions,
    );
    const provenTx = await this.pxe.proveTx(txRequest, {
      scopes: this.scopesFrom(opts.from, opts.additionalScopes ?? [], opts.sendMessagesAs),
      senderForTags: this.senderForTagsFrom(opts.from, opts.sendMessagesAs),
    });
    const tx = await provenTx.toTx();
    const proveWallMs = Math.round(performance.now() - tStart);
    return { tx, proveWallMs };
  }
}

function hexToBytes(hex: string, expectedLen?: number): number[] {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  if (expectedLen !== undefined && out.length !== expectedLen) {
    throw new Error(`Expected ${expectedLen} bytes, got ${out.length} for ${hex}`);
  }
  return out;
}

function padMessage64(rawBytes: number[]): number[] {
  if (rawBytes.length > 64) {
    throw new Error(`Message exceeds 64 bytes: ${rawBytes.length}`);
  }
  const out = new Array<number>(64).fill(0);
  for (let i = 0; i < rawBytes.length; i++) {
    out[i] = rawBytes[i];
  }
  return out;
}

function extractScalar(sim: unknown): bigint {
  if (typeof sim === 'bigint' || typeof sim === 'number' || typeof sim === 'string') {
    return BigInt(sim);
  }
  if (sim && typeof sim === 'object' && 'result' in sim) {
    return BigInt((sim as { result: bigint | number | string }).result);
  }
  throw new Error(`Unexpected simulate result: ${String(sim)}`);
}

function loadOfflineArtifact(relFile: string) {
  const fullPath = join(FIXTURES_DIR, relFile);
  assert.ok(existsSync(fullPath), `Missing offline artifact: ${fullPath}`);
  const raw = JSON.parse(readFileSync(fullPath, 'utf8')) as NoirCompiledContract;
  return loadContractArtifact(raw);
}

function deserializePoint(p: { x: string; y: string; isInfinite: boolean }): Point {
  return new Point(Fr.fromString(p.x), Fr.fromString(p.y), p.isInfinite);
}

function tamperTxChonkProof(tx: Tx): { tamperedTx: Tx; fieldIndex: number; before: string; after: string } {
  const cloned = Tx.fromBuffer(tx.toBuffer());
  const fields = cloned.chonkProof.fields.map((f) => f);
  assert.ok(fields.length > 0, 'Cannot tamper empty ChonkProof');
  const idx = Math.min(10, fields.length - 1);
  const before = fields[idx];
  const after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
  fields[idx] = after;
  const tamperedProof = new ChonkProof(fields);
  const tamperedTx = new Tx(
    cloned.txHash,
    cloned.data,
    tamperedProof,
    cloned.contractClassLogFields,
    cloned.publicFunctionCalldata,
  );
  return { tamperedTx, fieldIndex: idx, before: before.toString(), after: after.toString() };
}

async function isPortOpen(port: number, host = '127.0.0.1'): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    const socket = createConnection({ host, port });
    const done = (open: boolean) => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(250);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

function assembleProofCapsule(zkp: SnapshotWithDemo['demo']['zkpassport']): Fr[] {
  return [
    ...zkp.vkeyFields,
    ...zkp.proof,
    ...zkp.publicInputs,
    zkp.circuitVersionPacked,
  ].map((h) => Fr.fromHexString(h));
}

async function main(): Promise<void> {
  const t0 = performance.now();
  const log = (msg: string) =>
    console.log(`[${((performance.now() - t0) / 1000).toFixed(1)}s] ${msg}`);

  assert.ok(existsSync(SNAPSHOT_PATH), `Missing snapshot: ${SNAPSHOT_PATH}`);
  assert.ok(existsSync(BB_BIN), `Missing aztec-bb binary: ${BB_BIN}`);

  // Confirm ZERO ephemeral network ports from generate-snapshot.ts are listening.
  const checkedPorts = [18281, 18745, 18982, 40681];
  const portStates = await Promise.all(checkedPorts.map(async (p) => [p, await isPortOpen(p)] as const));
  const openPorts = portStates.filter(([, open]) => open).map(([p]) => p);
  assert.equal(
    openPorts.length,
    0,
    `Expected ZERO running local network ports, found open: ${openPorts.join(', ')}`,
  );
  log(`confirmed zero running snapshot-generation ports: ${JSON.stringify(Object.fromEntries(portStates))}`);

  // Load snapshot STRICTLY into OfflineAztecNode.
  const snapshotBytes = statSync(SNAPSHOT_PATH).size;
  const snapshot = (await loadSnapshot(SNAPSHOT_PATH)) as SnapshotWithDemo;
  const demo = snapshot.demo;
  assert.ok(demo, 'Snapshot missing `demo` metadata section');
  const offlineNode = new OfflineAztecNode(snapshot);
  log(
    `loaded OfflineAztecNode from ${SNAPSHOT_PATH} (${snapshotBytes.toLocaleString()} bytes, anchor=#${demo.anchorBlockNumber}, rollupVersion=${demo.rollupVersion})`,
  );

  // Prepare temp dir for BBCircuitVerifier.
  const shortTmp = mkdtempSync('/tmp/az4av-');
  const bbWorkDir = join(shortTmp, 'bb-verify');
  mkdirSync(bbWorkDir, { recursive: true });

  let wallet: OfflineEmbeddedWallet | undefined;
  let verifier: BBCircuitVerifier | undefined;

  try {
    const deployerToAliceTagSecret = deserializePoint(demo.taggingSecrets.deployerToAlice.point);
    const aliceToBobTagSecret = deserializePoint(demo.taggingSecrets.aliceToBob.point);
    const bobAddress = AztecAddress.fromStringUnsafe(demo.accounts.bob.address);

    const aliceHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          return { type: 'address-derived' };
        }
        if (
          req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          req.recipient.equals(bobAddress)
        ) {
          return { type: 'arbitrary-secret', secret: aliceToBobTagSecret };
        }
        throw new Error(
          `Blocked forbidden tagging strategy on offline wallet: mode=${req.deliveryMode} sender=${req.sender} recipient=${req.recipient}`,
        );
      },
    };

    // Boot fresh ephemeral proving EmbeddedWallet backed strictly by OfflineAztecNode.
    wallet = (await OfflineEmbeddedWallet.create(offlineNode, {
      ephemeral: true,
      logger: createLogger('node4a:verify'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
    })) as OfflineEmbeddedWallet;

    // Register Alice (exact test account #2, matches zkpassport fixture.json bindAddress).
    const aliceSecret = Fr.fromString(demo.accounts.alice.secret);
    const aliceSalt = Fr.fromString(demo.accounts.alice.salt);
    const aliceSigningKey = Fq.fromString(demo.accounts.alice.signingKey);
    const aliceMgr = await wallet.createSchnorrInitializerlessAccount(
      aliceSecret,
      aliceSalt,
      aliceSigningKey,
      'alice',
    );
    const alice = aliceMgr.address;
    assert.equal(alice.toString(), demo.accounts.alice.address, 'Alice address mismatch');
    assert.ok(
      Fr.fromHexString(demo.zkpassport.bindAddress).equals(alice.toField()),
      'Alice address does not match zkpassport bindAddress',
    );

    // Load ALL contract artifacts strictly from web/public/fixtures/artifacts/*.json.
    const fpcArtifact = loadOfflineArtifact(demo.contracts.sponsoredFpc.artifactFile);
    const tokenArtifact = loadOfflineArtifact(demo.contracts.token.artifactFile);
    const ethSigArtifact = loadOfflineArtifact(demo.contracts.ethSigClaim.artifactFile);
    const registryArtifact = loadOfflineArtifact(demo.contracts.zkpassportRegistry.artifactFile);
    const credsArtifact = loadOfflineArtifact(demo.contracts.zkpassportCredentials.artifactFile);

    const parseInstance = (raw: Record<string, unknown>) =>
      ContractInstanceWithAddressSchema.parse(raw);

    const fpcInstance = parseInstance(demo.contracts.sponsoredFpc);
    const tokenInstance = parseInstance(demo.contracts.token);
    const ethSigInstance = parseInstance(demo.contracts.ethSigClaim);
    const registryInstance = parseInstance(demo.contracts.zkpassportRegistry);
    const credsInstance = parseInstance(demo.contracts.zkpassportCredentials);

    await wallet.registerContract(fpcInstance, fpcArtifact);
    await wallet.registerContract(tokenInstance, tokenArtifact);
    await wallet.registerContract(ethSigInstance, ethSigArtifact);
    await wallet.registerContract(registryInstance, registryArtifact);
    await wallet.registerContract(credsInstance, credsArtifact);

    // Register offchain-agreed arbitrary tagging secret so Alice discovers her 1000 token note offline.
    await wallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: alice,
      secret: deployerToAliceTagSecret,
    });

    const paymentMethod = new SponsoredFeePaymentMethod(fpcInstance.address);
    const tokenAlice = await Contract.at(tokenInstance.address, tokenArtifact, wallet);
    const claimAlice = await Contract.at(ethSigInstance.address, ethSigArtifact, wallet);
    const credsAlice = await Contract.at(credsInstance.address, credsArtifact, wallet);

    // Verify Alice's initial 1000 token balance synced strictly from snapshot logs.
    const aliceBal = extractScalar(
      await tokenAlice.methods.balance_of_private(alice).simulate({ from: alice }),
    );
    log(`offline synced Alice balance: ${aliceBal}`);
    assert.equal(aliceBal, BigInt(demo.aliceInitialTokenState.balance), 'Alice initial balance mismatch');

    // Initialize independent Barretenberg Chonk verifier.
    verifier = await BBCircuitVerifier.new(
      {
        bbBinaryPath: BB_BIN,
        bbWorkingDirectory: bbWorkDir,
        bbSkipCleanup: false,
        numConcurrentIVCVerifiers: 1,
        bbIVCConcurrency: 4,
        bbChonkVerifyMaxBatch: 1,
        bbChonkVerifyConcurrency: 4,
      },
      createLogger('node4a:bb-verifier'),
    );

    const verifyAndTamper = async (label: string, tx: Tx) => {
      const valid = await verifier!.verifyProof(tx);
      assert.equal(valid.valid, true, `BBCircuitVerifier REJECTED valid proof for ${label}!`);
      const tampered = tamperTxChonkProof(tx);
      const invalid = await verifier!.verifyProof(tampered.tamperedTx);
      assert.equal(invalid.valid, false, `BBCircuitVerifier ACCEPTED tampered proof for ${label}!`);
      log(
        `  [${label}] valid=true (${valid.durationMs}ms), tamperedField[${tampered.fieldIndex}]=REJECTED`,
      );
      return {
        proofFieldsCount: tx.chonkProof.fields.length,
        proofBufferBytes: tx.chonkProof.toBuffer().length,
        compressedProofBytes: tx.chonkProof.compressedProof?.length ?? null,
        validProofAccepted: valid.valid,
        verifyDurationMs: valid.durationMs,
        verifyTotalDurationMs: valid.totalDurationMs,
        tamperedFieldIndex: tampered.fieldIndex,
        tamperedProofRejected: !invalid.valid,
      };
    };

    // Scenario 1: Token::transfer(bob, 123) — custom amount NOT used during recording!
    log(`Scenario 1: Proving Token::transfer(bob, ${CUSTOM_TRANSFER_AMOUNT}) offline...`);
    const s1Payload = await tokenAlice.methods
      .transfer(bobAddress, CUSTOM_TRANSFER_AMOUNT)
      .request();
    const s1Prove = await wallet.proveOnly(s1Payload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s1Prove.tx.data.feePayer.equals(fpcInstance.address), `S1 feePayer mismatch: ${s1Prove.tx.data.feePayer}`);
    const s1Verify = await verifyAndTamper('token_transfer_123', s1Prove.tx);

    // Scenario 2a: EthSigClaim::claim_with_eth_sig — shared vectors.json vector.
    log('Scenario 2a: Proving EthSigClaim::claim_with_eth_sig (vectors.json) offline...');
    const ev = demo.ethSig;
    const s2Payload = await claimAlice.methods
      .claim_with_eth_sig(
        hexToBytes(ev.pub_x_hex, 32),
        hexToBytes(ev.pub_y_hex, 32),
        hexToBytes(ev.sig_rs_hex, 64),
        padMessage64(hexToBytes(ev.message_hex, ev.msg_len)),
        ev.msg_len,
        hexToBytes(ev.eth_address_hex, 20),
        BigInt(ev.nonce),
      )
      .request();
    const s2Prove = await wallet.proveOnly(s2Payload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s2Prove.tx.data.feePayer.equals(fpcInstance.address), `S2 feePayer mismatch: ${s2Prove.tx.data.feePayer}`);
    const s2Verify = await verifyAndTamper('eth_sig_vector', s2Prove.tx);

    // Scenario 2b: Verify dynamic EIP-191 msg signing works offline with custom message!
    // Use a fresh ephemeral wallet backed by the exact same OfflineAztecNode so Scenario 2a's
    // un-sent pending txHash does not trigger PXE's sender tagging pending-tx receipt poll.
    log(`Scenario 2b: Proving EthSigClaim with dynamically signed message "${DYNAMIC_ETH_MSG}"...`);
    const dynWallet = (await OfflineEmbeddedWallet.create(offlineNode, {
      ephemeral: true,
      logger: createLogger('node4a:verify-dyn'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
    })) as OfflineEmbeddedWallet;
    let s2DynProve: { tx: Tx; proveWallMs: number };
    let s2DynVerify: Awaited<ReturnType<BBCircuitVerifier['verifyProof']>>;
    try {
      await dynWallet.createSchnorrInitializerlessAccount(
        aliceSecret,
        aliceSalt,
        aliceSigningKey,
        'alice',
      );
      await dynWallet.registerContract(fpcInstance, fpcArtifact);
      await dynWallet.registerContract(ethSigInstance, ethSigArtifact);
      const claimAliceDyn = await Contract.at(ethSigInstance.address, ethSigArtifact, dynWallet);

      const signer = new Secp256k1Signer(Buffer32.fromString(ev.private_key_hex));
      assert.equal(
        signer.address.toString().toLowerCase(),
        ev.eth_address_hex.toLowerCase(),
        'Dynamic Secp256k1Signer eth address mismatch',
      );
      const dynMsgBuf = Buffer.from(DYNAMIC_ETH_MSG, 'utf8');
      const dynPayloadBuf = Buffer.concat([
        Buffer.from(`\x19Ethereum Signed Message:\n${dynMsgBuf.length}`, 'utf8'),
        dynMsgBuf,
      ]);
      const dynDigest = keccak256(dynPayloadBuf);
      const dynSig = signer.sign(Buffer32.fromBuffer(dynDigest));
      const dynSigRs = [
        ...hexToBytes(dynSig.r.toString(), 32),
        ...hexToBytes(dynSig.s.toString(), 32),
      ];
      const s2DynPayload = await claimAliceDyn.methods
        .claim_with_eth_sig(
          hexToBytes(ev.pub_x_hex, 32),
          hexToBytes(ev.pub_y_hex, 32),
          dynSigRs,
          padMessage64(Array.from(dynMsgBuf)),
          dynMsgBuf.length,
          hexToBytes(ev.eth_address_hex, 20),
          DYNAMIC_ETH_NONCE,
        )
        .request();
      s2DynProve = await dynWallet.proveOnly(s2DynPayload, {
        from: alice,
        fee: { paymentMethod },
      });
      assert.ok(s2DynProve.tx.data.feePayer.equals(fpcInstance.address), `S2dyn feePayer mismatch: ${s2DynProve.tx.data.feePayer}`);
      s2DynVerify = await verifier.verifyProof(s2DynProve.tx);
      assert.equal(s2DynVerify.valid, true, 'Dynamic EthSigClaim proof rejected!');
      log(`  [eth_sig_dynamic] valid=true (${s2DynVerify.durationMs}ms)`);
    } finally {
      await dynWallet.stop().catch(() => {});
    }

    // Scenario 3: ZKPassportCredentials::claim_age_18 — fixture.json outer_count_5 capsule.
    log('Scenario 3: Proving ZKPassportCredentials::claim_age_18 offline...');
    const capsuleBlob = assembleProofCapsule(demo.zkpassport);
    const capsule = new Capsule(
      credsInstance.address,
      new Fr(BigInt(demo.zkpassport.capsuleSlot)),
      capsuleBlob,
      alice,
    );
    const s3Payload = await credsAlice.methods
      .claim_age_18(registryInstance.address, alice)
      .with({ capsules: [capsule] })
      .request();
    const s3Prove = await wallet.proveOnly(s3Payload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s3Prove.tx.data.feePayer.equals(fpcInstance.address), `S3 feePayer mismatch: ${s3Prove.tx.data.feePayer}`);
    const s3Verify = await verifyAndTamper('zkpassport_claim_age_18', s3Prove.tx);

    // Collect final report.
    const artifactFiles = Object.fromEntries(
      Object.entries(demo.artifacts).map(([name, info]) => [
        name,
        { file: info.file, bytes: statSync(join(FIXTURES_DIR, info.file)).size },
      ]),
    );

    const report = {
      status: 'PASS',
      runningLocalNetwork: false,
      checkedPortsClosed: Object.fromEntries(portStates),
      snapshotPath: SNAPSHOT_PATH,
      snapshotBytes,
      anchorBlockNumber: demo.anchorBlockNumber,
      rollupVersion: demo.rollupVersion,
      nodeVersion: demo.nodeVersion,
      aliceAddress: alice.toString(),
      aliceInitialBalance: aliceBal.toString(),
      artifactFiles,
      snapshotTopLevelKeys: Object.keys(snapshot),
      snapshotDemoKeys: Object.keys(demo),
      scenarios: {
        tokenTransfer: {
          customAmount: CUSTOM_TRANSFER_AMOUNT.toString(),
          proveWallMs: s1Prove.proveWallMs,
          ...s1Verify,
        },
        ethSigClaim: {
          vectorMessage: ev.message,
          proveWallMs: s2Prove.proveWallMs,
          ...s2Verify,
          dynamicSigningCheck: {
            message: DYNAMIC_ETH_MSG,
            nonce: DYNAMIC_ETH_NONCE.toString(),
            proveWallMs: s2DynProve.proveWallMs,
            validProofAccepted: s2DynVerify.valid,
            verifyDurationMs: s2DynVerify.durationMs,
          },
        },
        zkpassportClaimAge18: {
          circuit: demo.zkpassport.circuit,
          bindAddress: demo.zkpassport.bindAddress,
          bindChainId: demo.zkpassport.bindChainId,
          proveWallMs: s3Prove.proveWallMs,
          ...s3Verify,
        },
      },
      totalWallMs: Math.round(performance.now() - t0),
    };

    console.log('\n=== NODE 4A OFFLINE VERIFICATION REPORT ===');
    console.log(JSON.stringify(report, null, 2));
  } finally {
    await verifier?.stop().catch(() => {});
    await wallet?.stop().catch(() => {});
    try {
      rmSync(shortTmp, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

main().catch((err) => {
  console.error('[FATAL]', err);
  process.exit(1);
});
