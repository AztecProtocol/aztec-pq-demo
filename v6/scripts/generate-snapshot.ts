#!/usr/bin/env -S node --experimental-strip-types
/**
 * Node 4a: Generate Offline Aztec v6.1.0 Snapshot (`web/public/fixtures/v6-snapshot.json`)
 * and compact browser-ready contract artifacts (`web/public/fixtures/artifacts/*.json`).
 *
 * Spins up ONE ephemeral local Aztec v6.1.0 network (isolated ports, short TMPDIR,
 * guaranteed cleanup trap), deploys all 3 demo scenarios on that single chain:
 *   1. Alice (test account #2, matches zkpassport fixture.json bindAddress) &
 *      Bob (SchnorrAccountContract) + SponsoredFPC + canonical TokenContract
 *      (mint 1000 privately to Alice via §8.10 arbitrary-secret delivery)
 *   2. EthSigClaim (private-function-only, registered)
 *   3. ZKPassportRegistry (at canonical LOCAL_NETWORK_REGISTRY_ADDRESS, seeded &
 *      warped +24h past DelayedPublicMutable delay) + ZKPassportCredentials
 *      (domain="example.com", scope=0, dev_mode=false)
 *
 * Then records every AztecNode RPC response needed by `OfflineAztecNode` while a
 * fresh proving PXE simulates & proves all 3 scenarios at a SINGLE immutable anchor
 * block (NEVER calling `sendTx` to mutate the anchor block!).
 *
 * Usage:
 *   cd /mnt/user-data/zac/aztec-pq-demo/v6
 *   node --experimental-strip-types scripts/generate-snapshot.ts
 */

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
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

import {
  INITIAL_TEST_ACCOUNT_SALTS,
  INITIAL_TEST_SECRET_KEYS,
  INITIAL_TEST_SIGNING_KEYS,
} from '@aztec-labs/accounts/testing';
import { loadContractArtifact, type NoirCompiledContract } from '@aztec-labs/aztec.js/abi';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Contract, getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { createAztecNodeClient, waitForNode, type AztecNode } from '@aztec-labs/aztec.js/node';
import { Capsule } from '@aztec-labs/aztec.js/tx';
import type { SendOptions } from '@aztec-labs/aztec.js/wallet';
import { DomainSeparator, SPONSORED_FPC_SALT } from '@aztec-labs/constants';
import { poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import { Schnorr } from '@aztec-labs/foundation/crypto/schnorr';
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar, Point } from '@aztec-labs/foundation/curves/grumpkin';
import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { createLogger } from '@aztec-labs/foundation/log';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import type { ExecutionHooks, PXE, TaggingSecretStrategy } from '@aztec-labs/pxe/server';
import { STANDARD_HANDSHAKE_REGISTRY_ADDRESS } from '@aztec-labs/standard-contracts/handshake-registry/constants';
import {
  BlockDataSchema,
  BlockHash,
  type BlockNumber,
  type BlockParameter,
  inspectBlockParameter,
} from '@aztec-labs/stdlib/block';
import { BlockResponseSchema } from '@aztec-labs/stdlib/interfaces/server';
import { GasSettings } from '@aztec-labs/stdlib/gas';
import { createAztecNodeDebugClient } from '@aztec-labs/stdlib/interfaces/client';
import { PublicKeys } from '@aztec-labs/stdlib/keys';
import { OnchainDeliveryMode, SiloedTag, Tag } from '@aztec-labs/stdlib/logs';
import { CallAuthorizationRequest } from '@aztec-labs/aztec.js/authorization';
import {
  collectOffchainEffects,
  ExecutionPayload,
  mergeExecutionPayloads,
  type Tx,
} from '@aztec-labs/stdlib/tx';
import { getGasLimits } from '@aztec-labs/wallet-sdk/base-wallet';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { registerInitialLocalNetworkAccountsInWallet } from '@aztec-labs/wallets/testing';

import {
  EthSigClaimContract,
  EthSigClaimContractArtifact,
} from '../contracts/eth_sig_claim/src/artifacts/EthSigClaim.ts';
import { OfflineAztecNode, saveSnapshot, type V6Snapshot } from '../src/offline-node.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const V6_ROOT = resolve(__dirname, '..');
const DEMO_ROOT = resolve(V6_ROOT, '..');
const VECTORS_PATH = join(DEMO_ROOT, 'fixtures/crypto-vectors/vectors.json');
const ZKP_CONTRACT_ROOT = join(V6_ROOT, 'contracts/zkpassport_credentials');
const ZKP_FIXTURE_PATH = join(ZKP_CONTRACT_ROOT, 'fixture.json');
const FIXTURES_OUT_DIR = join(DEMO_ROOT, 'web/public/fixtures');
const ARTIFACTS_OUT_DIR = join(FIXTURES_OUT_DIR, 'artifacts');
const SNAPSHOT_OUT_PATH = join(FIXTURES_OUT_DIR, 'v6-snapshot.json');

// Isolated ports for Node 4a snapshot generation.
const ANVIL_PORT = Number(process.env.AZ4A_ANVIL_PORT ?? 18745);
const NODE_PORT = Number(process.env.AZ4A_NODE_PORT ?? 18281);
const ADMIN_PORT = Number(process.env.AZ4A_ADMIN_PORT ?? 18982);
const P2P_PORT = Number(process.env.AZ4A_P2P_PORT ?? 40681);
const ANVIL_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const NODE_URL = `http://127.0.0.1:${NODE_PORT}`;
const MNEMONIC = 'test test test test test test test test test test test junk';

// ZKPassport constants mirroring zkpassport_registry_contract and test-zkpassport.ts.
const DELAY = 86400n;
const VALIDITY_WINDOW = 86400n;
const REGISTRY_CERTIFICATE = 1n;
const REGISTRY_CIRCUIT = 2n;
const MODE_VALID_WITHIN_WINDOW = 3;
const PROOF_CAPSULE_SLOT = new Fr(1n);
const VK_FIELDS = 115;
const PROOF_FIELDS = 458;
const EXPECTED_LOCAL_REGISTRY =
  '0x1127d640c6cab8a620b0a99f4823d04a19df04b6231bd6560823cb0bcbd9f0f1';

function scopeHash(value: string): Fr {
  if (value.length === 0) return Fr.ZERO;
  const digest = createHash('sha256').update(value).digest().subarray(0, 31);
  return Fr.fromHexString(`0x${digest.toString('hex')}`);
}

const LOCAL_NETWORK_REGISTRY_SALT = scopeHash('ZKPASSPORT::AZTEC::LOCAL_NETWORK_REGISTRY');
const FIXTURE_DOMAIN_STR = 'example.com';
const FIXTURE_DOMAIN = scopeHash(FIXTURE_DOMAIN_STR);
const FIXTURE_SCOPE = 0n;
const ETH_SIG_CLAIM_SALT = Fr.fromBufferReduce(
  createHash('sha256').update('aztec-pq-demo/node4a/eth-sig-claim-salt').digest(),
);

const WAIT = { timeout: 3600, interval: 1 } as const;

interface VectorsFile {
  token: {
    alice_secret_hex: string;
    bob_secret_hex: string;
    initial_balance: number;
    default_transfer_amount: number;
    expected_change_amount: number;
    token_name: string;
    token_symbol: string;
    token_decimals: number;
  };
  eth_sig: {
    private_key_hex: string;
    pub_x_hex: string;
    pub_y_hex: string;
    eth_address_hex: string;
    message: string;
    message_hex: string;
    msg_len: number;
    eip191_payload_hex: string;
    eip191_digest_hex: string;
    sig_r_hex: string;
    sig_s_hex: string;
    sig_rs_hex: string;
    recovery_id: number;
    nonce: number;
    domain_tag: string;
    negatives: Record<string, string>;
  };
}

interface ZKPassportFixture {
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
}

/** EmbeddedWallet subclass exposing PXE and a `proveOnly` method that proves WITHOUT calling `aztecNode.sendTx`. */
class RecordingEmbeddedWallet extends EmbeddedWallet {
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

  async profilePayload(
    executionPayload: ExecutionPayload,
    opts: Omit<SendOptions<undefined>, 'wait'>,
  ): Promise<{ totalGates: number; circuitsCount: number; circuits: { name: string; gates: number }[] }> {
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
    const txRequest = await this.createTxExecutionRequestFromPayloadAndFee(
      mergedPayload,
      opts.from,
      feeOptions,
    );
    const profile = await this.pxe.profileTx(txRequest, {
      profileMode: 'gates',
      skipProofGeneration: true,
      scopes: this.scopesFrom(opts.from, opts.additionalScopes ?? [], opts.sendMessagesAs),
      senderForTags: this.senderForTagsFrom(opts.from, opts.sendMessagesAs),
    });
    const circuits = profile.executionSteps.map((step) => ({
      name: step.functionName,
      gates: Number(step.gateCount ?? 0),
    }));
    const totalGates = circuits.reduce((acc, c) => acc + c.gates, 0);
    return { totalGates, circuitsCount: circuits.length, circuits };
  }
}

/** Lossless JSON round-trip using Aztec's bigint/Buffer-safe jsonStringify. */
function toSnapshotJson<T>(value: T): unknown {
  return JSON.parse(jsonStringify(value, false));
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

function deriveFq(secretHex: string, domain: string): Fq {
  const digest = createHash('sha256').update(`${domain}:${secretHex}`).digest();
  return Fq.fromBufferReduce(digest);
}

async function deriveOffchainTagSecretPoint(label: string): Promise<Point> {
  const hash = createHash('sha256').update(label).digest();
  const scalar = GrumpkinScalar.fromBufferReduce(hash);
  return await new Schnorr().computePublicKey(scalar);
}

async function computeNonInteractiveHandshakeSiloedTag(recipient: AztecAddress): Promise<SiloedTag> {
  const rawTag = await poseidon2HashWithSeparator(
    [recipient.toField()],
    DomainSeparator.NON_INTERACTIVE_HANDSHAKE_LOG_TAG,
  );
  return await SiloedTag.computeFromTagAndApp(new Tag(rawTag), STANDARD_HANDSHAKE_REGISTRY_ADDRESS);
}

async function countRecipientRevealingHandshakes(node: AztecNode, addresses: AztecAddress[]): Promise<number> {
  const tags = await Promise.all(addresses.map((a) => computeNonInteractiveHandshakeSiloedTag(a)));
  const results = await node.getPrivateLogsByTags({ tags });
  return results.reduce((sum, list) => sum + list.length, 0);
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

function assembleProofCapsule(fixture: ZKPassportFixture): Fr[] {
  assert.equal(fixture.vkeyFields.length, VK_FIELDS, `Expected ${VK_FIELDS} VK fields`);
  assert.equal(fixture.proof.length, PROOF_FIELDS, `Expected ${PROOF_FIELDS} proof fields`);
  assert.equal(fixture.publicInputs.length, 11, 'Expected 11 public inputs');
  return [
    ...fixture.vkeyFields,
    ...fixture.proof,
    ...fixture.publicInputs,
    fixture.circuitVersionPacked,
  ].map((h) => Fr.fromHexString(h));
}

function killProcessGroup(proc: ChildProcess | undefined, label: string): void {
  if (!proc || proc.pid === undefined) return;
  try {
    process.kill(-proc.pid, 'SIGTERM');
  } catch {
    return;
  }
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    try {
      process.kill(-proc.pid, 0);
    } catch {
      return;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
  try {
    console.warn(`[cleanup] Force-killing ${label} (pgid ${proc.pid})`);
    process.kill(-proc.pid, 'SIGKILL');
  } catch {
    // already exited
  }
}

async function isPortOpen(port: number, host = '127.0.0.1'): Promise<boolean> {
  return await new Promise<boolean>((resolve) => {
    const socket = createConnection({ host, port });
    const done = (open: boolean) => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(300);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

async function waitForPortsClosed(ports: number[], timeoutMs = 15_000): Promise<Record<number, boolean>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const states = await Promise.all(ports.map((p) => isPortOpen(p)));
    if (states.every((s) => !s)) {
      return Object.fromEntries(ports.map((p) => [p, false]));
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  const finalStates = await Promise.all(ports.map((p) => isPortOpen(p)));
  return Object.fromEntries(ports.map((p, i) => [p, finalStates[i]]));
}

async function waitForHttpReady(
  url: string,
  body: string,
  timeoutMs: number,
  label: string,
  proc?: ChildProcess,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    if (proc && proc.exitCode !== null) {
      throw new Error(`${label} exited early with code ${proc.exitCode}`);
    }
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
      });
      if (res.ok) return;
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`Timed out waiting for ${label} at ${url}: ${String(lastErr)}`);
}

/** Write a compact browser-ready artifact JSON (clears `file_map` and `debug_symbols`, preserving classId identically). */
function writeCompactArtifact(srcPath: string, dstPath: string): { rawBytes: number; compactBytes: number } {
  const rawText = readFileSync(srcPath, 'utf8');
  const raw = JSON.parse(rawText) as NoirCompiledContract & { file_map?: Record<string, unknown> };
  const compact = {
    ...raw,
    file_map: {},
    functions: raw.functions.map((f) => ({
      ...f,
      debug_symbols: '',
    })),
  };
  const compactJson = JSON.stringify(compact);
  mkdirSync(dirname(dstPath), { recursive: true });
  writeFileSync(dstPath, compactJson, 'utf8');
  return {
    rawBytes: statSync(srcPath).size,
    compactBytes: Buffer.byteLength(compactJson, 'utf8'),
  };
}

/** Wraps a real AztecNode to record every RPC response into a V6Snapshot while blocking `sendTx`. */
function createRecordingNodeProxy(
  rawNode: AztecNode,
  snapshot: V6Snapshot,
  anchorBlockNumber: BlockNumber,
): { node: AztecNode; rpcCalls: Record<string, number>; indexBlock: (num: number, hash: string, archive: string) => void } {
  const blockNumberByHash = new Map<string, BlockNumber>();
  const blockNumberByArchive = new Map<string, BlockNumber>();
  const rpcCalls: Record<string, number> = {};

  const countCall = (method: string) => {
    rpcCalls[method] = (rpcCalls[method] ?? 0) + 1;
  };

  const indexBlock = (num: number, hash: string, archive: string) => {
    blockNumberByHash.set(hash, num as BlockNumber);
    blockNumberByArchive.set(archive, num as BlockNumber);
  };

  const resolveBlockTag = (tag: string): BlockNumber => {
    const tips = snapshot.chainTips as {
      proposed: { number: number };
      checkpointed: { block: { number: number } };
      proven: { block: { number: number } };
      finalized: { block: { number: number } };
    };
    switch (tag) {
      case 'latest':
      case 'proposed':
        return (tips?.proposed?.number ?? anchorBlockNumber) as BlockNumber;
      case 'checkpointed':
        return (tips?.checkpointed?.block?.number ?? anchorBlockNumber) as BlockNumber;
      case 'proven':
        return (tips?.proven?.block?.number ?? anchorBlockNumber) as BlockNumber;
      case 'finalized':
        return (tips?.finalized?.block?.number ?? anchorBlockNumber) as BlockNumber;
      default:
        throw new Error(`Unknown block tag: ${tag}`);
    }
  };

  const resolveBlockNumber = (param: BlockParameter): BlockNumber => {
    if (typeof param === 'number') return param as BlockNumber;
    if (typeof param === 'string') {
      if (
        param === 'latest' ||
        param === 'proposed' ||
        param === 'checkpointed' ||
        param === 'proven' ||
        param === 'finalized'
      ) {
        return resolveBlockTag(param);
      }
      const n = blockNumberByHash.get(param);
      if (n !== undefined) return n;
      throw new Error(`RecordingProxy could not resolve blockHash string: ${param}`);
    }
    if (BlockHash.isBlockHash(param)) {
      const n = blockNumberByHash.get(param.toString());
      if (n !== undefined) return n;
      throw new Error(`RecordingProxy could not resolve BlockHash: ${param.toString()}`);
    }
    if ('number' in param) return param.number;
    if ('hash' in param) {
      const n = blockNumberByHash.get(param.hash.toString());
      if (n !== undefined) return n;
      throw new Error(`RecordingProxy could not resolve {hash}: ${param.hash.toString()}`);
    }
    if ('archive' in param) {
      const n = blockNumberByArchive.get(param.archive.toString());
      if (n !== undefined) return n;
      throw new Error(`RecordingProxy could not resolve {archive}: ${param.archive.toString()}`);
    }
    if ('tag' in param) return resolveBlockTag(param.tag);
    throw new Error(`RecordingProxy could not resolve BlockParameter: ${inspectBlockParameter(param)}`);
  };

  const ensureBlockCached = async (blockNumber: BlockNumber) => {
    const key = String(blockNumber);
    snapshot.blocks ??= {};
    snapshot.blockData ??= {};
    if (!(key in snapshot.blocks)) {
      const block = await rawNode.getBlock(blockNumber, { includeTransactions: true });
      if (block) {
        snapshot.blocks[key] = toSnapshotJson(block);
        snapshot.blockHeaders[key] = toSnapshotJson(block.header);
        snapshot.blockData[key] = toSnapshotJson({
          header: block.header,
          archive: block.archive,
          blockHash: block.hash,
          checkpointNumber: block.checkpointNumber,
          indexWithinCheckpoint: block.indexWithinCheckpoint,
        });
        indexBlock(blockNumber, block.hash.toString(), block.archive.root.toString());
      }
    }
  };

  const hasOwn = (obj: Record<string, unknown>, key: string) =>
    Object.prototype.hasOwnProperty.call(obj, key);

  const node = new Proxy(rawNode, {
    get(target, prop, receiver) {
      if (typeof prop !== 'string') {
        return Reflect.get(target, prop, receiver);
      }

      if (prop === 'sendTx') {
        return async () => {
          throw new Error('RecordingProxy blocked sendTx: snapshot anchor block must remain immutable!');
        };
      }

      if (prop === 'getNodeInfo') {
        return async () => {
          countCall(prop);
          const res = await target.getNodeInfo();
          snapshot.nodeInfo = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getWorldStateSyncStatus') {
        return async () => {
          countCall(prop);
          const res = await target.getWorldStateSyncStatus();
          snapshot.worldStateSyncStatus = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getChainTips') {
        return async () => {
          countCall(prop);
          const res = await target.getChainTips();
          snapshot.chainTips = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getProtocolContractAddresses') {
        return async () => {
          countCall(prop);
          const res = await target.getProtocolContractAddresses();
          snapshot.protocolContractAddresses = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getL1ContractAddresses') {
        return async () => {
          countCall(prop);
          const res = await target.getL1ContractAddresses();
          snapshot.l1ContractAddresses = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getL1Constants') {
        return async () => {
          countCall(prop);
          const res = await target.getL1Constants();
          snapshot.l1Constants = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getCurrentMinFees') {
        return async () => {
          countCall(prop);
          const res = await target.getCurrentMinFees();
          snapshot.currentMinFees = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getPredictedMinFees') {
        return async (...args: Parameters<AztecNode['getPredictedMinFees']>) => {
          countCall(prop);
          const res = await target.getPredictedMinFees(...args);
          snapshot.predictedMinFees = toSnapshotJson(res) as unknown[];
          return res;
        };
      }
      if (prop === 'getMaxPriorityFees') {
        return async () => {
          countCall(prop);
          const res = await target.getMaxPriorityFees();
          snapshot.maxPriorityFees = toSnapshotJson(res);
          return res;
        };
      }
      if (prop === 'getAllowedPublicSetup') {
        return async () => {
          countCall(prop);
          const res = await target.getAllowedPublicSetup();
          snapshot.allowedPublicSetup = toSnapshotJson(res) as unknown[];
          return res;
        };
      }
      if (prop === 'getSyncedL2SlotNumber') {
        return async () => {
          countCall(prop);
          const res = await target.getSyncedL2SlotNumber();
          if (res !== undefined) snapshot.syncedL2SlotNumber = Number(res);
          return res;
        };
      }
      if (prop === 'getSyncedL2EpochNumber') {
        return async () => {
          countCall(prop);
          const res = await target.getSyncedL2EpochNumber();
          if (res !== undefined) snapshot.syncedL2EpochNumber = Number(res);
          return res;
        };
      }
      if (prop === 'getSyncedL1Timestamp') {
        return async () => {
          countCall(prop);
          const res = await target.getSyncedL1Timestamp();
          if (res !== undefined) snapshot.syncedL1Timestamp = res.toString();
          return res;
        };
      }

      if (prop === 'getBlock') {
        return async (param: BlockParameter, opts?: Parameters<AztecNode['getBlock']>[1]) => {
          countCall(prop);
          const res = await target.getBlock(param, opts);
          if (res) {
            await ensureBlockCached(res.number);
          }
          return res;
        };
      }
      if (prop === 'getBlockData') {
        return async (param: BlockParameter) => {
          countCall(prop);
          const res = await target.getBlockData(param);
          if (res) {
            const num = Number(res.header.globalVariables.blockNumber);
            snapshot.blockData ??= {};
            snapshot.blockData[String(num)] = toSnapshotJson(res);
            snapshot.blockHeaders[String(num)] = toSnapshotJson(res.header);
            indexBlock(num, res.blockHash.toString(), res.archive.root.toString());
          }
          return res;
        };
      }
      if (prop === 'getBlocks') {
        return async (from: BlockNumber, limit: number, opts?: Parameters<AztecNode['getBlocks']>[2]) => {
          countCall(prop);
          const res = await target.getBlocks(from, limit, opts);
          for (const b of res) {
            await ensureBlockCached(b.number);
          }
          return res;
        };
      }

      if (prop === 'findLeavesIndexes') {
        return async (
          referenceBlock: BlockParameter,
          treeId: Parameters<AztecNode['findLeavesIndexes']>[1],
          leafValues: Fr[],
        ) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.findLeavesIndexes(referenceBlock, treeId, leafValues);
          snapshot.leafIndexes ??= {};
          for (let i = 0; i < leafValues.length; i++) {
            const key = `${blockNumber}:${treeId}:${leafValues[i].toString()}`;
            const entry = res[i];
            snapshot.leafIndexes[key] = entry
              ? {
                  data: entry.data.toString(),
                  l2BlockNumber: Number(entry.l2BlockNumber),
                  l2BlockHash: entry.l2BlockHash.toString(),
                }
              : null;
          }
          return res;
        };
      }

      if (prop === 'getNullifierMembershipWitness') {
        return async (referenceBlock: BlockParameter, nullifier: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getNullifierMembershipWitness(referenceBlock, nullifier);
          snapshot.nullifierWitnesses[`${blockNumber}:${nullifier.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getLowNullifierMembershipWitness') {
        return async (referenceBlock: BlockParameter, nullifier: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getLowNullifierMembershipWitness(referenceBlock, nullifier);
          snapshot.lowNullifierWitnesses[`${blockNumber}:${nullifier.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getPublicDataWitness') {
        return async (referenceBlock: BlockParameter, leafSlot: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getPublicDataWitness(referenceBlock, leafSlot);
          snapshot.publicDataWitnesses[`${blockNumber}:${leafSlot.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getBlockHashMembershipWitness') {
        return async (referenceBlock: BlockParameter, blockHash: BlockHash) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getBlockHashMembershipWitness(referenceBlock, blockHash);
          snapshot.archiveWitnesses[`${blockNumber}:${blockHash.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getBlockHashMembershipWitnessAtArchive') {
        return async (
          reference: Parameters<AztecNode['getBlockHashMembershipWitnessAtArchive']>[0],
          blockHash: BlockHash,
        ) => {
          countCall(prop);
          const res = await target.getBlockHashMembershipWitnessAtArchive(reference, blockHash);
          snapshot.archiveWitnessesAtArchive ??= {};
          snapshot.archiveWitnessesAtArchive[`${reference.archive.toString()}:${blockHash.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getNoteHashMembershipWitness') {
        return async (referenceBlock: BlockParameter, noteHash: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getNoteHashMembershipWitness(referenceBlock, noteHash);
          snapshot.noteHashWitnesses[`${blockNumber}:${noteHash.toString()}`] = res
            ? toSnapshotJson(res)
            : null;
          return res;
        };
      }
      if (prop === 'getL1ToL2MessageMembershipWitness') {
        return async (referenceBlock: BlockParameter, l1ToL2Message: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getL1ToL2MessageMembershipWitness(referenceBlock, l1ToL2Message);
          snapshot.l1ToL2MessageWitnesses[`${blockNumber}:${l1ToL2Message.toString()}`] = res
            ? { index: res[0].toString(), siblingPath: toSnapshotJson(res[1]) }
            : null;
          return res;
        };
      }
      if (prop === 'getL1ToL2MessageIndex') {
        return async (l1ToL2Message: Fr) => {
          countCall(prop);
          const res = await target.getL1ToL2MessageIndex(l1ToL2Message);
          snapshot.l1ToL2MessageIndexes ??= {};
          snapshot.l1ToL2MessageIndexes[l1ToL2Message.toString()] = res !== undefined ? res.toString() : null;
          return res;
        };
      }
      if (prop === 'getPublicStorageAt') {
        return async (referenceBlock: BlockParameter, contract: AztecAddress, slot: Fr) => {
          countCall(prop);
          const blockNumber = resolveBlockNumber(referenceBlock);
          const res = await target.getPublicStorageAt(referenceBlock, contract, slot);
          snapshot.publicStorage[`${blockNumber}:${contract.toString()}:${slot.toString()}`] = res.toString();
          return res;
        };
      }

      if (prop === 'getContractClass') {
        return async (id: Fr) => {
          countCall(prop);
          const res = await target.getContractClass(id);
          snapshot.contractClasses[id.toString()] = res ? toSnapshotJson(res) : null;
          return res;
        };
      }
      if (prop === 'getContract') {
        return async (address: AztecAddress, referenceBlock?: BlockParameter) => {
          countCall(prop);
          const res = await target.getContract(address, referenceBlock);
          const encoded = res ? toSnapshotJson(res) : null;
          if (referenceBlock !== undefined) {
            const blockNumber = resolveBlockNumber(referenceBlock);
            snapshot.contractInstances[`${blockNumber}:${address.toString()}`] = encoded;
          }
          // Store latest/unqualified key too when fetched without referenceBlock or at anchor.
          if (referenceBlock === undefined || !hasOwn(snapshot.contractInstances, address.toString())) {
            snapshot.contractInstances[address.toString()] = encoded;
          }
          return res;
        };
      }

      if (prop === 'getPrivateLogsByTags') {
        return async (query: Parameters<AztecNode['getPrivateLogsByTags']>[0]) => {
          countCall(prop);
          const rawTags = query.tags.map((entry) =>
            typeof entry === 'object' && entry !== null && 'tag' in entry ? entry.tag : entry,
          );
          const missingTags = rawTags.filter((t) => !hasOwn(snapshot.privateLogsByTag, t.toString()));
          if (missingTags.length > 0) {
            const fullResults = await target.getPrivateLogsByTags({
              tags: missingTags,
              includeEffects: true,
            });
            for (let i = 0; i < missingTags.length; i++) {
              snapshot.privateLogsByTag[missingTags[i].toString()] = toSnapshotJson(fullResults[i]) as unknown[];
            }
          }
          return await target.getPrivateLogsByTags(query);
        };
      }
      if (prop === 'getPublicLogsByTags') {
        return async (query: Parameters<AztecNode['getPublicLogsByTags']>[0]) => {
          countCall(prop);
          const contractStr = query.contractAddress.toString();
          const rawTags = query.tags.map((entry) =>
            typeof entry === 'object' && entry !== null && 'tag' in entry ? entry.tag : entry,
          );
          const missingTags = rawTags.filter(
            (t) => !hasOwn(snapshot.publicLogsByTag, `${contractStr}:${t.toString()}`),
          );
          if (missingTags.length > 0) {
            const fullResults = await target.getPublicLogsByTags({
              contractAddress: query.contractAddress,
              tags: missingTags,
              includeEffects: true,
            });
            for (let i = 0; i < missingTags.length; i++) {
              snapshot.publicLogsByTag[`${contractStr}:${missingTags[i].toString()}`] = toSnapshotJson(
                fullResults[i],
              ) as unknown[];
            }
          }
          return await target.getPublicLogsByTags(query);
        };
      }

      if (prop === 'getTxReceipt') {
        return async (
          txHash: Parameters<AztecNode['getTxReceipt']>[0],
          options?: Parameters<AztecNode['getTxReceipt']>[1],
        ) => {
          countCall(prop);
          const res = await target.getTxReceipt(txHash, options);
          snapshot.txReceipts ??= {};
          const key = txHash.toString();
          const existing = snapshot.txReceipts[key] as Record<string, unknown> | undefined;
          const incoming = toSnapshotJson(res) as Record<string, unknown>;
          // Keep the richest receipt (prefer one with effects/debug data if present).
          if (!existing || JSON.stringify(incoming).length >= JSON.stringify(existing).length) {
            snapshot.txReceipts[key] = incoming;
          }
          return res;
        };
      }

      // Log unexpected RPC calls loudly so we never miss a method needed by OfflineAztecNode.
      const value = Reflect.get(target, prop, receiver);
      if (typeof value === 'function') {
        return async (...args: unknown[]) => {
          if (prop !== 'isReady' && prop !== 'getBlockNumber' && prop !== 'getVersion' && prop !== 'getChainId' && prop !== 'getNodeVersion') {
            console.warn(`[record] Unrecorded AztecNode method called: ${prop}`);
          }
          countCall(prop);
          return await value.apply(target, args);
        };
      }
      return value;
    },
  });

  return { node, rpcCalls, indexBlock };
}

async function main(): Promise<void> {
  const t0 = performance.now();
  const log = (msg: string) =>
    console.log(`[${((performance.now() - t0) / 1000).toFixed(1)}s] ${msg}`);

  const vectors = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')) as VectorsFile;
  const zkpFixture = JSON.parse(readFileSync(ZKP_FIXTURE_PATH, 'utf8')) as ZKPassportFixture;

  // Prepare output directories & write compact contract artifacts first.
  mkdirSync(ARTIFACTS_OUT_DIR, { recursive: true });
  const artifactSources: Record<string, string> = {
    Token: join(V6_ROOT, 'node_modules/@aztec-labs/noir-contracts.js/artifacts/token_contract-Token.json'),
    SchnorrAccount: join(
      V6_ROOT,
      'node_modules/@aztec-labs/noir-contracts.js/artifacts/schnorr_account_contract-SchnorrAccount.json',
    ),
    SchnorrInitializerlessAccount: join(
      V6_ROOT,
      'node_modules/@aztec-labs/accounts/artifacts/SchnorrInitializerlessAccount.json',
    ),
    SponsoredFPC: join(
      V6_ROOT,
      'node_modules/@aztec-labs/noir-contracts.js/artifacts/sponsored_fpc_contract-SponsoredFPC.json',
    ),
    EthSigClaim: join(V6_ROOT, 'contracts/eth_sig_claim/target/eth_sig_claim_contract-EthSigClaim.json'),
    ZKPassportCredentials: join(
      ZKP_CONTRACT_ROOT,
      'target/zkpassport_credentials_contract-ZKPassportCredentials.json',
    ),
    ZKPassportRegistry: join(
      ZKP_CONTRACT_ROOT,
      'registry_target/zkpassport_registry_contract-ZKPassportRegistry.json',
    ),
  };

  log('Writing compact browser contract artifacts...');
  const artifactStats: Record<string, { file: string; rawBytes: number; compactBytes: number }> = {};
  for (const [name, src] of Object.entries(artifactSources)) {
    assert.ok(existsSync(src), `Missing artifact source: ${src}`);
    const outFile = join(ARTIFACTS_OUT_DIR, `${name}.json`);
    const stats = writeCompactArtifact(src, outFile);
    artifactStats[name] = { file: `artifacts/${name}.json`, ...stats };
    log(`  ${name}.json: ${stats.rawBytes.toLocaleString()} -> ${stats.compactBytes.toLocaleString()} bytes`);
  }

  // Short TMPDIR so Unix domain sockets stay well under Linux's 107-byte limit.
  const shortTmp = mkdtempSync('/tmp/az4a-');
  const anvilLogPath = join(shortTmp, 'anvil.log');
  const nodeLogPath = join(shortTmp, 'node.log');
  const nodeDataDir = join(shortTmp, 'node-data');

  let anvilProc: ChildProcess | undefined;
  let nodeProc: ChildProcess | undefined;
  let adminWallet: EmbeddedWallet | undefined;
  let setupWallet: EmbeddedWallet | undefined;
  let recordingWallet: RecordingEmbeddedWallet | undefined;
  let cleanedUp = false;

  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    killProcessGroup(nodeProc, 'aztec-local-network');
    nodeProc = undefined;
    killProcessGroup(anvilProc, 'aztec-anvil');
    anvilProc = undefined;
    try {
      rmSync(shortTmp, { recursive: true, force: true });
    } catch {
      // ignore
    }
  };

  const onExit = () => cleanup();
  const onSignal = (sig: NodeJS.Signals) => {
    console.warn(`[signal] Received ${sig}, cleaning up...`);
    cleanup();
    process.exit(sig === 'SIGINT' ? 130 : 143);
  };
  process.once('exit', onExit);
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    // 1. Start isolated aztec-anvil.
    const anvilFd = openSync(anvilLogPath, 'a');
    anvilProc = spawn(
      'aztec-anvil',
      ['--host', '127.0.0.1', '--port', String(ANVIL_PORT), '--mnemonic', MNEMONIC],
      {
        detached: true,
        stdio: ['ignore', anvilFd, anvilFd],
        env: { ...process.env, TMPDIR: shortTmp },
      },
    );
    closeSync(anvilFd);
    await waitForHttpReady(
      ANVIL_URL,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      30_000,
      'aztec-anvil',
      anvilProc,
    );
    log(`anvil ready at ${ANVIL_URL} (pid=${anvilProc.pid})`);

    // 2. Start isolated ephemeral Aztec v6.1.0 local network (with --node-debug for L2 time warp).
    const nodeFd = openSync(nodeLogPath, 'a');
    nodeProc = spawn(
      'aztec',
      [
        'start',
        '--local-network',
        '--node-debug',
        '--port',
        String(NODE_PORT),
        '--admin-port',
        String(ADMIN_PORT),
        '--p2p.p2pPort',
        String(P2P_PORT),
        '--l1-rpc-urls',
        ANVIL_URL,
        '--data-directory',
        nodeDataDir,
      ],
      {
        detached: true,
        stdio: ['ignore', nodeFd, nodeFd],
        env: { ...process.env, TMPDIR: shortTmp },
      },
    );
    closeSync(nodeFd);
    log(`starting local network at ${NODE_URL} (pid=${nodeProc.pid}, admin=${ADMIN_PORT}, p2p=${P2P_PORT})...`);
    await waitForHttpReady(
      NODE_URL,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'node_getNodeInfo', params: [] }),
      180_000,
      'aztec-local-network',
      nodeProc,
    );

    const rawNode = createAztecNodeClient(NODE_URL);
    const nodeDebug = createAztecNodeDebugClient(NODE_URL);
    await waitForNode(rawNode);
    const nodeInfo = await rawNode.getNodeInfo();
    log(
      `node ready: version=${nodeInfo.nodeVersion} l1ChainId=${nodeInfo.l1ChainId} rollupVersion=${nodeInfo.rollupVersion}`,
    );
    assert.equal(
      Number(nodeInfo.rollupVersion),
      zkpFixture.bindChainId,
      `rollupVersion mismatch: expected ${zkpFixture.bindChainId}, got ${nodeInfo.rollupVersion}`,
    );

    // Deterministic offchain-agreed §8.10 arbitrary tagging secrets (zero HandshakeRegistry involvement).
    const deployerToAliceLabel = 'aztec-pq-demo/node4a/deployer-to-alice-tag-secret';
    const aliceToBobLabel = 'aztec-pq-demo/node4a/alice-to-bob-tag-secret';
    const deployerToAliceTagSecret = await deriveOffchainTagSecretPoint(deployerToAliceLabel);
    const aliceToBobTagSecret = await deriveOffchainTagSecretPoint(aliceToBobLabel);

    // Deterministic Bob SchnorrAccount credentials from vectors.json.
    const bobSecret = Fr.fromBufferReduce(Buffer.from(vectors.token.bob_secret_hex.replace(/^0x/, ''), 'hex'));
    const bobSigningKey = deriveFq(vectors.token.bob_secret_hex, 'aztec-pq-demo/node2a/bob-signing-key');
    const bobSalt = Fr.fromBufferReduce(createHash('sha256').update('aztec-pq-demo/node2a/bob-salt').digest());

    let aliceAddressForHook: AztecAddress | undefined;
    let bobAddressForHook: AztecAddress | undefined;

    const adminHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          return { type: 'address-derived' };
        }
        if (
          req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          aliceAddressForHook !== undefined &&
          req.recipient.equals(aliceAddressForHook)
        ) {
          return { type: 'arbitrary-secret', secret: deployerToAliceTagSecret };
        }
        throw new Error(
          `Blocked forbidden tagging strategy on admin wallet: mode=${req.deliveryMode} sender=${req.sender} recipient=${req.recipient}`,
        );
      },
    };

    const aliceHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          return { type: 'address-derived' };
        }
        if (
          req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          bobAddressForHook !== undefined &&
          req.recipient.equals(bobAddressForHook)
        ) {
          return { type: 'arbitrary-secret', secret: aliceToBobTagSecret };
        }
        throw new Error(
          `Blocked forbidden tagging strategy on Alice wallet: mode=${req.deliveryMode} sender=${req.sender} recipient=${req.recipient}`,
        );
      },
    };

    // 3. Setup wallet (proverEnabled: false for fast on-chain deployment & seeding).
    adminWallet = await EmbeddedWallet.create(rawNode, {
      ephemeral: true,
      logger: createLogger('node4a:admin'),
      pxe: { proverEnabled: false, hooks: adminHooks },
    });
    const [admin, operator, alice] = await registerInitialLocalNetworkAccountsInWallet(adminWallet);
    aliceAddressForHook = alice;
    log(`initial accounts: admin=${admin} operator=${operator} alice=${alice}`);
    assert.ok(
      Fr.fromHexString(zkpFixture.bindAddress).equals(alice.toField()),
      `Alice address ${alice} MUST match zkpassport fixture.json bindAddress ${zkpFixture.bindAddress}`,
    );

    // Ensure SponsoredFPC is deployed.
    const sponsoredFpcInstance = await getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, {
      salt: new Fr(SPONSORED_FPC_SALT),
    });
    await adminWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    if (!(await rawNode.getContract(sponsoredFpcInstance.address))) {
      await SponsoredFPCContract.deploy(adminWallet, {
        salt: new Fr(SPONSORED_FPC_SALT),
        universalDeploy: true,
      }).send({ from: admin, wait: WAIT });
      log(`SponsoredFPC deployed at ${sponsoredFpcInstance.address}`);
    } else {
      log(`SponsoredFPC pre-deployed at ${sponsoredFpcInstance.address}`);
    }
    const paymentMethod = new SponsoredFeePaymentMethod(sponsoredFpcInstance.address);

    // Deploy Bob's SchnorrAccountContract via setupWallet.
    setupWallet = await EmbeddedWallet.create(rawNode, {
      ephemeral: true,
      logger: createLogger('node4a:bob-setup'),
      pxe: { proverEnabled: false },
    });
    await setupWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    const bobAccount = await setupWallet.createSchnorrAccount(bobSecret, bobSalt, bobSigningKey, 'bob');
    const bob = bobAccount.address;
    bobAddressForHook = bob;
    const bobDeployMethod = await bobAccount.getDeployMethod();
    await bobDeployMethod.send({ from: NO_FROM, fee: { paymentMethod }, wait: WAIT });
    log(`Bob SchnorrAccount deployed at ${bob}`);

    // Deploy canonical TokenContract and mint 1000 privately to Alice via §8.10 arbitrary-secret delivery.
    const tv = vectors.token;
    const tokenDeploy = await TokenContract.deploy(
      adminWallet,
      admin,
      tv.token_name,
      tv.token_symbol,
      tv.token_decimals,
    ).send({ from: admin, wait: WAIT });
    const tokenAddress = tokenDeploy.contract.address;
    const tokenInstance = await rawNode.getContract(tokenAddress);
    assert.ok(tokenInstance, 'TokenContract instance missing from node after deploy');
    const tokenAdmin = TokenContract.at(tokenAddress, adminWallet);

    log(`minting ${tv.initial_balance} ${tv.token_symbol} privately to Alice...`);
    const { receipt: mintReceipt } = await tokenAdmin.methods
      .mint_to_private(alice, BigInt(tv.initial_balance))
      .send({ from: admin, wait: WAIT });
    const mintTxHash = mintReceipt.txHash.toString();
    log(`Token deployed at ${tokenAddress}, minted ${tv.initial_balance} to Alice (tx=${mintTxHash})`);

    const handshakes = await countRecipientRevealingHandshakes(rawNode, [alice, bob, admin]);
    log(`§8.10 recipient-revealing handshakes (Alice+Bob+Admin): ${handshakes}`);
    assert.equal(handshakes, 0, `§8.10 violation: found ${handshakes} handshake announcements!`);

    // Load ZKPassport artifacts & deploy registry + credentials.
    const registryArtifact = loadContractArtifact(
      JSON.parse(
        readFileSync(
          join(ZKP_CONTRACT_ROOT, 'registry_target/zkpassport_registry_contract-ZKPassportRegistry.json'),
          'utf8',
        ),
      ) as NoirCompiledContract,
    );
    const credentialsArtifact = loadContractArtifact(
      JSON.parse(
        readFileSync(
          join(ZKP_CONTRACT_ROOT, 'target/zkpassport_credentials_contract-ZKPassportCredentials.json'),
          'utf8',
        ),
      ) as NoirCompiledContract,
    );

    const { contract: registry } = await Contract.deploy(
      adminWallet,
      registryArtifact,
      [admin, operator, MODE_VALID_WITHIN_WINDOW, VALIDITY_WINDOW],
      undefined,
      { salt: LOCAL_NETWORK_REGISTRY_SALT, universalDeploy: true },
    ).send({ from: admin, wait: WAIT });
    assert.equal(
      registry.address.toString().toLowerCase(),
      EXPECTED_LOCAL_REGISTRY,
      `ZKPassportRegistry address ${registry.address} != expected ${EXPECTED_LOCAL_REGISTRY}`,
    );
    log(`ZKPassportRegistry deployed at canonical ${registry.address}`);

    const { contract: credentials } = await Contract.deploy(
      adminWallet,
      credentialsArtifact,
      [FIXTURE_DOMAIN, FIXTURE_SCOPE],
    ).send({ from: admin, wait: WAIT });
    log(`ZKPassportCredentials deployed at ${credentials.address}`);

    // Seed ZKPassportRegistry.
    const circuitVersion = Fr.fromHexString(zkpFixture.circuitVersionPacked);
    const validFrom = BigInt(zkpFixture.nowTimestamp) - 100n;
    await registry.methods
      .update_root(
        REGISTRY_CERTIFICATE,
        Fr.fromHexString(zkpFixture.certificateRegistryRoot),
        0n,
        validFrom,
      )
      .send({ from: operator, wait: WAIT });
    await registry.methods
      .update_root(
        REGISTRY_CIRCUIT,
        Fr.fromHexString(zkpFixture.circuitRegistryRoot),
        0n,
        validFrom,
      )
      .send({ from: operator, wait: WAIT });
    await registry.methods
      .add_accepted_vk(circuitVersion, Fr.fromHexString(zkpFixture.vkeyHashBB))
      .send({ from: admin, wait: WAIT });
    await registry.methods
      .set_version_status(circuitVersion, true)
      .send({ from: admin, wait: WAIT });

    // Warp L2 time past 24h DelayedPublicMutable delay and into fixture's freshness window.
    const latestBeforeWarp = await rawNode.getBlockData('latest');
    assert.ok(latestBeforeWarp, 'Missing latest block before warp');
    const beforeTs = BigInt(latestBeforeWarp.header.globalVariables.timestamp);
    const targetTs = BigInt(zkpFixture.nowTimestamp) + DELAY + 120n;
    const bump = targetTs > beforeTs ? targetTs - beforeTs : DELAY + 120n;
    await nodeDebug.warpL2TimeAtLeastBy(Number(bump));
    const latestAfterWarp = await rawNode.getBlockData('latest');
    assert.ok(latestAfterWarp, 'Missing latest block after warp');
    const afterTs = BigInt(latestAfterWarp.header.globalVariables.timestamp);
    log(`L2 timestamp warped: ${beforeTs} -> ${afterTs} (+${afterTs - beforeTs}s)`);

    const vkAcceptedRaw = await registry.methods
      .is_vk_accepted(circuitVersion, Fr.fromHexString(zkpFixture.vkeyHashBB))
      .simulate({ from: admin });
    const vkAccepted = Boolean((vkAcceptedRaw as { result?: unknown })?.result ?? vkAcceptedRaw);
    assert.equal(vkAccepted, true, 'VK not accepted after warp — DelayedPublicMutable did not activate');

    // Compute deterministic EthSigClaim instance (private-function-only, never needs on-chain deploy).
    const ethSigClaimInstance = await getContractInstanceFromInstantiationParams(EthSigClaimContractArtifact, {
      salt: ETH_SIG_CLAIM_SALT,
      publicKeys: PublicKeys.default(),
      deployer: AztecAddress.ZERO,
    });
    log(`EthSigClaim deterministic address: ${ethSigClaimInstance.address}`);

    // Grab exact contract instances from the chain (post-deploy).
    const registryInstance = await rawNode.getContract(registry.address);
    const credentialsInstance = await rawNode.getContract(credentials.address);
    assert.ok(registryInstance, 'ZKPassportRegistry instance missing from node');
    assert.ok(credentialsInstance, 'ZKPassportCredentials instance missing from node');

    // Stop setup wallets so only the clean recording wallet talks to the chain from here.
    await setupWallet.stop();
    setupWallet = undefined;
    await adminWallet.stop();
    adminWallet = undefined;

    // 4. Freeze anchor block & pre-populate V6Snapshot with full chain state (blocks 1..anchor).
    const tips = await rawNode.getChainTips();
    const anchorBlockNumber = tips.proposed.number;
    const anchorBlockData = await rawNode.getBlockData(anchorBlockNumber);
    assert.ok(anchorBlockData, `Missing blockData for anchor block ${anchorBlockNumber}`);
    log(
      `FREEZING anchor block #${anchorBlockNumber} hash=${anchorBlockData.blockHash} timestamp=${anchorBlockData.header.globalVariables.timestamp}`,
    );

    const [
      worldStateSyncStatus,
      protocolContractAddresses,
      l1ContractAddresses,
      l1Constants,
      currentMinFees,
      predictedMinFees,
      maxPriorityFees,
      allowedPublicSetup,
      syncedL2SlotNumber,
      syncedL2EpochNumber,
      syncedL1Timestamp,
    ] = await Promise.all([
      rawNode.getWorldStateSyncStatus(),
      rawNode.getProtocolContractAddresses(),
      rawNode.getL1ContractAddresses(),
      rawNode.getL1Constants(),
      rawNode.getCurrentMinFees(),
      rawNode.getPredictedMinFees(),
      rawNode.getMaxPriorityFees(),
      rawNode.getAllowedPublicSetup(),
      rawNode.getSyncedL2SlotNumber(),
      rawNode.getSyncedL2EpochNumber(),
      rawNode.getSyncedL1Timestamp(),
    ]);

    const snapshot: V6Snapshot = {
      version: 1,
      nodeInfo: toSnapshotJson(nodeInfo),
      chainTips: toSnapshotJson(tips),
      worldStateSyncStatus: toSnapshotJson(worldStateSyncStatus),
      protocolContractAddresses: toSnapshotJson(protocolContractAddresses),
      l1ContractAddresses: toSnapshotJson(l1ContractAddresses),
      l1Constants: toSnapshotJson(l1Constants),
      currentMinFees: toSnapshotJson(currentMinFees),
      predictedMinFees: toSnapshotJson(predictedMinFees) as unknown[],
      maxPriorityFees: toSnapshotJson(maxPriorityFees),
      allowedPublicSetup: toSnapshotJson(allowedPublicSetup) as unknown[],
      syncedL2SlotNumber: syncedL2SlotNumber !== undefined ? Number(syncedL2SlotNumber) : undefined,
      syncedL2EpochNumber: syncedL2EpochNumber !== undefined ? Number(syncedL2EpochNumber) : undefined,
      syncedL1Timestamp: syncedL1Timestamp !== undefined ? syncedL1Timestamp.toString() : undefined,
      blockHeaders: {},
      blockData: {},
      blocks: {},
      publicStorage: {},
      noteHashWitnesses: {},
      nullifierWitnesses: {},
      lowNullifierWitnesses: {},
      publicDataWitnesses: {},
      archiveWitnesses: {},
      archiveWitnessesAtArchive: {},
      l1ToL2MessageWitnesses: {},
      l1ToL2MessageIndexes: {},
      leafIndexes: {},
      contractInstances: {},
      contractClasses: {},
      privateLogsByTag: {},
      publicLogsByTag: {},
      txReceipts: {},
    };

    const { node: recordingNode, rpcCalls, indexBlock } = createRecordingNodeProxy(
      rawNode,
      snapshot,
      anchorBlockNumber,
    );

    // Pre-cache every block 1..anchorBlockNumber (with transactions) so offline PXE sync has complete history.
    log(`caching blocks 1..${anchorBlockNumber} (includeTransactions=true)...`);
    for (let b = 1; b <= anchorBlockNumber; b++) {
      const blk = await rawNode.getBlock(b as BlockNumber, { includeTransactions: true });
      if (blk) {
        snapshot.blocks![String(b)] = toSnapshotJson(blk);
        snapshot.blockHeaders[String(b)] = toSnapshotJson(blk.header);
        snapshot.blockData![String(b)] = toSnapshotJson({
          header: blk.header,
          archive: blk.archive,
          blockHash: blk.hash,
          checkpointNumber: blk.checkpointNumber,
          indexWithinCheckpoint: blk.indexWithinCheckpoint,
        });
        indexBlock(b, blk.hash.toString(), blk.archive.root.toString());
      }
    }
    // Verify our cached metadata parses cleanly.
    BlockDataSchema.parse(snapshot.blockData![String(anchorBlockNumber)]);
    BlockResponseSchema.parse(snapshot.blocks![String(anchorBlockNumber)]);

    // 5. Boot a fresh proving PXE wrapped around the recording proxy and prove all 3 scenarios WITHOUT sending!
    log('booting fresh proving EmbeddedWallet over RecordingProxy...');
    recordingWallet = (await RecordingEmbeddedWallet.create(recordingNode, {
      ephemeral: true,
      logger: createLogger('node4a:record'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
    })) as RecordingEmbeddedWallet;

    // Register Alice (exact test account #2, schnorr_initializerless).
    const aliceMgr = await recordingWallet.createSchnorrInitializerlessAccount(
      INITIAL_TEST_SECRET_KEYS[2],
      INITIAL_TEST_ACCOUNT_SALTS[2],
      INITIAL_TEST_SIGNING_KEYS[2],
      'alice',
    );
    assert.ok(aliceMgr.address.equals(alice), 'Recording Alice address mismatch');

    // Register all contracts + Alice's tagging secret source for deployer -> Alice mint discovery.
    await recordingWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    await recordingWallet.registerContract(tokenInstance, TokenContract.artifact);
    await recordingWallet.registerContract(ethSigClaimInstance, EthSigClaimContractArtifact);
    await recordingWallet.registerContract(registryInstance, registryArtifact);
    await recordingWallet.registerContract(credentialsInstance, credentialsArtifact);
    await recordingWallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: alice,
      secret: deployerToAliceTagSecret,
    });

    // Also pre-cache getContract(bob) and mint tx receipt just in case offline verification inspects them.
    await recordingNode.getContract(bob);
    await recordingNode.getTxReceipt(mintReceipt.txHash);

    // Sync & check Alice's initial balance of 1000.
    const tokenAlice = TokenContract.at(tokenAddress, recordingWallet);
    const aliceBal = extractScalar(
      await tokenAlice.methods.balance_of_private(alice).simulate({ from: alice }),
    );
    log(`recordingWallet Alice initial balance: ${aliceBal}`);
    assert.equal(aliceBal, BigInt(tv.initial_balance), `Expected balance ${tv.initial_balance}, got ${aliceBal}`);

    // Scenario 1: Token::transfer(bob, 250) — prove only (DO NOT send!), validate with realNode.isValidTx.
    log(`recording Scenario 1: Token::transfer(bob, ${tv.default_transfer_amount}) (proveOnly + SponsoredFPC)...`);
    const tokenPayload = await tokenAlice.methods
      .transfer(bob, BigInt(tv.default_transfer_amount))
      .request();
    const s1 = await recordingWallet.proveOnly(tokenPayload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s1.tx.data.feePayer.equals(sponsoredFpcInstance.address), `S1 feePayer mismatch: ${s1.tx.data.feePayer}`);
    const s1Valid = await rawNode.isValidTx(s1.tx, { isSimulation: false });
    assert.equal(s1Valid.result, 'valid', `S1 rejected by realNode.isValidTx: ${JSON.stringify(s1Valid)}`);
    const s1Gates = await recordingWallet.profilePayload(tokenPayload, { from: alice, fee: { paymentMethod } });
    log(`  Scenario 1 proved in ${s1.proveWallMs}ms (fields=${s1.tx.chonkProof.fields.length}, feePayer=${s1.tx.data.feePayer}, isValidTx=valid, gates=${s1Gates.totalGates} across ${s1Gates.circuitsCount} circuits)`);

    // Scenario 2: EthSigClaim::claim_with_eth_sig (vectors.json) — prove only (DO NOT send!), validate with realNode.isValidTx.
    log('recording Scenario 2: EthSigClaim::claim_with_eth_sig (proveOnly + SponsoredFPC)...');
    const claimAlice = EthSigClaimContract.at(ethSigClaimInstance.address, recordingWallet);
    const ev = vectors.eth_sig;
    const claimPayload = await claimAlice.methods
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
    const s2 = await recordingWallet.proveOnly(claimPayload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s2.tx.data.feePayer.equals(sponsoredFpcInstance.address), `S2 feePayer mismatch: ${s2.tx.data.feePayer}`);
    const s2Valid = await rawNode.isValidTx(s2.tx, { isSimulation: false });
    assert.equal(s2Valid.result, 'valid', `S2 rejected by realNode.isValidTx: ${JSON.stringify(s2Valid)}`);
    const s2Gates = await recordingWallet.profilePayload(claimPayload, { from: alice, fee: { paymentMethod } });
    log(`  Scenario 2 proved in ${s2.proveWallMs}ms (fields=${s2.tx.chonkProof.fields.length}, feePayer=${s2.tx.data.feePayer}, isValidTx=valid, gates=${s2Gates.totalGates} across ${s2Gates.circuitsCount} circuits)`);

    // Also record get_claim_count utility call so offline UI can query it too.
    const initialClaimCount = extractScalar(
      await claimAlice.methods.get_claim_count(alice).simulate({ from: alice }),
    );
    assert.equal(initialClaimCount, 0n, 'Expected initial EthSigClaim count == 0');

    // Scenario 3: ZKPassportCredentials::claim_age_18 (fixture.json capsule) — prove only (DO NOT send!), validate with realNode.isValidTx.
    log('recording Scenario 3: ZKPassportCredentials::claim_age_18 (proveOnly + SponsoredFPC)...');
    const credsAlice = await Contract.at(credentials.address, credentialsArtifact, recordingWallet);
    const capsuleBlob = assembleProofCapsule(zkpFixture);
    const capsule = new Capsule(credentials.address, PROOF_CAPSULE_SLOT, capsuleBlob, alice);
    const zkpPayload = await credsAlice.methods
      .claim_age_18(registry.address, alice)
      .with({ capsules: [capsule] })
      .request();
    const s3 = await recordingWallet.proveOnly(zkpPayload, {
      from: alice,
      fee: { paymentMethod },
    });
    assert.ok(s3.tx.data.feePayer.equals(sponsoredFpcInstance.address), `S3 feePayer mismatch: ${s3.tx.data.feePayer}`);
    const s3Valid = await rawNode.isValidTx(s3.tx, { isSimulation: false });
    assert.equal(s3Valid.result, 'valid', `S3 rejected by realNode.isValidTx: ${JSON.stringify(s3Valid)}`);
    const s3Gates = await recordingWallet.profilePayload(zkpPayload, { from: alice, fee: { paymentMethod } });
    log(`  Scenario 3 proved in ${s3.proveWallMs}ms (fields=${s3.tx.chonkProof.fields.length}, feePayer=${s3.tx.data.feePayer}, isValidTx=valid, gates=${s3Gates.totalGates} across ${s3Gates.circuitsCount} circuits)`);

    // Also record has_credential utility call.
    const initialHasCredRaw = await credsAlice.methods.has_credential(alice).simulate({ from: alice });
    const initialHasCred = Boolean((initialHasCredRaw as { result?: unknown })?.result ?? initialHasCredRaw);
    assert.equal(initialHasCred, false, 'Expected initial has_credential(alice) == false');

    // Verify anchor block was NEVER mutated!
    const postTips = await rawNode.getChainTips();
    assert.equal(
      postTips.proposed.number,
      anchorBlockNumber,
      `Chain mutated during recording! anchor=${anchorBlockNumber} post=${postTips.proposed.number}`,
    );
    log(`anchor block verified immutable at #${anchorBlockNumber}`);

    // Confirm OfflineAztecNode accepts our snapshot object strictly.
    new OfflineAztecNode(snapshot);

    // Record counts of captured snapshot buckets.
    const bucketCounts = {
      blockHeaders: Object.keys(snapshot.blockHeaders).length,
      blockData: Object.keys(snapshot.blockData ?? {}).length,
      blocks: Object.keys(snapshot.blocks ?? {}).length,
      publicStorage: Object.keys(snapshot.publicStorage).length,
      noteHashWitnesses: Object.keys(snapshot.noteHashWitnesses).length,
      nullifierWitnesses: Object.keys(snapshot.nullifierWitnesses).length,
      lowNullifierWitnesses: Object.keys(snapshot.lowNullifierWitnesses).length,
      publicDataWitnesses: Object.keys(snapshot.publicDataWitnesses).length,
      archiveWitnesses: Object.keys(snapshot.archiveWitnesses).length,
      archiveWitnessesAtArchive: Object.keys(snapshot.archiveWitnessesAtArchive ?? {}).length,
      l1ToL2MessageWitnesses: Object.keys(snapshot.l1ToL2MessageWitnesses).length,
      l1ToL2MessageIndexes: Object.keys(snapshot.l1ToL2MessageIndexes ?? {}).length,
      leafIndexes: Object.keys(snapshot.leafIndexes ?? {}).length,
      contractInstances: Object.keys(snapshot.contractInstances).length,
      contractClasses: Object.keys(snapshot.contractClasses).length,
      privateLogsByTag: Object.keys(snapshot.privateLogsByTag).length,
      publicLogsByTag: Object.keys(snapshot.publicLogsByTag).length,
      txReceipts: Object.keys(snapshot.txReceipts ?? {}).length,
    };

    const serializeInstance = (inst: typeof tokenInstance, extra: Record<string, unknown>) => ({
      ...toSnapshotJson(inst) as Record<string, unknown>,
      ...extra,
    });

    // Attach demo metadata directly onto the snapshot JSON (OfflineAztecNode ignores extra keys).
    const fullSnapshot = {
      ...snapshot,
      demo: {
        generatedAt: new Date().toISOString(),
        anchorBlockNumber,
        anchorBlockHash: anchorBlockData.blockHash.toString(),
        anchorTimestamp: anchorBlockData.header.globalVariables.timestamp.toString(),
        nodeVersion: nodeInfo.nodeVersion,
        rollupVersion: nodeInfo.rollupVersion,
        l1ChainId: nodeInfo.l1ChainId,
        profiledGates: {
          token: s1Gates,
          eth_sig: s2Gates,
          zkpassport: s3Gates,
        },
        accounts: {
          admin: {
            type: 'schnorr_initializerless',
            address: admin.toString(),
            secret: INITIAL_TEST_SECRET_KEYS[0].toString(),
            salt: INITIAL_TEST_ACCOUNT_SALTS[0].toString(),
            signingKey: INITIAL_TEST_SIGNING_KEYS[0].toString(),
          },
          operator: {
            type: 'schnorr_initializerless',
            address: operator.toString(),
            secret: INITIAL_TEST_SECRET_KEYS[1].toString(),
            salt: INITIAL_TEST_ACCOUNT_SALTS[1].toString(),
            signingKey: INITIAL_TEST_SIGNING_KEYS[1].toString(),
          },
          alice: {
            type: 'schnorr_initializerless',
            address: alice.toString(),
            secret: INITIAL_TEST_SECRET_KEYS[2].toString(),
            salt: INITIAL_TEST_ACCOUNT_SALTS[2].toString(),
            signingKey: INITIAL_TEST_SIGNING_KEYS[2].toString(),
          },
          bob: {
            type: 'schnorr',
            address: bob.toString(),
            secret: bobSecret.toString(),
            salt: bobSalt.toString(),
            signingKey: bobSigningKey.toString(),
          },
        },
        taggingSecrets: {
          deployerToAlice: {
            label: deployerToAliceLabel,
            point: {
              x: deployerToAliceTagSecret.x.toString(),
              y: deployerToAliceTagSecret.y.toString(),
              isInfinite: deployerToAliceTagSecret.isInfinite,
            },
          },
          aliceToBob: {
            label: aliceToBobLabel,
            point: {
              x: aliceToBobTagSecret.x.toString(),
              y: aliceToBobTagSecret.y.toString(),
              isInfinite: aliceToBobTagSecret.isInfinite,
            },
          },
        },
        contracts: {
          sponsoredFpc: serializeInstance(sponsoredFpcInstance, {
            salt: new Fr(SPONSORED_FPC_SALT).toString(),
            artifactFile: 'artifacts/SponsoredFPC.json',
          }),
          token: serializeInstance(tokenInstance, {
            name: tv.token_name,
            symbol: tv.token_symbol,
            decimals: tv.token_decimals,
            constructorArgs: [admin.toString(), tv.token_name, tv.token_symbol, tv.token_decimals],
            initialBalance: String(tv.initial_balance),
            defaultTransferAmount: String(tv.default_transfer_amount),
            artifactFile: 'artifacts/Token.json',
          }),
          ethSigClaim: serializeInstance(ethSigClaimInstance, {
            salt: ETH_SIG_CLAIM_SALT.toString(),
            privateOnly: true,
            artifactFile: 'artifacts/EthSigClaim.json',
          }),
          zkpassportRegistry: serializeInstance(registryInstance, {
            salt: LOCAL_NETWORK_REGISTRY_SALT.toString(),
            universalDeploy: true,
            constructorArgs: [admin.toString(), operator.toString(), MODE_VALID_WITHIN_WINDOW, VALIDITY_WINDOW.toString()],
            artifactFile: 'artifacts/ZKPassportRegistry.json',
          }),
          zkpassportCredentials: serializeInstance(credentialsInstance, {
            domain: FIXTURE_DOMAIN_STR,
            domainHash: FIXTURE_DOMAIN.toString(),
            scope: FIXTURE_SCOPE.toString(),
            constructorArgs: [FIXTURE_DOMAIN.toString(), FIXTURE_SCOPE.toString()],
            devMode: false,
            artifactFile: 'artifacts/ZKPassportCredentials.json',
          }),
        },
        artifacts: artifactStats,
        aliceInitialTokenState: {
          balance: String(tv.initial_balance),
          mintTxHash,
          deliveryMode: 'MessageDelivery::onchain_unconstrained() via arbitrary-secret (deployer->alice) + address-derived (self change)',
          recipientRevealingHandshakes: handshakes,
        },
        ethSig: {
          ...ev,
        },
        zkpassport: {
          ...zkpFixture,
          capsuleSlot: PROOF_CAPSULE_SLOT.toString(),
          registryCertificateId: REGISTRY_CERTIFICATE.toString(),
          registryCircuitId: REGISTRY_CIRCUIT.toString(),
          delaySeconds: DELAY.toString(),
          validityWindowSeconds: VALIDITY_WINDOW.toString(),
          modeValidWithinWindow: MODE_VALID_WITHIN_WINDOW,
        },
        recordingStats: {
          buckets: bucketCounts,
          rpcCalls,
          recordingProveWallMs: {
            tokenTransfer250: s1.proveWallMs,
            ethSigClaim: s2.proveWallMs,
            zkpassportClaimAge18: s3.proveWallMs,
          },
        },
      },
    };

    // Save compact (non-prettified) JSON for smaller browser download.
    await saveSnapshot(SNAPSHOT_OUT_PATH, fullSnapshot as unknown as V6Snapshot, false);
    const snapshotBytes = statSync(SNAPSHOT_OUT_PATH).size;
    log(`saved snapshot to ${SNAPSHOT_OUT_PATH} (${snapshotBytes.toLocaleString()} bytes)`);
    log(`bucket counts: ${JSON.stringify(bucketCounts)}`);
  } finally {
    await recordingWallet?.stop().catch(() => {});
    await setupWallet?.stop().catch(() => {});
    await adminWallet?.stop().catch(() => {});
    cleanup();
    process.off('exit', onExit);
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }

  // Explicitly confirm all ephemeral ports are closed after shutdown.
  const ports = [NODE_PORT, ANVIL_PORT, ADMIN_PORT, P2P_PORT];
  const portStates = await waitForPortsClosed(ports);
  log(`ports after shutdown (true=open, false=closed): ${JSON.stringify(portStates)}`);
  const stillOpen = Object.entries(portStates)
    .filter(([, open]) => open)
    .map(([p]) => Number(p));
  assert.equal(stillOpen.length, 0, `Ephemeral ports still open after shutdown: ${stillOpen.join(', ')}`);
  log('DONE! Snapshot generated and ephemeral network completely shut down.');
}

main().catch((err) => {
  console.error('[FATAL]', err);
  process.exit(1);
});
