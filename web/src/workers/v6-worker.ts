/// <reference lib="webworker" />
import { Buffer } from 'buffer';

// Ensure global Buffer exists before any Aztec module evaluates.
if (typeof (globalThis as { Buffer?: typeof Buffer }).Buffer === 'undefined') {
  (globalThis as { Buffer?: typeof Buffer }).Buffer = Buffer;
}

import { Barretenberg, BarretenbergSync } from '@aztec-foundation/bb.js';
import { loadContractArtifact, type ContractArtifact, type NoirCompiledContract } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { Contract } from '@aztec-labs/aztec.js/contracts';
import type { FeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { Capsule } from '@aztec-labs/aztec.js/tx';
import type { SendOptions } from '@aztec-labs/aztec.js/wallet';
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254';
import { Point } from '@aztec-labs/foundation/curves/grumpkin';
import { createLogger } from '@aztec-labs/foundation/log';
import { MemoryAztecKVStore } from '../lib/memory-kv-store';
import { LazyArtifactProvider } from '@aztec-labs/noir-protocol-circuits-types/client/lazy';
import type { ExecutionHooks, PXE, TaggingSecretStrategy } from '@aztec-labs/pxe/client/lazy';
import { ContractInstanceWithAddressSchema } from '@aztec-labs/stdlib/contract';
import { OnchainDeliveryMode } from '@aztec-labs/stdlib/logs';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { type ExecutionPayload, mergeExecutionPayloads, Tx } from '@aztec-labs/stdlib/tx';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { get as idbGet, set as idbSet } from 'idb-keyval';
import { OfflineAztecNode, deserializeSnapshot, type V6Snapshot } from '../lib/offline-node';
import type {
  ScenarioId,
  SnapshotDemoMetadata,
  V6WorkerMessage,
  V6WorkerRequest,
} from '../types';

const ctx = self as unknown as DedicatedWorkerGlobalScope;

// Minimal verified CRS sizes across all 3 v6 scenarios (largest circuit:
// private_kernel_init_4 = 99,512 gates < 2^17 = 131,072).
const BN254_G1_POINTS = 131_072; // 2^17
const BN254_G1_COMPRESSED_BYTES = BN254_G1_POINTS * 32; // 4 MiB
const BN254_G1_UNCOMPRESSED_BYTES = BN254_G1_POINTS * 64; // 8 MiB
const BN254_G2_BYTES = 128;
const GRUMPKIN_POINTS = 32_768; // 2^15
const GRUMPKIN_BYTES = GRUMPKIN_POINTS * 64; // 2 MiB

const IDB_KEY_G1 = 'aztecDemo_g1_131072';
const IDB_KEY_G2 = 'aztecDemo_g2';
const IDB_KEY_GRUMPKIN = 'aztecDemo_grumpkin_32768';

const rootLogger = createLogger('web:v6-worker');
let activeBaseUrl = new URL('../', self.location.href).href;

function resolveAsset(relPath: string): string {
  return new URL(relPath, activeBaseUrl).href;
}

interface SnapshotBundle {
  snapshot: V6Snapshot;
  demo: SnapshotDemoMetadata;
}

interface WarmContext {
  bb: Barretenberg;
  threads: number;
  bundle: SnapshotBundle;
  tokenArtifact: ContractArtifact;
  wallet: OfflineBrowserWallet;
  alice: AztecAddress;
  bobAddress: AztecAddress;
  fpcAddress: AztecAddress;
  tokenAddress: AztecAddress;
  ethSigAddress: AztecAddress;
  registryAddress: AztecAddress;
  credsAddress: AztecAddress;
}

interface ChonkObserver {
  onStart: (total: number) => void;
  onCircuitStart: (idx: number, total: number, name: string) => void;
  onCircuitDone: (doneCount: number, total: number, name: string) => void;
  onFinalize: () => void;
}

let snapshotPromise: Promise<SnapshotBundle> | null = null;
const artifactCache = new Map<string, Promise<ContractArtifact>>();
const registeredScenarios = new Map<ScenarioId, Promise<void>>();
let ethSigArtifactRef: ContractArtifact | null = null;
let credsArtifactRef: ContractArtifact | null = null;

let bbPromise: Promise<{ bb: Barretenberg; threads: number }> | null = null;
let protocolWarmPromise: Promise<void> | null = null;
let warmContextPromise: Promise<WarmContext> | null = null;
let warmReady = false;
let chonkHooksInstalled = false;
let activeChonkObserver: ChonkObserver | null = null;
const lastTxBuffers = new Map<ScenarioId, Uint8Array>();

function post(msg: V6WorkerMessage): void {
  ctx.postMessage(msg);
}

function describeCircuit(name: string, idx1Based: number, total: number): string {
  const prefix = `Folding circuit ${idx1Based} of ${total}`;
  if (name.includes('SchnorrInitializerlessAccount') || name.includes('entrypoint')) {
    return `${prefix} — verifying your account signature`;
  }
  if (name.includes('SponsoredFPC') || name.includes('sponsor_unconditionally')) {
    return `${prefix} — attaching sponsored fee payment`;
  }
  if (name.includes('Token') || name.includes('transfer')) {
    return `${prefix} — proving private token transfer`;
  }
  if (name.includes('EthSigClaim') || name.includes('eth_sig')) {
    return `${prefix} — proving Ethereum secp256k1 signature`;
  }
  if (name.includes('ZKPassportCredentials') || name.includes('claim_age')) {
    return `${prefix} — checking passport age claim`;
  }
  if (name.includes('ZKPassportRegistry') || name.includes('assert_proof_valid')) {
    return `${prefix} — recursively verifying passport proof`;
  }
  if (name.includes('private_kernel_init')) {
    return `${prefix} — combining contract calls in the privacy kernel`;
  }
  if (name.includes('private_kernel_reset') || name.includes('reset_tail')) {
    return `${prefix} — sealing private notes and nullifiers`;
  }
  if (name.includes('hiding_kernel') || name.includes('HidingKernel')) {
    return `${prefix} — hiding transaction metadata`;
  }
  return `${prefix}…`;
}

function witnessMessageFor(scenario: ScenarioId): string {
  if (scenario === 'token') {
    return 'Executing the private token transfer and computing circuit witnesses';
  }
  if (scenario === 'eth_sig') {
    return 'Executing the Ethereum signature check and computing circuit witnesses';
  }
  return 'Executing the zkPassport age check and computing circuit witnesses';
}

function installChonkHooks(bb: Barretenberg): void {
  if (chonkHooksInstalled) return;
  chonkHooksInstalled = true;

  let circuitIdx = 0;
  let totalCircuits = 0;
  let currentCircuitName = '';

  const origStart = bb.chonkStart.bind(bb);
  const origLoad = bb.chonkLoad.bind(bb);
  const origAccumulate = bb.chonkAccumulate.bind(bb);
  const origProve = bb.chonkProve.bind(bb);

  bb.chonkStart = async (cmd) => {
    circuitIdx = 0;
    totalCircuits = cmd.kinds.length;
    currentCircuitName = '';
    activeChonkObserver?.onStart(totalCircuits);
    return origStart(cmd);
  };

  bb.chonkLoad = async (cmd) => {
    currentCircuitName = cmd.circuit?.name ?? `circuit_${circuitIdx}`;
    activeChonkObserver?.onCircuitStart(circuitIdx, totalCircuits, currentCircuitName);
    return origLoad(cmd);
  };

  bb.chonkAccumulate = async (cmd) => {
    const res = await origAccumulate(cmd);
    circuitIdx += 1;
    activeChonkObserver?.onCircuitDone(circuitIdx, totalCircuits, currentCircuitName);
    return res;
  };

  bb.chonkProve = async (cmd) => {
    activeChonkObserver?.onFinalize();
    return origProve(cmd);
  };
}

async function getBbWasmMemoryBytes(bb: Barretenberg): Promise<number | null> {
  try {
    const anyBb = bb as unknown as {
      backend?: { wasm?: { memSize?: () => Promise<number> | number } };
    };
    const wasm = anyBb.backend?.wasm;
    if (wasm && typeof wasm.memSize === 'function') {
      const size = await wasm.memSize();
      if (typeof size === 'number' && Number.isFinite(size) && size > 0) {
        return size;
      }
    }
  } catch {
    // fallback below
  }
  try {
    const perf = performance as Performance & { memory?: { usedJSHeapSize?: number } };
    if (perf.memory && typeof perf.memory.usedJSHeapSize === 'number') {
      return perf.memory.usedJSHeapSize;
    }
  } catch {
    // ignore
  }
  return null;
}

class OfflineBrowserWallet extends EmbeddedWallet {
  getPxe(): PXE {
    return this.pxe;
  }

  /**
   * Direct prove path matching rolling.chat: skips the redundant
   * `simulateViaEntrypoint` gas-estimation pre-pass and goes straight to
   * `this.pxe.proveTx(...)` with the node's per-tx admission gas limits.
   */
  async proveDirect(
    executionPayload: ExecutionPayload,
    opts: Omit<SendOptions<undefined>, 'wait'> & {
      fee?: SendOptions<undefined>['fee'] & { paymentMethod?: FeePaymentMethod };
    },
    onProveStart: () => void,
  ): Promise<{ tx: Tx; proveTxMs: number; chonkProveMs: number | null }> {
    const feeExecutionPayload = await opts.fee?.paymentMethod?.getExecutionPayload();
    const mergedPayload = feeExecutionPayload
      ? mergeExecutionPayloads([feeExecutionPayload, executionPayload])
      : executionPayload;
    const feeOptions = await this.completeFeeOptions({
      from: opts.from,
      feePayer: mergedPayload.feePayer,
      gasSettings: opts.fee?.gasSettings,
      forEstimation: false,
    });
    const txRequest = await this.createTxExecutionRequestFromPayloadAndFee(
      mergedPayload,
      opts.from,
      feeOptions,
    );
    onProveStart();
    const tProve = performance.now();
    const provenTx = await this.pxe.proveTx(txRequest, {
      scopes: this.scopesFrom(opts.from, opts.additionalScopes ?? [], opts.sendMessagesAs),
      senderForTags: this.senderForTagsFrom(opts.from, opts.sendMessagesAs),
    });
    const proveTxMs = Math.round(performance.now() - tProve);
    const rawProving = (provenTx as { stats?: { timings?: { proving?: number } } }).stats?.timings?.proving;
    const chonkProveMs =
      typeof rawProving === 'number' && Number.isFinite(rawProving) ? Math.round(rawProving) : null;
    const tx = await provenTx.toTx();
    return { tx, proveTxMs, chonkProveMs };
  }
}

function hexToBytes(hex: string, expectedLen?: number): number[] {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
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

function deserializePoint(p: { x: string; y: string; isInfinite: boolean }): Point {
  if (p.isInfinite) return Point.INFINITY;
  return new Point(Fr.fromString(p.x), Fr.fromString(p.y));
}

function assembleProofCapsule(zkp: SnapshotDemoMetadata['zkpassport']): Fr[] {
  return [...zkp.vkeyFields, ...zkp.proof, ...zkp.publicInputs, zkp.circuitVersionPacked].map((h) =>
    Fr.fromHexString(h),
  );
}

async function fetchBinary(relPath: string, expectedBytes?: number): Promise<Uint8Array> {
  const res = await fetch(resolveAsset(relPath));
  if (!res.ok) {
    throw new Error(`Failed to fetch ${relPath}: HTTP ${res.status}`);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    throw new Error(`${relPath} size mismatch: expected ${expectedBytes} bytes, got ${buf.length}`);
  }
  return buf;
}

async function idbGetWithTimeout<T>(key: string, timeoutMs = 1500): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      idbGet<T>(key).catch(() => undefined),
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function detectStaticBbWasmPath(canThread: boolean): Promise<string | undefined> {
  const actualRel = canThread ? 'assets/barretenberg-threads.wasm.gz' : 'assets/barretenberg.wasm.gz';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(resolveAsset(actualRel), {
      method: 'HEAD',
      signal: controller.signal,
    });
    if (res.ok) {
      // bb.js fetchCode inserts `-threads` automatically when shared memory is available.
      return resolveAsset('assets/barretenberg.wasm.gz');
    }
    return undefined;
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

async function loadCrsBuffers(): Promise<{
  g1: Uint8Array;
  g1IsCompressed: boolean;
  g2: Uint8Array;
  grumpkin: Uint8Array;
  grumpkinFromCache: boolean;
}> {
  const [cachedG1, cachedG2, cachedGrumpkin] = await Promise.all([
    idbGetWithTimeout<Uint8Array>(IDB_KEY_G1),
    idbGetWithTimeout<Uint8Array>(IDB_KEY_G2),
    idbGetWithTimeout<Uint8Array>(IDB_KEY_GRUMPKIN),
  ]);

  const g1Hit = cachedG1 instanceof Uint8Array && cachedG1.length === BN254_G1_UNCOMPRESSED_BYTES;
  const g2Hit = cachedG2 instanceof Uint8Array && cachedG2.length === BN254_G2_BYTES;
  const grumpkinHit = cachedGrumpkin instanceof Uint8Array && cachedGrumpkin.length === GRUMPKIN_BYTES;

  const [g1, g2, grumpkin] = await Promise.all([
    g1Hit ? Promise.resolve(cachedG1) : fetchBinary('crs/bn254_g1_compressed.dat', BN254_G1_COMPRESSED_BYTES),
    g2Hit ? Promise.resolve(cachedG2) : fetchBinary('crs/bn254_g2.dat', BN254_G2_BYTES),
    grumpkinHit ? Promise.resolve(cachedGrumpkin) : fetchBinary('crs/grumpkin_g1_v2.flat.dat', GRUMPKIN_BYTES),
  ]);

  return {
    g1,
    g1IsCompressed: !g1Hit,
    g2,
    grumpkin,
    grumpkinFromCache: grumpkinHit,
  };
}

async function ensureBarretenberg(requestedThreads?: number): Promise<{ bb: Barretenberg; threads: number }> {
  if (!bbPromise) {
    bbPromise = (async () => {
      const hw = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 4 : 4;
      const isolated = Boolean((globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated);
      const canThread = isolated && typeof SharedArrayBuffer !== 'undefined';
      const threads = canThread ? Math.max(1, Math.min(requestedThreads ?? hw, 8)) : 1;

      const crsTask = loadCrsBuffers();
      const wasmPath = await detectStaticBbWasmPath(canThread);

      const [bb, , crs] = await Promise.all([
        Barretenberg.initSingleton({
          threads,
          skipSrsInit: true,
          wasmPath,
          logger: (msg: string) => rootLogger.debug(msg),
        }),
        BarretenbergSync.initSingleton({ wasmPath }).catch(() => undefined),
        crsTask,
      ]);

      const srsRes = await bb.srsInitSrs({
        pointsBuf: crs.g1,
        numPoints: BN254_G1_POINTS,
        g2Point: crs.g2,
      });
      await bb.srsInitGrumpkinSrs({
        pointsBuf: crs.grumpkin,
        numPoints: GRUMPKIN_POINTS,
      });

      if (crs.g1IsCompressed && srsRes.pointsBuf.length === BN254_G1_UNCOMPRESSED_BYTES) {
        void idbSet(IDB_KEY_G1, new Uint8Array(srsRes.pointsBuf)).catch(() => {});
        void idbSet(IDB_KEY_G2, crs.g2).catch(() => {});
      }
      if (!crs.grumpkinFromCache) {
        void idbSet(IDB_KEY_GRUMPKIN, crs.grumpkin).catch(() => {});
      }

      installChonkHooks(bb);
      return { bb, threads };
    })().catch((err) => {
      bbPromise = null;
      throw err;
    });
  }
  return bbPromise;
}

function fetchArtifact(relFile: string): Promise<ContractArtifact> {
  let p = artifactCache.get(relFile);
  if (!p) {
    p = (async () => {
      const relPath = `fixtures/${relFile}`;
      const res = await fetch(resolveAsset(relPath));
      if (!res.ok) {
        throw new Error(`Failed to fetch local artifact ${relPath}: HTTP ${res.status}`);
      }
      const raw = (await res.json()) as NoirCompiledContract;
      return loadContractArtifact(raw);
    })().catch((err) => {
      artifactCache.delete(relFile);
      throw err;
    });
    artifactCache.set(relFile, p);
  }
  return p;
}

function ensureSnapshot(): Promise<SnapshotBundle> {
  if (!snapshotPromise) {
    snapshotPromise = (async () => {
      const snapRes = await fetch(resolveAsset('fixtures/v6-snapshot.json'));
      if (!snapRes.ok) {
        throw new Error(`Failed to fetch fixtures/v6-snapshot.json: HTTP ${snapRes.status}`);
      }
      const snapshot = deserializeSnapshot(await snapRes.text());
      const demo = snapshot.demo as SnapshotDemoMetadata | undefined;
      if (!demo) {
        throw new Error('v6-snapshot.json missing `demo` metadata section');
      }
      return { snapshot, demo };
    })().catch((err) => {
      snapshotPromise = null;
      throw err;
    });
  }
  return snapshotPromise;
}

function ensureProtocolArtifactsWarmed(): Promise<void> {
  if (!protocolWarmPromise) {
    protocolWarmPromise = (async () => {
      const provider = new LazyArtifactProvider();
      await Promise.allSettled([
        provider.getCircuitVkByName('HidingKernelToRollup'),
        provider.getClientCircuitArtifactByName('HidingKernelToRollup'),
        provider.getClientCircuitArtifactByName('PrivateKernelInitArtifact'),
        provider.getClientCircuitArtifactByName('PrivateKernelInit3Artifact'),
      ]);
    })();
  }
  return protocolWarmPromise;
}

async function ensureScenarioContracts(warm: WarmContext, scenario: ScenarioId): Promise<void> {
  if (scenario === 'token') return;
  let p = registeredScenarios.get(scenario);
  if (!p) {
    const { demo } = warm.bundle;
    if (scenario === 'eth_sig') {
      p = (async () => {
        const ethSigArt = await fetchArtifact(demo.contracts.ethSigClaim.artifactFile);
        const ethSigInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.ethSigClaim);
        await warm.wallet.registerContract(ethSigInstance, ethSigArt);
        ethSigArtifactRef = ethSigArt;
      })().catch((err) => {
        registeredScenarios.delete('eth_sig');
        throw err;
      });
    } else {
      p = (async () => {
        const [registryArt, credsArt] = await Promise.all([
          fetchArtifact(demo.contracts.zkpassportRegistry.artifactFile),
          fetchArtifact(demo.contracts.zkpassportCredentials.artifactFile),
        ]);
        const registryInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.zkpassportRegistry);
        const credsInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.zkpassportCredentials);
        await warm.wallet.registerContract(registryInstance, registryArt);
        await warm.wallet.registerContract(credsInstance, credsArt);
        credsArtifactRef = credsArt;
      })().catch((err) => {
        registeredScenarios.delete('zkpassport');
        throw err;
      });
    }
    registeredScenarios.set(scenario, p);
  }
  await p;
}

/**
 * Boot Barretenberg + 6 MiB CRS + pure in-memory PXE wallet in parallel
 * (zero sqlite3.wasm, zero IndexedDB transactions that can race with WASM init in Firefox).
 */
async function ensureWarmWallet(requestedThreads?: number): Promise<WarmContext> {
  if (!warmContextPromise) {
    warmContextPromise = (async () => {
      // Kick off Barretenberg + CRS + protocol kernels + snapshot concurrently!
      const bbTask = ensureBarretenberg(requestedThreads);
      const protocolTask = ensureProtocolArtifactsWarmed();
      const snapshotTask = ensureSnapshot();
      const pxeStore = new MemoryAztecKVStore();
      const walletDbStore = new MemoryAztecKVStore();

      // Start booting wallet immediately as soon as snapshot resolves,
      // while Barretenberg & 6 MiB CRS continue loading in parallel!
      const bundle = await snapshotTask;
      const { snapshot, demo } = bundle;

      // Start fetching core Token & FPC artifacts right away (only what initial tab needs).
      const fpcArtTask = fetchArtifact(demo.contracts.sponsoredFpc.artifactFile);
      const tokenArtTask = fetchArtifact(demo.contracts.token.artifactFile);

      const offlineNode = new OfflineAztecNode(snapshot);
      const deployerToAliceTagSecret = deserializePoint(demo.taggingSecrets.deployerToAlice.point);
      const aliceToBobTagSecret = deserializePoint(demo.taggingSecrets.aliceToBob.point);
      const bobAddress = AztecAddress.fromStringUnsafe(demo.accounts.bob.address);

      // Strict aztec-v6 §8.10 non-recipient-revealing tagging hooks.
      const aliceHooks: ExecutionHooks = {
        resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
          if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
            return { type: 'address-derived' };
          }
          if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(bobAddress)) {
            return { type: 'arbitrary-secret', secret: aliceToBobTagSecret };
          }
          throw new Error(
            `Blocked forbidden tagging strategy: mode=${req.deliveryMode} sender=${req.sender} recipient=${req.recipient}`,
          );
        },
      };

      const wallet = (await OfflineBrowserWallet.create(offlineNode, {
        logger: rootLogger,
        walletDb: { store: walletDbStore },
        pxe: {
          store: pxeStore,
          proverEnabled: true,
          autoSync: false,
          hooks: aliceHooks,
        },
      })) as OfflineBrowserWallet;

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

      const fpcInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.sponsoredFpc);
      const tokenInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.token);
      const ethSigInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.ethSigClaim);
      const registryInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.zkpassportRegistry);
      const credsInstance = ContractInstanceWithAddressSchema.parse(demo.contracts.zkpassportCredentials);

      const [fpcArt, tokenArt] = await Promise.all([fpcArtTask, tokenArtTask]);
      await wallet.registerContract(fpcInstance, fpcArt);
      await wallet.registerContract(tokenInstance, tokenArt);
      await wallet.getPxe().registerTaggingSecretSource({
        kind: 'arbitrary-secret',
        recipient: alice,
        secret: deployerToAliceTagSecret,
      });

      // Sync once against the immutable offline snapshot anchor block, while awaiting BB + CRS + kernels.
      const [, { bb, threads }] = await Promise.all([
        wallet.getPxe().sync(),
        bbTask,
        protocolTask,
      ]);

      const warmCtx: WarmContext = {
        bb,
        threads,
        bundle,
        tokenArtifact: tokenArt,
        wallet,
        alice,
        bobAddress,
        fpcAddress: fpcInstance.address,
        tokenAddress: tokenInstance.address,
        ethSigAddress: ethSigInstance.address,
        registryAddress: registryInstance.address,
        credsAddress: credsInstance.address,
      };
      warmReady = true;

      // Lazily register EthSig & zkPassport in the background after Token is ready.
      setTimeout(() => {
        void ensureScenarioContracts(warmCtx, 'eth_sig')
          .then(() => ensureScenarioContracts(warmCtx, 'zkpassport'))
          .catch(() => {});
      }, 50);

      return warmCtx;
    })().catch((err) => {
      warmContextPromise = null;
      warmReady = false;
      throw err;
    });
  }
  return warmContextPromise;
}

async function handleWarmup(requestedThreads?: number): Promise<void> {
  if (warmReady) {
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
    return;
  }
  post({
    type: 'warmup_status',
    ready: false,
    message: 'Preloading…',
  });
  try {
    await ensureWarmWallet(requestedThreads);
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
  } catch (err) {
    console.error('[v6-worker] warmup failed:', err);
    post({
      type: 'warmup_status',
      ready: false,
      message: err instanceof Error ? err.message : String(err),
    });
  }
}

async function verifyTxChonkProof(
  bb: Barretenberg,
  tx: Tx,
): Promise<{ valid: boolean; verifyMs: number; error: string }> {
  const t0 = performance.now();
  try {
    const circuit = tx.data.forPublic ? 'HidingKernelToPublic' : 'HidingKernelToRollup';
    const vk = await new LazyArtifactProvider().getCircuitVkByName(circuit);
    const proofWithPubInputs = tx.chonkProof.attachPublicInputs(tx.data.publicInputs().toFields());
    const fieldsAsBuffers = proofWithPubInputs.fieldsWithPublicInputs.map(
      (f) => new Uint8Array(f.toBuffer()),
    );
    const res = await bb.chonkVerifyFromFields({
      proof: fieldsAsBuffers,
      vk: new Uint8Array(vk.keyAsBytes),
    });
    const verifyMs = performance.now() - t0;
    return {
      valid: res.valid,
      verifyMs,
      error: res.valid ? '' : `Barretenberg chonkVerifyFromFields rejected ${circuit} proof`,
    };
  } catch (err) {
    return {
      valid: false,
      verifyMs: performance.now() - t0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function handleProve(msg: Extract<V6WorkerRequest, { type: 'prove' }>): Promise<void> {
  const { requestId, scenario } = msg;
  try {
    if (!warmReady) {
      post({
        type: 'status',
        requestId,
        scenario,
        phase: 'loading_crs',
        message: 'Finishing background load of Barretenberg and reference string (6 MiB)…',
      });
    }

    const warm = await ensureWarmWallet(msg.threads);
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
    await ensureScenarioContracts(warm, scenario);

    const { bb, threads, bundle, wallet, alice, bobAddress } = warm;
    const { demo } = bundle;

    const details: Record<string, string | number | boolean> = {};
    let payload: ExecutionPayload;

    if (scenario === 'token') {
      const amount = BigInt(msg.token?.amount ?? 250);
      if (amount <= 0n || amount > 1000n) {
        throw new Error(`Transfer amount must be between 1 and 1000 (got ${amount})`);
      }
      const tokenAlice = await Contract.at(warm.tokenAddress, warm.tokenArtifact, wallet);
      payload = await tokenAlice.methods.transfer(bobAddress, amount).request();
      details.amount = amount.toString();
      details.initialBalance = demo.aliceInitialTokenState.balance;
      details.expectedChange = (BigInt(demo.aliceInitialTokenState.balance) - amount).toString();
      details.recipientRevealingHandshakes = 0;
    } else if (scenario === 'eth_sig') {
      const ev = msg.ethSig;
      const art = ethSigArtifactRef ?? (await fetchArtifact(demo.contracts.ethSigClaim.artifactFile));
      const claimAlice = await Contract.at(warm.ethSigAddress, art, wallet);
      const pubXHex = ev ? ev.pubXHex : demo.ethSig.pub_x_hex;
      const pubYHex = ev ? ev.pubYHex : demo.ethSig.pub_y_hex;
      const sigRsHex = ev ? ev.sigRsHex : demo.ethSig.sig_rs_hex;
      const ethAddrHex = ev ? ev.ethAddressHex : demo.ethSig.eth_address_hex;
      const messageStr = ev ? ev.message : demo.ethSig.message;
      const msgBytes = Array.from(new TextEncoder().encode(messageStr));
      const nonce = BigInt(ev ? ev.nonce : demo.ethSig.nonce);

      payload = await claimAlice.methods
        .claim_with_eth_sig(
          hexToBytes(pubXHex, 32),
          hexToBytes(pubYHex, 32),
          hexToBytes(sigRsHex, 64),
          padMessage64(msgBytes),
          msgBytes.length,
          hexToBytes(ethAddrHex, 20),
          nonce,
        )
        .request();
      details.ethAddress = ethAddrHex;
      details.message = messageStr;
      details.nonce = nonce.toString();
      if (ev?.eip191DigestHex) details.eip191Digest = ev.eip191DigestHex;
    } else {
      const art = credsArtifactRef ?? (await fetchArtifact(demo.contracts.zkpassportCredentials.artifactFile));
      const credsAlice = await Contract.at(warm.credsAddress, art, wallet);
      const capsuleBlob = assembleProofCapsule(demo.zkpassport);
      const capsule = new Capsule(
        warm.credsAddress,
        new Fr(BigInt(demo.zkpassport.capsuleSlot)),
        capsuleBlob,
        alice,
      );
      payload = await credsAlice.methods
        .claim_age_18(warm.registryAddress, alice)
        .with({ capsules: [capsule] })
        .request();
      details.circuit = demo.zkpassport.circuit;
      details.bindAddress = demo.zkpassport.bindAddress;
      details.bindChainId = demo.zkpassport.bindChainId;
      details.minAge = demo.zkpassport.ageMinAge ?? 18;
    }

    // Wire live Barretenberg ClientIVC folding updates to the UI progress bar & circuit pipeline.
    let observedTotalCircuits = 0;
    activeChonkObserver = {
      onStart: (total) => {
        observedTotalCircuits = total;
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'fold',
          stageFraction: total > 0 ? 0.04 : 0.1,
          activeCircuitIndex: 0,
          completedCircuits: 0,
          totalCircuits: total,
          message: `Preparing to fold ${total} circuits into a single ClientIVC proof`,
        });
      },
      onCircuitStart: (idx, total, name) => {
        observedTotalCircuits = total;
        const denom = Math.max(1, total);
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'fold',
          stageFraction: Math.max(0.05, idx / denom),
          activeCircuitIndex: idx,
          completedCircuits: idx,
          totalCircuits: total,
          message: describeCircuit(name, Math.min(idx + 1, total), total),
        });
      },
      onCircuitDone: (doneCount, total, name) => {
        observedTotalCircuits = total;
        const denom = Math.max(1, total);
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'fold',
          stageFraction: Math.min(1, doneCount / denom),
          activeCircuitIndex: Math.min(doneCount, total),
          completedCircuits: doneCount,
          totalCircuits: total,
          message: describeCircuit(name, Math.min(doneCount, total), total),
        });
      },
      onFinalize: () => {
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'finalize',
          stageFraction: 0.2,
          completedCircuits: observedTotalCircuits,
          totalCircuits: observedTotalCircuits,
          message: 'Combining all folded circuits into the final zero-knowledge proof',
        });
      },
    };

    const paymentMethod = new SponsoredFeePaymentMethod(warm.fpcAddress);
    const { tx, proveTxMs, chonkProveMs } = await wallet.proveDirect(
      payload,
      { from: alice, fee: { paymentMethod } },
      () => {
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'witness',
          stageFraction: 0.2,
          provingStarted: true,
          message: witnessMessageFor(scenario),
        });
      },
    );
    activeChonkObserver = null;

    // Proving is DONE — stop the prove timer before local verification runs!
    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'verifying',
      stageId: 'finalize',
      stageFraction: 1,
      provingDoneMs: proveTxMs,
      message: 'Proof complete. Checking locally…',
    });

    if (!tx.data.feePayer.equals(warm.fpcAddress)) {
      throw new Error(`Expected SponsoredFPC feePayer ${warm.fpcAddress}, got ${tx.data.feePayer}`);
    }
    const peakWasmBytes = await getBbWasmMemoryBytes(bb);
    const profiled = demo.profiledGates?.[scenario];

    lastTxBuffers.set(scenario, new Uint8Array(tx.toBuffer()));

    const verifyRes = await verifyTxChonkProof(bb, tx);
    if (!verifyRes.valid) {
      throw new Error(`Chonk verification failed: ${verifyRes.error}`);
    }

    const nullifiers = tx.data.getNonEmptyNullifiers().map((f) => f.toString());
    const noteHashes = tx.data.getNonEmptyNoteHashes().map((f) => f.toString());
    const logsCount = tx.data.getNonEmptyPrivateLogs().length;

    post({
      type: 'prove_ok',
      requestId,
      result: {
        scenario,
        proveMs: proveTxMs,
        chonkProveMs,
        totalWallMs: proveTxMs,
        verifyMs: verifyRes.verifyMs,
        proofBytesLen: tx.chonkProof.toBuffer().length,
        compressedProofBytesLen: tx.chonkProof.compressedProof?.length ?? null,
        proofFieldsCount: tx.chonkProof.fields.length,
        peakWasmBytes,
        totalGates: profiled?.totalGates ?? null,
        circuitsCount: profiled?.circuitsCount ?? null,
        circuitBreakdown: profiled?.circuits ?? [],
        nullifiers,
        noteHashes,
        logsCount,
        txHash: tx.getTxHash().toString(),
        feePayer: tx.data.feePayer.toString(),
        forPublic: Boolean(tx.data.forPublic),
        anchorBlockNumber: demo.anchorBlockNumber,
        zk: true,
        verified: verifyRes.valid,
        threadsUsed: threads,
        details,
      },
    });
  } catch (err) {
    post({
      type: 'error',
      requestId,
      scenario,
      error: err instanceof Error ? err.message : String(err),
    });
  } finally {
    activeChonkObserver = null;
  }
}

async function handleTamper(msg: Extract<V6WorkerRequest, { type: 'tamper' }>): Promise<void> {
  const { requestId, scenario } = msg;
  try {
    const savedBuf = lastTxBuffers.get(scenario);
    if (!savedBuf) {
      throw new Error(`No v6 proof cached for scenario "${scenario}". Run Prove v6 first.`);
    }
    const { bb } = await ensureBarretenberg();

    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'tampering',
      message: 'Mutating 1 Chonk proof field (+1 mod Fr.MODULUS) and re-verifying…',
    });

    const cloned = Tx.fromBuffer(Buffer.from(savedBuf));
    const fields = cloned.chonkProof.fields.map((f) => f);
    if (fields.length === 0) {
      throw new Error('Cannot tamper empty ChonkProof');
    }
    const fieldIndex = Math.min(10, fields.length - 1);
    const before = fields[fieldIndex];
    const after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
    fields[fieldIndex] = after;

    const tamperedTx = new Tx(
      cloned.txHash,
      cloned.data,
      new ChonkProof(fields),
      cloned.contractClassLogFields,
      cloned.publicFunctionCalldata,
    );

    const verifyRes = await verifyTxChonkProof(bb, tamperedTx);
    post({
      type: 'tamper_ok',
      requestId,
      result: {
        scenario,
        verified: verifyRes.valid,
        fieldIndex,
        before: before.toString(),
        after: after.toString(),
        verifyMs: verifyRes.verifyMs,
        error: verifyRes.error,
      },
    });
  } catch (err) {
    post({
      type: 'error',
      requestId,
      scenario,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

ctx.onmessage = (ev: MessageEvent<V6WorkerRequest>) => {
  const msg = ev.data;
  if (msg.baseUrl && msg.baseUrl !== activeBaseUrl) {
    activeBaseUrl = msg.baseUrl;
    if (!warmReady) {
      snapshotPromise = null;
      artifactCache.clear();
      bbPromise = null;
      warmContextPromise = null;
    }
  }
  if (msg.type === 'warmup') {
    void handleWarmup(msg.threads);
  } else if (msg.type === 'prove') {
    void handleProve(msg);
  } else if (msg.type === 'tamper') {
    void handleTamper(msg);
  }
};
