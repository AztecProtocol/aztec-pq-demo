/// <reference lib="webworker" />
import { Buffer } from 'buffer';

// Ensure global Buffer exists before any Aztec module evaluates.
if (typeof (globalThis as { Buffer?: typeof Buffer }).Buffer === 'undefined') {
  (globalThis as { Buffer?: typeof Buffer }).Buffer = Buffer;
}

import { Barretenberg } from '@aztec-foundation/bb.js';
import { loadContractArtifact, type ContractArtifact, type NoirCompiledContract } from '@aztec-labs/aztec.js/abi';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { CallAuthorizationRequest } from '@aztec-labs/aztec.js/authorization';
import { Contract } from '@aztec-labs/aztec.js/contracts';
import type { FeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { Capsule } from '@aztec-labs/aztec.js/tx';
import type { SendOptions } from '@aztec-labs/aztec.js/wallet';
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254';
import { Point } from '@aztec-labs/foundation/curves/grumpkin';
import { createLogger } from '@aztec-labs/foundation/log';
import { LazyArtifactProvider } from '@aztec-labs/noir-protocol-circuits-types/client/lazy';
import type { ExecutionHooks, PXE, TaggingSecretStrategy } from '@aztec-labs/pxe/client/lazy';
import { ContractInstanceWithAddressSchema } from '@aztec-labs/stdlib/contract';
import { GasSettings } from '@aztec-labs/stdlib/gas';
import { OnchainDeliveryMode } from '@aztec-labs/stdlib/logs';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { collectOffchainEffects, type ExecutionPayload, mergeExecutionPayloads, Tx } from '@aztec-labs/stdlib/tx';
import { getGasLimits } from '@aztec-labs/wallet-sdk/base-wallet';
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

const CRS_G1_PARTS = [
  'crs/bn254_g1.part0',
  'crs/bn254_g1.part1',
  'crs/bn254_g1.part2',
  'crs/bn254_g1.part3',
] as const;
const CRS_G1_PART_BYTES = 16 * 1024 * 1024;
const CRS_G1_TOTAL_BYTES = 67108864;

const CRS_FILES = [
  { idbKey: 'g1Data', label: 'crs/bn254_g1.part0..3', parts: CRS_G1_PARTS, minBytes: CRS_G1_TOTAL_BYTES },
  { idbKey: 'g2Data', label: 'crs/bn254_g2.dat', relPath: 'crs/bn254_g2.dat', minBytes: 128 },
  {
    idbKey: 'grumpkinG1DataV2',
    label: 'crs/grumpkin_g1_v2.flat.dat',
    relPath: 'crs/grumpkin_g1_v2.flat.dat',
    minBytes: 4194304,
  },
] as const;

let activeBaseUrl = new URL('../', self.location.href).href;

function resolveAsset(relPath: string): string {
  return new URL(relPath, activeBaseUrl).href;
}

interface LoadedFixtures {
  snapshot: V6Snapshot;
  demo: SnapshotDemoMetadata;
  artifacts: {
    fpc: ContractArtifact;
    token: ContractArtifact;
    ethSig: ContractArtifact;
    registry: ContractArtifact;
    creds: ContractArtifact;
  };
}

let crsSeeded = false;
let fixturesPromise: Promise<LoadedFixtures> | null = null;
let bbPromise: Promise<{ bb: Barretenberg; threads: number }> | null = null;
let warmPromise: Promise<void> | null = null;
const lastTxBuffers = new Map<ScenarioId, Uint8Array>();

function post(msg: V6WorkerMessage): void {
  ctx.postMessage(msg);
}

async function getBbWasmMemoryBytes(bb: Barretenberg): Promise<number | null> {
  try {
    const anyBb = bb as unknown as {
      backend?: { wasm?: { memSize?: () => Promise<number> | number } };
    };
    const fn = anyBb.backend?.wasm?.memSize;
    if (typeof fn === 'function') {
      const size = await fn.call(anyBb.backend?.wasm);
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

  async proveOnly(
    executionPayload: ExecutionPayload,
    opts: Omit<SendOptions<undefined>, 'wait'> & {
      fee?: SendOptions<undefined>['fee'] & { paymentMethod?: FeePaymentMethod };
    },
  ): Promise<{ tx: Tx; proveTxMs: number; chonkProveMs: number | null; totalWallMs: number }> {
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
    const totalWallMs = Math.round(performance.now() - tStart);
    return { tx, proveTxMs, chonkProveMs, totalWallMs };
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

async function ensureCrsPreseeded(requestId: number, scenario: ScenarioId): Promise<void> {
  if (crsSeeded) return;

  post({
    type: 'status',
    requestId,
    scenario,
    phase: 'loading_crs',
    message: 'Checking & pre-seeding local CRS in IndexedDB (zero external network)…',
  });

  for (const item of CRS_FILES) {
    const existing = await idbGet<Uint8Array>(item.idbKey);
    if (existing && existing instanceof Uint8Array && existing.length >= item.minBytes) {
      continue;
    }
    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'loading_crs',
      message: `Loading same-origin ${item.label} (${(item.minBytes / (1024 * 1024)).toFixed(1)} MiB) into IndexedDB…`,
    });
    let bytes: Uint8Array;
    if ('parts' in item) {
      const partBuffers = await Promise.all(
        item.parts.map(async (partRel) => {
          const url = resolveAsset(partRel);
          const res = await fetch(url);
          if (!res.ok) {
            throw new Error(`Failed to fetch local CRS part ${partRel}: HTTP ${res.status}`);
          }
          const buf = new Uint8Array(await res.arrayBuffer());
          if (buf.length !== CRS_G1_PART_BYTES) {
            throw new Error(
              `Local CRS part ${partRel} has unexpected size: expected ${CRS_G1_PART_BYTES} bytes, got ${buf.length}`,
            );
          }
          return buf;
        }),
      );
      bytes = new Uint8Array(item.minBytes);
      let offset = 0;
      for (const part of partBuffers) {
        bytes.set(part, offset);
        offset += part.length;
      }
    } else {
      const url = resolveAsset(item.relPath);
      const res = await fetch(url);
      if (!res.ok) {
        throw new Error(`Failed to fetch local CRS ${item.relPath}: HTTP ${res.status}`);
      }
      bytes = new Uint8Array(await res.arrayBuffer());
    }
    if (bytes.length < item.minBytes) {
      throw new Error(
        `Local CRS ${item.label} is truncated: expected >= ${item.minBytes} bytes, got ${bytes.length}`,
      );
    }
    await idbSet(item.idbKey, bytes);
  }

  crsSeeded = true;
}

async function ensureBarretenberg(requestId: number, scenario: ScenarioId, requestedThreads?: number) {
  if (!bbPromise) {
    bbPromise = (async () => {
      const hw = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 4 : 4;
      const isolated = Boolean((globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated);
      const canThread = isolated && typeof SharedArrayBuffer !== 'undefined';
      const threads = canThread ? Math.max(1, Math.min(requestedThreads ?? hw, 8)) : 1;

      post({
        type: 'status',
        requestId,
        scenario,
        phase: 'init_wasm',
        message: `Initializing Barretenberg Chonk WASM (${threads} threads, local CRS)…`,
      });
      const bb = await Barretenberg.initSingleton({ threads });
      return { bb, threads };
    })().catch((err) => {
      bbPromise = null;
      throw err;
    });
  }
  return bbPromise;
}

async function fetchArtifact(relFile: string): Promise<ContractArtifact> {
  const relPath = `fixtures/${relFile}`;
  const res = await fetch(resolveAsset(relPath));
  if (!res.ok) {
    throw new Error(`Failed to fetch local artifact ${relPath}: HTTP ${res.status}`);
  }
  const raw = (await res.json()) as NoirCompiledContract;
  return loadContractArtifact(raw);
}

async function ensureFixtures(requestId: number, scenario: ScenarioId): Promise<LoadedFixtures> {
  if (!fixturesPromise) {
    fixturesPromise = (async () => {
      post({
        type: 'status',
        requestId,
        scenario,
        phase: 'loading_fixtures',
        message: 'Loading offline v6-snapshot.json & compiled contract artifacts…',
      });
      const snapRes = await fetch(resolveAsset('fixtures/v6-snapshot.json'));
      if (!snapRes.ok) {
        throw new Error(`Failed to fetch fixtures/v6-snapshot.json: HTTP ${snapRes.status}`);
      }
      const snapshot = deserializeSnapshot(await snapRes.text());
      const demo = snapshot.demo as SnapshotDemoMetadata | undefined;
      if (!demo) {
        throw new Error('v6-snapshot.json missing `demo` metadata section');
      }

      const [fpc, token, ethSig, registry, creds] = await Promise.all([
        fetchArtifact(demo.contracts.sponsoredFpc.artifactFile),
        fetchArtifact(demo.contracts.token.artifactFile),
        fetchArtifact(demo.contracts.ethSigClaim.artifactFile),
        fetchArtifact(demo.contracts.zkpassportRegistry.artifactFile),
        fetchArtifact(demo.contracts.zkpassportCredentials.artifactFile),
      ]);

      return { snapshot, demo, artifacts: { fpc, token, ethSig, registry, creds } };
    })().catch((err) => {
      fixturesPromise = null;
      throw err;
    });
  }
  return fixturesPromise;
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

async function ensureProtocolArtifactsWarmed(): Promise<void> {
  if (!warmPromise) {
    warmPromise = (async () => {
      const provider = new LazyArtifactProvider();
      await Promise.allSettled([
        provider.getCircuitVkByName('HidingKernelToRollup'),
        provider.getCircuitVkByName('HidingKernelToPublic'),
        provider.getClientCircuitArtifactByName('HidingKernelToRollup'),
        provider.getClientCircuitArtifactByName('HidingKernelToPublic'),
        provider.getClientCircuitArtifactByName('PrivateKernelInitArtifact'),
        provider.getClientCircuitArtifactByName('PrivateKernelInnerArtifact'),
      ]);
    })();
  }
  return warmPromise;
}

async function handleProve(msg: Extract<V6WorkerRequest, { type: 'prove' }>): Promise<void> {
  const { requestId, scenario } = msg;
  let wallet: OfflineBrowserWallet | undefined;
  try {
    await ensureCrsPreseeded(requestId, scenario);
    const [{ bb, threads }, fixtures] = await Promise.all([
      ensureBarretenberg(requestId, scenario, msg.threads),
      ensureFixtures(requestId, scenario),
      ensureProtocolArtifactsWarmed(),
    ]);

    const { snapshot, demo, artifacts } = fixtures;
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

    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'init_pxe',
      message: 'Booting fresh ephemeral PXE & syncing Alice account from offline snapshot…',
    });

    wallet = (await OfflineBrowserWallet.create(offlineNode, {
      ephemeral: true,
      logger: createLogger('web:v6-worker'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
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

    await wallet.registerContract(fpcInstance, artifacts.fpc);
    await wallet.registerContract(tokenInstance, artifacts.token);
    await wallet.registerContract(ethSigInstance, artifacts.ethSig);
    await wallet.registerContract(registryInstance, artifacts.registry);
    await wallet.registerContract(credsInstance, artifacts.creds);

    await wallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: alice,
      secret: deployerToAliceTagSecret,
    });

    const details: Record<string, string | number | boolean> = {};
    let payload: ExecutionPayload;

    if (scenario === 'token') {
      const amount = BigInt(msg.token?.amount ?? 250);
      if (amount <= 0n || amount > 1000n) {
        throw new Error(`Transfer amount must be between 1 and 1000 (got ${amount})`);
      }
      const tokenAlice = await Contract.at(tokenInstance.address, artifacts.token, wallet);
      payload = await tokenAlice.methods.transfer(bobAddress, amount).request();
      details.amount = amount.toString();
      details.initialBalance = demo.aliceInitialTokenState.balance;
      details.expectedChange = (BigInt(demo.aliceInitialTokenState.balance) - amount).toString();
      details.recipientRevealingHandshakes = 0;
    } else if (scenario === 'eth_sig') {
      const ev = msg.ethSig;
      const claimAlice = await Contract.at(ethSigInstance.address, artifacts.ethSig, wallet);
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
      const credsAlice = await Contract.at(credsInstance.address, artifacts.creds, wallet);
      const capsuleBlob = assembleProofCapsule(demo.zkpassport);
      const capsule = new Capsule(
        credsInstance.address,
        new Fr(BigInt(demo.zkpassport.capsuleSlot)),
        capsuleBlob,
        alice,
      );
      payload = await credsAlice.methods
        .claim_age_18(registryInstance.address, alice)
        .with({ capsules: [capsule] })
        .request();
      details.circuit = demo.zkpassport.circuit;
      details.bindAddress = demo.zkpassport.bindAddress;
      details.bindChainId = demo.zkpassport.bindChainId;
      details.minAge = demo.zkpassport.ageMinAge ?? 18;
    }

    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'proving',
      message: `Proving ${scenario} with ClientIVC / Chonk (${threads} threads)…`,
    });

    const paymentMethod = new SponsoredFeePaymentMethod(fpcInstance.address);
    const { tx, proveTxMs, chonkProveMs, totalWallMs } = await wallet.proveOnly(payload, {
      from: alice,
      fee: { paymentMethod },
    });
    if (!tx.data.feePayer.equals(fpcInstance.address)) {
      throw new Error(`Expected SponsoredFPC feePayer ${fpcInstance.address}, got ${tx.data.feePayer}`);
    }
    const peakWasmBytes = await getBbWasmMemoryBytes(bb);
    const profiled = demo.profiledGates?.[scenario];

    // Save serialized tx buffer for later tamper re-verification.
    lastTxBuffers.set(scenario, new Uint8Array(tx.toBuffer()));

    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'verifying',
      message: 'Verifying Chonk proof via Barretenberg chonkVerifyFromFields…',
    });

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
        totalWallMs,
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
    await wallet?.stop().catch(() => {});
  }
}

async function handleTamper(msg: Extract<V6WorkerRequest, { type: 'tamper' }>): Promise<void> {
  const { requestId, scenario } = msg;
  try {
    const savedBuf = lastTxBuffers.get(scenario);
    if (!savedBuf) {
      throw new Error(`No v6 proof cached for scenario "${scenario}". Run Prove v6 first.`);
    }
    const { bb } = await ensureBarretenberg(requestId, scenario);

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
  if (msg.baseUrl) {
    activeBaseUrl = msg.baseUrl;
  }
  if (msg.type === 'prove') {
    void handleProve(msg);
  } else if (msg.type === 'tamper') {
    void handleTamper(msg);
  }
};
