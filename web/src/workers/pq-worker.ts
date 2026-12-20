/// <reference lib="webworker" />
import type { PqStageId, PqWorkerMessage, PqWorkerRequest, ScenarioId } from '../types';

interface PqWasmModule {
  default: (moduleOrPath?: unknown) => Promise<unknown>;
  initThreadPool: (numThreads: number) => Promise<unknown>;
  initThreads: (n: number) => number;
  warmupProver: () => string;
  lastPanic: () => string;
  ping: () => string;
  wasmMemoryBytes: () => number;
  proveTokenTransfer: (
    paramsJson: string,
    zk: boolean,
    onStage?: (stage: string) => void,
  ) => RawPqProveResult;
  proveEthSigClaim: (
    paramsJson: string,
    zk: boolean,
    onStage?: (stage: string) => void,
  ) => RawPqProveResult;
  proveZkPassportClaim: (
    paramsJson: string,
    zk: boolean,
    onStage?: (stage: string) => void,
  ) => RawPqProveResult;
  verifyPqTx: (
    statementBytes: Uint8Array,
    proofBytes: Uint8Array,
    zk: boolean,
  ) => { verified: boolean; digestHex: string; zk: boolean };
}

interface RawPqProveResult {
  proveMs: number;
  verifyMs: number;
  proofBytesLen: number;
  peakWasmBytes: number;
  cycles: number;
  memUsed: number;
  logMemory: number;
  stackLog: number;
  keccakRows: number;
  aluRows: number;
  mulmodRows: number;
  nullifiers: string[];
  noteHashes: string[];
  logsCount: number;
  vkId: string;
  zk: boolean;
  verified: boolean;
  tamperedRejected: boolean;
  nonZkRejectedByZkPolicy: boolean;
  digestHex: string;
  statementBytes: Uint8Array;
  proofBytes: Uint8Array;
  summary: Record<string, unknown>;
}

const ctx = self as unknown as DedicatedWorkerGlobalScope;

let activeBaseUrl = new URL('../', self.location.href).href;
let wasmModPromise: Promise<{ mod: PqWasmModule; threads: number }> | null = null;
let warmPromise: Promise<{ mod: PqWasmModule; threads: number }> | null = null;
let warmReady = false;

const lastArtifacts = new Map<
  ScenarioId,
  { statementBytes: Uint8Array; proofBytes: Uint8Array; zk: boolean }
>();

function post(msg: PqWorkerMessage): void {
  ctx.postMessage(msg);
}

function formatError(err: unknown, mod?: PqWasmModule): string {
  const base = err instanceof Error ? err.message : String(err);
  if (mod) {
    try {
      const panic = mod.lastPanic();
      if (panic && !base.includes(panic)) {
        return `${base} | panic: ${panic}`;
      }
    } catch {
      // ignore if module trapped
    }
  }
  return base;
}

function stageDescription(scenario: ScenarioId, stage: PqStageId): string {
  if (stage === 'prepare') {
    if (scenario === 'token') {
      return 'Signing the transfer with a post-quantum signature and preparing note proofs';
    }
    if (scenario === 'eth_sig') {
      return 'Signing the transaction and preparing the Ethereum signature inputs';
    }
    return 'Signing the transaction and preparing the RSA-2048 passport verification inputs';
  }
  if (stage === 'prove') {
    if (scenario === 'token') {
      return 'Executing the private transfer in the zkVM and generating the post-quantum proof';
    }
    if (scenario === 'eth_sig') {
      return 'Verifying the secp256k1 signature in the zkVM and generating the post-quantum proof';
    }
    return 'Verifying the RSA-2048 passport signature in the zkVM and generating the post-quantum proof';
  }
  return 'Checking the proof locally against the protocol verification key';
}

async function ensureWasm(requestedThreads?: number) {
  if (!wasmModPromise) {
    wasmModPromise = (async () => {
      const jsUrl = new URL('pq-wasm/pq_demo_wasm.js', activeBaseUrl).href;
      const wasmUrl = new URL('pq-wasm/pq_demo_wasm_bg.wasm', activeBaseUrl).href;
      const mod = (await import(/* @vite-ignore */ jsUrl)) as PqWasmModule;
      await mod.default({ module_or_path: wasmUrl });

      const hw = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 4 : 4;
      const isolated = Boolean((globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated);
      const canThread = isolated && typeof SharedArrayBuffer !== 'undefined';
      const desired = Math.max(2, Math.min(requestedThreads ?? hw, 8));

      let activeThreads = 1;
      if (canThread) {
        await mod.initThreadPool(desired);
        activeThreads = mod.initThreads(desired);
      }
      return { mod, threads: activeThreads };
    })().catch((err) => {
      wasmModPromise = null;
      throw err;
    });
  }
  return wasmModPromise;
}

async function ensureWarmed(requestedThreads?: number) {
  if (!warmPromise) {
    warmPromise = (async () => {
      const loaded = await ensureWasm(requestedThreads);
      // Pre-compile all 3 Ring-1 contracts and KERNEL_VK in the background.
      loaded.mod.warmupProver();
      warmReady = true;
      return loaded;
    })().catch((err) => {
      warmPromise = null;
      warmReady = false;
      throw err;
    });
  }
  return warmPromise;
}

async function handleWarmup(requestedThreads?: number): Promise<void> {
  if (warmReady) {
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
    return;
  }
  post({
    type: 'warmup_status',
    ready: false,
    message: 'Preloading post-quantum prover…',
  });
  try {
    await ensureWarmed(requestedThreads);
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
  } catch (err) {
    post({
      type: 'warmup_status',
      ready: false,
      message: err instanceof Error ? err.message : String(err),
    });
  }
}

async function handleProve(msg: Extract<PqWorkerRequest, { type: 'prove' }>): Promise<void> {
  const { requestId, scenario, zk } = msg;
  let mod: PqWasmModule | undefined;
  try {
    if (!warmReady) {
      post({
        type: 'status',
        requestId,
        scenario,
        phase: 'init_wasm',
        stageId: 'prepare',
        stageFraction: 0.15,
        message: 'Finishing background load of the post-quantum zkVM prover…',
      });
    }

    const loaded = await ensureWarmed(msg.threads);
    post({ type: 'warmup_status', ready: true, message: 'Ready' });
    mod = loaded.mod;
    const threadsUsed = loaded.threads;

    const onStage = (rawStage: string) => {
      if (rawStage === 'prepare') {
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'init_pxe',
          stageId: 'prepare',
          stageFraction: 0.5,
          message: stageDescription(scenario, 'prepare'),
        });
      } else if (rawStage === 'prove') {
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'proving',
          stageId: 'prove',
          stageFraction: 0.25,
          message: stageDescription(scenario, 'prove'),
        });
      } else if (rawStage === 'verify') {
        post({
          type: 'status',
          requestId,
          scenario,
          phase: 'verifying',
          stageId: 'verify',
          stageFraction: 0.5,
          message: stageDescription(scenario, 'verify'),
        });
      }
    };

    let raw: RawPqProveResult;
    if (scenario === 'token') {
      const paramsJson = JSON.stringify({
        amount: msg.token?.amount ?? 250,
        recipient_seed: msg.token?.recipientSeed ?? 1,
      });
      raw = mod.proveTokenTransfer(paramsJson, zk, onStage);
    } else if (scenario === 'eth_sig') {
      const es = msg.ethSig;
      const paramsJson = es
        ? JSON.stringify({
            pub_x_hex: es.pubXHex,
            pub_y_hex: es.pubYHex,
            sig_rs_hex: es.sigRsHex,
            eth_address_hex: es.ethAddressHex,
            message: es.message,
            nonce: es.nonce,
          })
        : '{}';
      raw = mod.proveEthSigClaim(paramsJson, zk, onStage);
    } else {
      raw = mod.proveZkPassportClaim('{}', zk, onStage);
    }

    // Clone raw bytes so they persist cleanly for optional tamper tests.
    const stmtCopy = new Uint8Array(raw.statementBytes);
    const proofCopy = new Uint8Array(raw.proofBytes);
    lastArtifacts.set(scenario, { statementBytes: stmtCopy, proofBytes: proofCopy, zk });

    post({
      type: 'prove_ok',
      requestId,
      result: {
        scenario,
        proveMs: raw.proveMs,
        verifyMs: raw.verifyMs,
        proofBytesLen: raw.proofBytesLen,
        peakWasmBytes: raw.peakWasmBytes,
        cycles: raw.cycles,
        memUsed: raw.memUsed,
        logMemory: raw.logMemory,
        stackLog: raw.stackLog,
        keccakRows: raw.keccakRows,
        aluRows: raw.aluRows,
        mulmodRows: raw.mulmodRows,
        nullifiers: raw.nullifiers,
        noteHashes: raw.noteHashes,
        logsCount: raw.logsCount,
        vkId: raw.vkId,
        digestHex: raw.digestHex,
        zk: raw.zk,
        verified: Boolean(raw.verified),
        nonZkRejectedByZkPolicy: Boolean(raw.nonZkRejectedByZkPolicy),
        threadsUsed,
        summary: raw.summary,
      },
    });
  } catch (err) {
    post({
      type: 'error',
      requestId,
      scenario,
      error: formatError(err, mod),
    });
  }
}

async function handleTamper(msg: Extract<PqWorkerRequest, { type: 'tamper' }>): Promise<void> {
  const { requestId, scenario } = msg;
  let mod: PqWasmModule | undefined;
  try {
    const saved = lastArtifacts.get(scenario);
    if (!saved) {
      throw new Error(`No PQ proof cached for scenario "${scenario}". Run Prove PQ first.`);
    }
    const loaded = await ensureWasm();
    mod = loaded.mod;

    post({
      type: 'status',
      requestId,
      scenario,
      phase: 'tampering',
      message: 'Flipping 1 byte in proof & statement and re-verifying against Ring-0 KERNEL_VK…',
    });

    const t0 = performance.now();

    const tamperedProof = new Uint8Array(saved.proofBytes);
    const pIdx = Math.min(32, Math.max(0, tamperedProof.length - 1));
    tamperedProof[pIdx] ^= 1;

    let proofTamperRejected = false;
    let proofError = '';
    try {
      mod.verifyPqTx(saved.statementBytes, tamperedProof, saved.zk);
      proofError = 'UNEXPECTED: tampered proof was accepted!';
    } catch (err) {
      proofTamperRejected = true;
      proofError = err instanceof Error ? err.message : String(err);
    }

    const tamperedStmt = new Uint8Array(saved.statementBytes);
    const sIdx = Math.min(8, Math.max(0, tamperedStmt.length - 1));
    tamperedStmt[sIdx] ^= 1;

    let stmtTamperRejected = false;
    let stmtError = '';
    try {
      mod.verifyPqTx(tamperedStmt, saved.proofBytes, saved.zk);
      stmtError = 'UNEXPECTED: tampered statement was accepted!';
    } catch (err) {
      stmtTamperRejected = true;
      stmtError = err instanceof Error ? err.message : String(err);
    }

    post({
      type: 'tamper_ok',
      requestId,
      result: {
        scenario,
        zk: saved.zk,
        proofTamperRejected,
        stmtTamperRejected,
        proofError,
        stmtError,
        verifyMs: performance.now() - t0,
      },
    });
  } catch (err) {
    post({
      type: 'error',
      requestId,
      scenario,
      error: formatError(err, mod),
    });
  }
}

ctx.onmessage = (ev: MessageEvent<PqWorkerRequest>) => {
  const msg = ev.data;
  if (msg.baseUrl) {
    activeBaseUrl = msg.baseUrl;
  }
  if (msg.type === 'warmup') {
    void handleWarmup(msg.threads);
  } else if (msg.type === 'prove') {
    void handleProve(msg);
  } else if (msg.type === 'tamper') {
    void handleTamper(msg);
  }
};
