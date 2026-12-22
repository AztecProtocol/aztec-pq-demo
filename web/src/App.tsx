import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  PqProveResult,
  PqStageId,
  PqWorkerMessage,
  ScenarioId,
  StageId,
  V6ProveResult,
  V6StageId,
  V6WorkerMessage,
  WorkerPhase,
} from './types';

interface StageConfig {
  id: StageId;
  label: string;
  color: string;
  weight: number;
  tauSec: number;
}

interface PipelineNode {
  title: string;
  detail: string;
}

const PQ_STAGES: StageConfig[] = [
  { id: 'execute', label: 'Execute in zkVM', color: '#38bdf8', weight: 20, tauSec: 0.25 },
  { id: 'prove', label: 'Generate Proof', color: '#34d399', weight: 80, tauSec: 2.2 },
];

const V6_STAGES: StageConfig[] = [
  { id: 'witness', label: 'Execute Circuits', color: '#38bdf8', weight: 20, tauSec: 1.0 },
  { id: 'fold', label: 'Fold Circuits', color: '#a78bfa', weight: 50, tauSec: 1.5 },
  { id: 'finalize', label: 'Finalize Proof', color: '#f472b6', weight: 30, tauSec: 2.5 },
];

const PQ_PIPELINES: Record<ScenarioId, PipelineNode[]> = {
  token: [
    { title: 'Account', detail: 'leanSPHINCS sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Private Token', detail: 'Spend & mint notes' },
    { title: 'Privacy Kernel', detail: 'Nullifiers & roots' },
  ],
  eth_sig: [
    { title: 'Account', detail: 'leanSPHINCS sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Eth Signature', detail: 'EIP-191 + secp256k1' },
    { title: 'Privacy Kernel', detail: 'Nullifier & claim' },
  ],
  zkpassport: [
    { title: 'Account', detail: 'leanSPHINCS sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Passport Check', detail: 'RSA-2048 & age ≥ 18' },
    { title: 'Privacy Kernel', detail: 'Nullifier & badge' },
  ],
};

const V6_PIPELINES: Record<ScenarioId, PipelineNode[]> = {
  token: [
    { title: 'Account', detail: 'Schnorr sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Private Token', detail: 'Spend & mint notes' },
    { title: 'Kernel Init', detail: 'Combine 3 calls' },
    { title: 'Kernel Reset', detail: 'Seal notes' },
    { title: 'Hiding Kernel', detail: 'Hide metadata' },
  ],
  eth_sig: [
    { title: 'Account', detail: 'Schnorr sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Eth Signature', detail: 'EIP-191 + secp256k1' },
    { title: 'Kernel Init', detail: 'Combine 3 calls' },
    { title: 'Kernel Reset', detail: 'Seal notes' },
    { title: 'Hiding Kernel', detail: 'Hide metadata' },
  ],
  zkpassport: [
    { title: 'Account', detail: 'Schnorr sig' },
    { title: 'Fee Payer', detail: 'Sponsored fee' },
    { title: 'Age Claim', detail: 'Check age ≥ 18' },
    { title: 'Proof Registry', detail: 'Verify proof' },
    { title: 'Kernel Init', detail: 'Combine 4 calls' },
    { title: 'Kernel Reset', detail: 'Seal notes' },
    { title: 'Hiding Kernel', detail: 'Hide metadata' },
  ],
};

interface SideState<R, S extends StageId> {
  phase: WorkerPhase;
  stageId: S | null;
  stageFraction: number;
  statusText: string;
  result: R | null;
  error: string | null;
  proveStartedAt: number | null;
  stageStartedAt: number | null;
  frozenProveMs: number | null;
  activeCircuitIndex: number | null;
  completedCircuits: number;
  totalCircuits: number | null;
}

interface WarmState {
  status: 'loading' | 'ready' | 'error';
  message: string;
}

const EMPTY_SIDE = <R, S extends StageId>(): SideState<R, S> => ({
  phase: 'idle',
  stageId: null,
  stageFraction: 0,
  statusText: 'Ready',
  result: null,
  error: null,
  proveStartedAt: null,
  stageStartedAt: null,
  frozenProveMs: null,
  activeCircuitIndex: null,
  completedCircuits: 0,
  totalCircuits: null,
});

const SCENARIOS: ScenarioId[] = ['token', 'eth_sig', 'zkpassport'];

const SCENARIO_META: Record<
  ScenarioId,
  {
    title: string;
    tabSub: string;
    description: string;
  }
> = {
  token: {
    title: 'Private Token Transfer',
    tabSub: 'leanSPHINCS vs. Schnorr',
    description:
      'Proves a private token transfer with account signature verification, note ownership, balance conservation, and encrypted note delivery.',
  },
  eth_sig: {
    title: 'Ethereum Signature',
    tabSub: 'secp256k1 ECDSA',
    description:
      'Proves ownership of an Ethereum account by verifying an EIP-191 secp256k1 signature inside a private Aztec contract.',
  },
  zkpassport: {
    title: 'zkPassport',
    tabSub: 'Age ≥ 18 verification',
    description:
      'Proves the passport holder is 18 or older without revealing identity details. Post-Quantum verifies the full RSA-2048 passport signature directly, while Mainnet v6 recursively verifies a pre-computed proof.',
  },
};

function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
}

function fmtElapsed(ms: number): string {
  const sec = Math.max(0, ms) / 1000;
  return `${sec.toFixed(1)} s`;
}

function fmtBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function fmtSpeedup(v6Ms: number, pqMs: number): string {
  if (pqMs <= 0 || v6Ms <= 0) return '—';
  const ratio = v6Ms / pqMs;
  if (ratio >= 1.05) return `${ratio.toFixed(1)}× faster`;
  if (ratio <= 0.95) return `${(1 / ratio).toFixed(1)}× slower`;
  return '1.0× (tie)';
}

function isBusy(phase: WorkerPhase): boolean {
  return (
    phase === 'loading_crs' ||
    phase === 'loading_fixtures' ||
    phase === 'init_wasm' ||
    phase === 'init_pxe' ||
    phase === 'proving' ||
    phase === 'verifying' ||
    phase === 'tampering'
  );
}

interface TxPipelineProps {
  side: 'pq' | 'v6';
  nodes: PipelineNode[];
  phase: WorkerPhase;
  stageId: StageId | null;
  liveProveMs: number | null;
  activeCircuitIndex: number | null;
  completedCircuits: number;
}

function TxPipeline({
  side,
  nodes,
  phase,
  stageId,
  liveProveMs,
  activeCircuitIndex,
  completedCircuits,
}: TxPipelineProps) {
  const proving = phase === 'proving';
  const verifying = phase === 'verifying';
  const done = phase === 'verified';

  const label =
    side === 'pq'
      ? '1 unified zkVM proof'
      : `${nodes.length} separate folded circuits`;

  const frameState =
    side === 'pq' && proving && liveProveMs !== null && liveProveMs >= 350
      ? 'pulsing'
      : side === 'v6' && proving && stageId === 'finalize'
        ? 'pulsing'
        : done || verifying
          ? 'complete'
          : 'idle';

  const nodeState = (idx: number): 'pending' | 'active' | 'done' => {
    if (done || verifying) return 'done';
    if (!proving) return 'pending';
    if (side === 'pq') {
      const elapsed = liveProveMs ?? 0;
      if (elapsed >= 350) return 'active';
      const step = Math.min(nodes.length - 1, Math.floor((elapsed / 350) * nodes.length));
      if (idx < step) return 'done';
      if (idx === step) return 'active';
      return 'pending';
    }
    if (stageId === 'finalize') return 'done';
    if (stageId === 'fold') {
      if (idx < completedCircuits) return 'done';
      if (activeCircuitIndex !== null && idx === activeCircuitIndex) return 'active';
      return 'pending';
    }
    // witness stage: first node lights up while witness execution starts
    return idx === 0 ? 'active' : 'pending';
  };

  return (
    <div className={`pipeline ${side} ${frameState}`} data-testid={`pipeline-${side}`}>
      <div className="pipeline-caption">
        <span>{label}</span>
        {side === 'v6' && proving && stageId === 'fold' && (
          <span className="pipeline-count">
            {Math.min(completedCircuits + 1, nodes.length)} / {nodes.length}
          </span>
        )}
      </div>
      <div className="pipeline-track">
        {nodes.map((node, idx) => {
          const st = nodeState(idx);
          return (
            <div key={node.title} className="pipeline-step">
              <div className={`pipeline-box ${st}`} data-node-state={st}>
                <span className="pipeline-box-title">
                  {st === 'done' ? `✓ ${node.title}` : node.title}
                </span>
                <span className="pipeline-box-detail">{node.detail}</span>
              </div>
              {idx < nodes.length - 1 && (
                <span className={`pipeline-arrow ${st === 'done' ? 'done' : st === 'active' ? 'active' : ''}`} aria-hidden="true">
                  →
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface StageProgressBarProps {
  side: 'pq' | 'v6';
  stages: StageConfig[];
  phase: WorkerPhase;
  stageId: StageId | null;
  stageFraction: number;
  statusText: string;
  liveProveMs: number | null;
  stageElapsedMs: number;
}

function StageProgressBar({
  side,
  stages,
  phase,
  stageId,
  stageFraction,
  statusText,
  liveProveMs,
  stageElapsedMs,
}: StageProgressBarProps) {
  const busy = isBusy(phase);
  const proving = phase === 'proving';
  const verifying = phase === 'verifying';
  const done = phase === 'verified';
  const errored = phase === 'error';

  const barVisible = proving || verifying || done;
  const effectiveStageId: StageId | null =
    side === 'pq' && proving && stageId === 'execute' && liveProveMs !== null && liveProveMs >= 350
      ? 'prove'
      : stageId;

  const activeIdx =
    done || verifying
      ? stages.length
      : effectiveStageId
        ? stages.findIndex((s) => s.id === effectiveStageId)
        : proving
          ? 0
          : -1;

  const headline = done
    ? '✓ Verified'
    : verifying
      ? 'Proof complete'
      : errored
        ? statusText
        : proving && activeIdx >= 0 && activeIdx < stages.length
          ? `Step ${activeIdx + 1} of ${stages.length}: ${stages[activeIdx].label}`
          : statusText;

  const description = done
    ? 'Proof generated and verified locally.'
    : errored
      ? ''
      : busy
        ? statusText
        : '';

  return (
    <div className="progress-panel">
      <div className="progress-header">
        <div
          className={`status-label ${
            done ? 'verified' : errored ? 'error' : busy ? 'busy' : ''
          }`}
          data-testid={`status-${side}`}
          data-phase={phase}
        >
          {headline}
        </div>
        {proving && liveProveMs !== null && (
          <span className="elapsed-timer running" data-testid={`elapsed-${side}`}>
            {fmtElapsed(liveProveMs)}
          </span>
        )}
      </div>

      {barVisible && (
        <>
          <div className="stage-bar" data-testid={`progress-${side}`} role="progressbar">
            {stages.map((stage, idx) => {
              let fillPct = 0;
              let isActive = false;
              if (done || verifying || idx < activeIdx) {
                fillPct = 100;
              } else if (idx === activeIdx && proving) {
                isActive = true;
                if (stage.id === 'fold' && stageFraction > 0) {
                  fillPct = Math.max(8, Math.min(98, stageFraction * 100));
                } else {
                  const base = Math.max(0.08, Math.min(0.45, stageFraction || 0.12));
                  const tSec = Math.max(0, stageElapsedMs) / 1000;
                  const smooth = base + (1 - Math.exp(-tSec / stage.tauSec)) * (0.92 - base);
                  fillPct = Math.max(8, Math.min(92, smooth * 100));
                }
              }

              return (
                <div
                  key={stage.id}
                  className="stage-slot"
                  style={{ flexGrow: stage.weight }}
                  data-stage-id={stage.id}
                  data-stage-state={
                    done || verifying || idx < activeIdx ? 'done' : isActive ? 'active' : 'pending'
                  }
                >
                  <div
                    className={`stage-fill ${isActive ? 'active' : ''}`}
                    style={{
                      width: `${fillPct.toFixed(1)}%`,
                      backgroundColor: stage.color,
                    }}
                  />
                </div>
              );
            })}
          </div>

          <div className="stage-legend">
            {stages.map((stage, idx) => {
              const cls =
                done || verifying || idx < activeIdx
                  ? 'done'
                  : idx === activeIdx && proving
                    ? 'active'
                    : 'pending';
              return (
                <span key={stage.id} className={`stage-legend-item ${cls}`}>
                  <span className="stage-dot" style={{ backgroundColor: stage.color }} />
                  {cls === 'done' ? `✓ ${stage.label}` : stage.label}
                </span>
              );
            })}
          </div>
        </>
      )}

      {description && (
        <p className="stage-desc" data-testid={`stage-desc-${side}`}>
          {description}
        </p>
      )}
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ScenarioId>('token');
  const [runningBoth, setRunningBoth] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => performance.now());

  const [pqWarm, setPqWarm] = useState<WarmState>({ status: 'loading', message: 'Preloading…' });
  const [v6Warm, setV6Warm] = useState<WarmState>({ status: 'loading', message: 'Preloading…' });

  const [pqStates, setPqStates] = useState<Record<ScenarioId, SideState<PqProveResult, PqStageId>>>({
    token: EMPTY_SIDE(),
    eth_sig: EMPTY_SIDE(),
    zkpassport: EMPTY_SIDE(),
  });

  const [v6States, setV6States] = useState<Record<ScenarioId, SideState<V6ProveResult, V6StageId>>>({
    token: EMPTY_SIDE(),
    eth_sig: EMPTY_SIDE(),
    zkpassport: EMPTY_SIDE(),
  });

  const coi = typeof window !== 'undefined' ? Boolean(window.crossOriginIsolated) : false;
  const hwThreads =
    typeof navigator !== 'undefined' ? Math.max(2, Math.min(navigator.hardwareConcurrency || 4, 8)) : 4;
  const appBaseUrl = typeof window !== 'undefined' ? new URL('./', window.location.href).href : '/';

  const pqWorkerRef = useRef<Worker | null>(null);
  const v6WorkerRef = useRef<Worker | null>(null);
  const nextReqIdRef = useRef<number>(1);
  const pqWaitersRef = useRef(new Map<number, { resolve: () => void }>());
  const v6WaitersRef = useRef(new Map<number, { resolve: () => void }>());
  const activeTabRef = useRef<ScenarioId>(activeTab);
  activeTabRef.current = activeTab;

  const ensurePqWorker = useCallback(() => {
    if (!pqWorkerRef.current) {
      const worker = new Worker(new URL('./workers/pq-worker.ts', import.meta.url), {
        type: 'module',
      });
      worker.onmessage = (ev: MessageEvent<PqWorkerMessage>) => {
        const msg = ev.data;
        if (msg.type === 'warmup_status') {
          setPqWarm({
            status: msg.ready ? 'ready' : msg.message === 'Preloading…' ? 'loading' : 'error',
            message: msg.message,
          });
          return;
        }
        const now = performance.now();
        if (msg.type === 'status') {
          setPqStates((prev) => {
            const cur = prev[msg.scenario];
            const nextStage = msg.stageId ?? cur.stageId;
            const stageChanged = nextStage !== cur.stageId;
            const proveStartedAt = msg.provingStarted ? now : cur.proveStartedAt;
            const frozenProveMs =
              msg.phase === 'verifying' && cur.proveStartedAt !== null
                ? msg.provingDoneMs ?? now - cur.proveStartedAt
                : cur.frozenProveMs;
            return {
              ...prev,
              [msg.scenario]: {
                ...cur,
                phase: msg.phase,
                stageId: nextStage,
                stageFraction: msg.stageFraction ?? (stageChanged ? 0.1 : cur.stageFraction),
                statusText: msg.message,
                error: null,
                proveStartedAt,
                stageStartedAt:
                  msg.provingStarted || stageChanged || !cur.stageStartedAt ? now : cur.stageStartedAt,
                frozenProveMs,
              },
            };
          });
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setPqStates((prev) => ({
            ...prev,
            [s]: {
              phase: 'verified',
              stageId: 'prove',
              stageFraction: 1,
              statusText: 'Verified',
              result: msg.result,
              error: null,
              proveStartedAt: null,
              stageStartedAt: null,
              frozenProveMs: msg.result.proveMs,
              activeCircuitIndex: null,
              completedCircuits: 0,
              totalCircuits: null,
            },
          }));
          pqWaitersRef.current.get(msg.requestId)?.resolve();
          pqWaitersRef.current.delete(msg.requestId);
        } else if (msg.type === 'error') {
          setPqStates((prev) => ({
            ...prev,
            [msg.scenario]: {
              ...prev[msg.scenario],
              phase: 'error',
              statusText: `Error: ${msg.error}`,
              error: msg.error,
              proveStartedAt: null,
              frozenProveMs: null,
            },
          }));
          pqWaitersRef.current.get(msg.requestId)?.resolve();
          pqWaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        const tab = activeTabRef.current;
        setPqWarm({ status: 'error', message: errMsg });
        setPqStates((prev) => ({
          ...prev,
          [tab]: { ...prev[tab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
        for (const waiter of pqWaitersRef.current.values()) {
          waiter.resolve();
        }
        pqWaitersRef.current.clear();
      };
      pqWorkerRef.current = worker;
    }
    return pqWorkerRef.current;
  }, []);

  const ensureV6Worker = useCallback(() => {
    if (!v6WorkerRef.current) {
      const worker = new Worker(new URL('./workers/v6-worker.ts', import.meta.url), {
        type: 'module',
      });
      worker.onmessage = (ev: MessageEvent<V6WorkerMessage>) => {
        const msg = ev.data;
        if (msg.type === 'warmup_status') {
          setV6Warm({
            status: msg.ready ? 'ready' : msg.message === 'Preloading…' ? 'loading' : 'error',
            message: msg.message,
          });
          return;
        }
        const now = performance.now();
        if (msg.type === 'status') {
          setV6States((prev) => {
            const cur = prev[msg.scenario];
            const nextStage = msg.stageId ?? cur.stageId;
            const stageChanged = nextStage !== cur.stageId;
            const proveStartedAt = msg.provingStarted ? now : cur.proveStartedAt;
            const frozenProveMs =
              msg.phase === 'verifying' && cur.proveStartedAt !== null
                ? msg.provingDoneMs ?? now - cur.proveStartedAt
                : cur.frozenProveMs;
            return {
              ...prev,
              [msg.scenario]: {
                ...cur,
                phase: msg.phase,
                stageId: nextStage,
                stageFraction: msg.stageFraction ?? (stageChanged ? 0.1 : cur.stageFraction),
                statusText: msg.message,
                error: null,
                proveStartedAt,
                stageStartedAt:
                  msg.provingStarted || stageChanged || !cur.stageStartedAt ? now : cur.stageStartedAt,
                frozenProveMs,
                activeCircuitIndex:
                  msg.activeCircuitIndex !== undefined ? msg.activeCircuitIndex : cur.activeCircuitIndex,
                completedCircuits:
                  msg.completedCircuits !== undefined ? msg.completedCircuits : cur.completedCircuits,
                totalCircuits: msg.totalCircuits !== undefined ? msg.totalCircuits : cur.totalCircuits,
              },
            };
          });
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setV6States((prev) => ({
            ...prev,
            [s]: {
              phase: 'verified',
              stageId: 'finalize',
              stageFraction: 1,
              statusText: 'Verified',
              result: msg.result,
              error: null,
              proveStartedAt: null,
              stageStartedAt: null,
              frozenProveMs: msg.result.proveMs,
              activeCircuitIndex: null,
              completedCircuits: msg.result.circuitsCount ?? 0,
              totalCircuits: msg.result.circuitsCount ?? null,
            },
          }));
          v6WaitersRef.current.get(msg.requestId)?.resolve();
          v6WaitersRef.current.delete(msg.requestId);
        } else if (msg.type === 'error') {
          setV6States((prev) => ({
            ...prev,
            [msg.scenario]: {
              ...prev[msg.scenario],
              phase: 'error',
              statusText: `Error: ${msg.error}`,
              error: msg.error,
              proveStartedAt: null,
              frozenProveMs: null,
            },
          }));
          v6WaitersRef.current.get(msg.requestId)?.resolve();
          v6WaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        const tab = activeTabRef.current;
        setV6Warm({ status: 'error', message: errMsg });
        setV6States((prev) => ({
          ...prev,
          [tab]: { ...prev[tab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
        for (const waiter of v6WaitersRef.current.values()) {
          waiter.resolve();
        }
        v6WaitersRef.current.clear();
      };
      v6WorkerRef.current = worker;
    }
    return v6WorkerRef.current;
  }, []);

  useEffect(() => {
    const startWarmup = () => {
      const pqWorker = ensurePqWorker();
      pqWorker.postMessage({ type: 'warmup', threads: hwThreads, baseUrl: appBaseUrl });

      const v6Worker = ensureV6Worker();
      v6Worker.postMessage({ type: 'warmup', threads: hwThreads, baseUrl: appBaseUrl });
    };

    if (coi) {
      startWarmup();
      return undefined;
    }
    const expectingSwReload =
      typeof window !== 'undefined' &&
      window.self === window.top &&
      window.isSecureContext &&
      'serviceWorker' in navigator &&
      (() => {
        try {
          return window.sessionStorage.getItem('coiReloaded') !== '1';
        } catch {
          return false;
        }
      })();
    const timer = window.setTimeout(startWarmup, expectingSwReload ? 2000 : 100);
    return () => window.clearTimeout(timer);
  }, [appBaseUrl, coi, ensurePqWorker, ensureV6Worker, hwThreads]);

  useEffect(() => {
    return () => {
      pqWorkerRef.current?.terminate();
      v6WorkerRef.current?.terminate();
    };
  }, []);

  const anyProving = SCENARIOS.some(
    (id) => pqStates[id].phase === 'proving' || v6States[id].phase === 'proving',
  );

  useEffect(() => {
    if (!anyProving) return undefined;
    setNowMs(performance.now());
    const id = window.setInterval(() => {
      setNowMs(performance.now());
    }, 50);
    return () => window.clearInterval(id);
  }, [anyProving]);

  const runProvePq = useCallback(
    async (scenario: ScenarioId) => {
      setPqStates((prev) => ({
        ...prev,
        [scenario]: {
          ...prev[scenario],
          phase: pqWarm.status === 'ready' ? 'init_pxe' : 'init_wasm',
          stageId: null,
          stageFraction: 0,
          statusText: pqWarm.status === 'ready'
            ? 'Starting prover…'
            : 'Finishing background load of the post-quantum prover…',
          error: null,
          proveStartedAt: null,
          stageStartedAt: null,
          frozenProveMs: null,
          activeCircuitIndex: null,
          completedCircuits: 0,
          totalCircuits: null,
        },
      }));
      const worker = ensurePqWorker();
      const requestId = nextReqIdRef.current++;
      await new Promise<void>((resolve) => {
        pqWaitersRef.current.set(requestId, { resolve });
        worker.postMessage({
          type: 'prove',
          requestId,
          scenario,
          zk: true,
          threads: hwThreads,
          baseUrl: appBaseUrl,
        });
      });
    },
    [appBaseUrl, ensurePqWorker, hwThreads, pqWarm.status],
  );

  const runProveV6 = useCallback(
    async (scenario: ScenarioId) => {
      setV6States((prev) => ({
        ...prev,
        [scenario]: {
          ...prev[scenario],
          phase: v6Warm.status === 'ready' ? 'init_pxe' : 'loading_crs',
          stageId: null,
          stageFraction: 0,
          statusText: v6Warm.status === 'ready'
            ? 'Starting prover…'
            : 'Finishing background load of Barretenberg and reference string (6 MiB)…',
          error: null,
          proveStartedAt: null,
          stageStartedAt: null,
          frozenProveMs: null,
          activeCircuitIndex: null,
          completedCircuits: 0,
          totalCircuits: null,
        },
      }));
      const worker = ensureV6Worker();
      const requestId = nextReqIdRef.current++;
      await new Promise<void>((resolve) => {
        v6WaitersRef.current.set(requestId, { resolve });
        worker.postMessage({
          type: 'prove',
          requestId,
          scenario,
          threads: hwThreads,
          baseUrl: appBaseUrl,
        });
      });
    },
    [appBaseUrl, ensureV6Worker, hwThreads, v6Warm.status],
  );

  const runProveBoth = useCallback(async () => {
    setRunningBoth(true);
    try {
      await runProvePq(activeTab);
      await runProveV6(activeTab);
    } finally {
      setRunningBoth(false);
    }
  }, [activeTab, runProvePq, runProveV6]);

  const meta = SCENARIO_META[activeTab];
  const curPq = pqStates[activeTab];
  const curV6 = v6States[activeTab];
  const pqBusy = isBusy(curPq.phase);
  const v6Busy = isBusy(curV6.phase);
  const anyBusy = runningBoth || pqBusy || v6Busy;

  const pqLiveProveMs =
    curPq.phase === 'proving' && curPq.proveStartedAt !== null ? nowMs - curPq.proveStartedAt : null;
  const pqStageElapsedMs =
    curPq.phase === 'proving' && curPq.stageStartedAt !== null ? nowMs - curPq.stageStartedAt : 0;

  const v6LiveProveMs =
    curV6.phase === 'proving' && curV6.proveStartedAt !== null ? nowMs - curV6.proveStartedAt : null;
  const v6StageElapsedMs =
    curV6.phase === 'proving' && curV6.stageStartedAt !== null ? nowMs - curV6.stageStartedAt : 0;

  const activeSpeedup =
    curV6.result && curPq.result ? fmtSpeedup(curV6.result.proveMs, curPq.result.proveMs) : null;
  const activePqFaster =
    curV6.result && curPq.result ? curPq.result.proveMs < curV6.result.proveMs : false;

  return (
    <div className="app">
      <header className="header">
        <h1>Post-Quantum Aztec vs. Mainnet v6</h1>
        <p className="subtitle">
          Client-side zero-knowledge proving comparison — runs entirely in your browser.
        </p>
        {!coi && (
          <p className="coi-warning">
            Multi-threading unavailable — reload to enable SharedArrayBuffer.
          </p>
        )}
      </header>

      <nav className="tabs" aria-label="Scenarios">
        {SCENARIOS.map((id) => (
          <button
            key={id}
            type="button"
            className={`tab-btn ${activeTab === id ? 'active' : ''}`}
            onClick={() => setActiveTab(id)}
            data-testid={`tab-${id}`}
          >
            <span className="tab-title">{SCENARIO_META[id].title}</span>
            <span className="tab-sub">{SCENARIO_META[id].tabSub}</span>
          </button>
        ))}
      </nav>

      <section className="panel">
        <div className="panel-copy">
          <p className="scenario-desc">{meta.description}</p>
          <p className="full-tx-note">
            Unlike single-circuit privacy systems, each proof covers a full programmable Aztec
            transaction: account signature check, sponsored fee payment, contract logic, and
            protocol privacy kernels.
          </p>
        </div>
        <div className="actions">
          <button
            type="button"
            className="btn btn-both"
            disabled={anyBusy}
            onClick={() => void runProveBoth()}
            data-testid="btn-prove-both"
          >
            Compare Both
          </button>
          <button
            type="button"
            className="btn btn-pq"
            disabled={anyBusy}
            onClick={() => void runProvePq(activeTab)}
            data-testid="btn-prove-pq"
          >
            Prove PQ
          </button>
          <button
            type="button"
            className="btn btn-v6"
            disabled={anyBusy}
            onClick={() => void runProveV6(activeTab)}
            data-testid="btn-prove-v6"
          >
            Prove v6
          </button>
        </div>
      </section>

      <section className="cards-grid">
        {/* Post-Quantum Aztec Card (LEFT) */}
        <article className="card pq" data-testid="card-pq">
          <div className="card-header">
            <h2>Post-Quantum Aztec</h2>
            {pqWarm.status === 'loading' && curPq.phase === 'idle' && (
              <span className="preload-hint" data-testid="preload-pq">
                Preloading…
              </span>
            )}
            {pqWarm.status === 'error' && curPq.phase === 'idle' && (
              <span className="preload-hint error" data-testid="preload-pq" title={pqWarm.message}>
                Load error — click Prove to retry
              </span>
            )}
          </div>
          <StageProgressBar
            side="pq"
            stages={PQ_STAGES}
            phase={curPq.phase}
            stageId={curPq.stageId}
            stageFraction={curPq.stageFraction}
            statusText={curPq.statusText}
            liveProveMs={pqLiveProveMs}
            stageElapsedMs={pqStageElapsedMs}
          />
          <TxPipeline
            side="pq"
            nodes={PQ_PIPELINES[activeTab]}
            phase={curPq.phase}
            stageId={curPq.stageId}
            liveProveMs={pqLiveProveMs}
            activeCircuitIndex={curPq.activeCircuitIndex}
            completedCircuits={curPq.completedCircuits}
          />
          <div className="card-body">
            {curPq.result && !pqBusy ? (
              <>
                <div className="hero-metric">
                  <span className="hero-label">Prove Time</span>
                  <div className="hero-value-row">
                    <span className="hero-value" data-testid="pq-prove-ms">
                      {fmtMs(curPq.result.proveMs)}
                    </span>
                    {activeSpeedup && (
                      <span
                        className={`speedup-pill ${activePqFaster ? 'faster' : 'slower'}`}
                        data-testid="pq-speedup-pill"
                      >
                        {activeSpeedup}
                      </span>
                    )}
                  </div>
                </div>
                <table className="metrics-table">
                  <tbody>
                    <tr>
                      <th>Verify Time</th>
                      <td data-testid="pq-verify-ms">{fmtMs(curPq.result.verifyMs)}</td>
                    </tr>
                    <tr>
                      <th>Proof Size</th>
                      <td data-testid="pq-proof-size">{fmtBytes(curPq.result.proofBytesLen)}</td>
                    </tr>
                    <tr>
                      <th>Peak Memory</th>
                      <td data-testid="pq-memory">{fmtBytes(curPq.result.peakWasmBytes)}</td>
                    </tr>
                    <tr>
                      <th>Work</th>
                      <td data-testid="pq-work">
                        {`${curPq.result.cycles.toLocaleString()} cycles`}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </>
            ) : pqBusy ? (
              <div className="running-body">
                <div className="running-elapsed">
                  {curPq.phase === 'proving' && pqLiveProveMs !== null
                    ? fmtElapsed(pqLiveProveMs)
                    : curPq.frozenProveMs !== null
                      ? fmtMs(curPq.frozenProveMs)
                      : '…'}
                </div>
                <div className="running-caption">
                  {curPq.phase === 'proving'
                    ? 'Time to prove'
                    : curPq.phase === 'verifying'
                      ? 'Prove time'
                      : 'Getting ready'}
                </div>
              </div>
            ) : (
              <div className="empty-state">
                Click <strong>Prove PQ</strong> or <strong>Compare Both</strong> to run.
              </div>
            )}
          </div>
        </article>

        {/* Mainnet v6 Card (RIGHT) */}
        <article className="card v6" data-testid="card-v6">
          <div className="card-header">
            <h2>Aztec Mainnet v6</h2>
            {v6Warm.status === 'loading' && curV6.phase === 'idle' && (
              <span className="preload-hint" data-testid="preload-v6">
                Preloading…
              </span>
            )}
            {v6Warm.status === 'error' && curV6.phase === 'idle' && (
              <span className="preload-hint error" data-testid="preload-v6" title={v6Warm.message}>
                Load error — click Prove to retry
              </span>
            )}
          </div>
          <StageProgressBar
            side="v6"
            stages={V6_STAGES}
            phase={curV6.phase}
            stageId={curV6.stageId}
            stageFraction={curV6.stageFraction}
            statusText={curV6.statusText}
            liveProveMs={v6LiveProveMs}
            stageElapsedMs={v6StageElapsedMs}
          />
          <TxPipeline
            side="v6"
            nodes={V6_PIPELINES[activeTab]}
            phase={curV6.phase}
            stageId={curV6.stageId}
            liveProveMs={v6LiveProveMs}
            activeCircuitIndex={curV6.activeCircuitIndex}
            completedCircuits={curV6.completedCircuits}
          />
          <div className="card-body">
            {curV6.result && !v6Busy ? (
              <>
                <div className="hero-metric">
                  <span className="hero-label">Prove Time</span>
                  <div className="hero-value-row">
                    <span className="hero-value" data-testid="v6-prove-ms">
                      {fmtMs(curV6.result.proveMs)}
                    </span>
                  </div>
                </div>
                <table className="metrics-table">
                  <tbody>
                    <tr>
                      <th>Verify Time</th>
                      <td data-testid="v6-verify-ms">{fmtMs(curV6.result.verifyMs)}</td>
                    </tr>
                    <tr>
                      <th>Proof Size</th>
                      <td data-testid="v6-proof-size">{fmtBytes(curV6.result.proofBytesLen)}</td>
                    </tr>
                    <tr>
                      <th>Peak Memory</th>
                      <td data-testid="v6-memory">{fmtBytes(curV6.result.peakWasmBytes)}</td>
                    </tr>
                    <tr>
                      <th>Work</th>
                      <td data-testid="v6-work">
                        {curV6.result.totalGates
                          ? `${curV6.result.totalGates.toLocaleString()} gates (${curV6.result.circuitsCount ?? '?'} circuits)`
                          : '—'}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </>
            ) : v6Busy ? (
              <div className="running-body">
                <div className="running-elapsed">
                  {curV6.phase === 'proving' && v6LiveProveMs !== null
                    ? fmtElapsed(v6LiveProveMs)
                    : curV6.frozenProveMs !== null
                      ? fmtMs(curV6.frozenProveMs)
                      : '…'}
                </div>
                <div className="running-caption">
                  {curV6.phase === 'proving'
                    ? 'Time to prove'
                    : curV6.phase === 'verifying'
                      ? 'Prove time'
                      : 'Getting ready'}
                </div>
              </div>
            ) : (
              <div className="empty-state">
                Click <strong>Prove v6</strong> or <strong>Compare Both</strong> to run.
              </div>
            )}
          </div>
        </article>
      </section>

      <section className="summary-section">
        <h2>Summary</h2>
        <div className="summary-table-wrap">
          <table className="summary-table" data-testid="summary-table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>PQ Prove</th>
                <th>v6 Prove</th>
                <th>Speedup</th>
                <th>Proof Size (PQ / v6)</th>
                <th>Peak Memory (PQ / v6)</th>
              </tr>
            </thead>
            <tbody>
              {SCENARIOS.map((id) => {
                const pq = pqStates[id];
                const v6 = v6States[id];
                const speedup =
                  v6.result && pq.result ? fmtSpeedup(v6.result.proveMs, pq.result.proveMs) : '—';
                const proofSizes =
                  pq.result && v6.result
                    ? `${fmtBytes(pq.result.proofBytesLen)} / ${fmtBytes(v6.result.proofBytesLen)}`
                    : pq.result
                      ? `${fmtBytes(pq.result.proofBytesLen)} / —`
                      : v6.result
                        ? `— / ${fmtBytes(v6.result.proofBytesLen)}`
                        : '—';
                const memoryPair =
                  pq.result && v6.result
                    ? `${fmtBytes(pq.result.peakWasmBytes)} / ${fmtBytes(v6.result.peakWasmBytes)}`
                    : pq.result
                      ? `${fmtBytes(pq.result.peakWasmBytes)} / —`
                      : v6.result
                        ? `— / ${fmtBytes(v6.result.peakWasmBytes)}`
                        : '—';
                return (
                  <tr key={id} data-testid={`summary-row-${id}`}>
                    <td>{SCENARIO_META[id].title}</td>
                    <td className="mono">{pq.result ? fmtMs(pq.result.proveMs) : '—'}</td>
                    <td className="mono">{v6.result ? fmtMs(v6.result.proveMs) : '—'}</td>
                    <td className="mono">{speedup}</td>
                    <td className="mono">{proofSizes}</td>
                    <td className="mono">{memoryPair}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
