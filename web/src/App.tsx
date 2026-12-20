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

const PQ_STAGES: StageConfig[] = [
  { id: 'prepare', label: 'Prepare & Sign', color: '#38bdf8', weight: 18, tauSec: 1.2 },
  { id: 'prove', label: 'Execute & Prove', color: '#34d399', weight: 67, tauSec: 2.5 },
  { id: 'verify', label: 'Verify', color: '#fbbf24', weight: 15, tauSec: 0.4 },
];

const V6_STAGES: StageConfig[] = [
  { id: 'simulate', label: 'Simulate', color: '#38bdf8', weight: 15, tauSec: 1.2 },
  { id: 'fold', label: 'Fold Circuits', color: '#a78bfa', weight: 45, tauSec: 1.5 },
  { id: 'finalize', label: 'Finalize Proof', color: '#f472b6', weight: 30, tauSec: 2.8 },
  { id: 'verify', label: 'Verify', color: '#fbbf24', weight: 10, tauSec: 0.4 },
];

interface SideState<R, S extends StageId> {
  phase: WorkerPhase;
  stageId: S | null;
  stageFraction: number;
  statusText: string;
  result: R | null;
  error: string | null;
  startedAt: number | null;
  stageStartedAt: number | null;
  finishedMs: number | null;
}

interface WarmState {
  ready: boolean;
  message: string;
}

const EMPTY_SIDE = <R, S extends StageId>(): SideState<R, S> => ({
  phase: 'idle',
  stageId: null,
  stageFraction: 0,
  statusText: 'Ready',
  result: null,
  error: null,
  startedAt: null,
  stageStartedAt: null,
  finishedMs: null,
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
      'Proves the passport holder is 18 or older without revealing identity details. Note: Post-Quantum verifies the full RSA-2048 passport signature directly, while Mainnet v6 recursively verifies a pre-computed proof.',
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

interface StageProgressBarProps {
  side: 'pq' | 'v6';
  stages: StageConfig[];
  phase: WorkerPhase;
  stageId: StageId | null;
  stageFraction: number;
  statusText: string;
  elapsedMs: number | null;
  stageElapsedMs: number;
}

function StageProgressBar({
  side,
  stages,
  phase,
  stageId,
  stageFraction,
  statusText,
  elapsedMs,
  stageElapsedMs,
}: StageProgressBarProps) {
  const busy = isBusy(phase);
  const done = phase === 'verified';
  const errored = phase === 'error';

  const activeIdx = done
    ? stages.length
    : stageId
      ? stages.findIndex((s) => s.id === stageId)
      : busy
        ? 0
        : -1;

  const headline = done
    ? '✓ Verified'
    : errored
      ? statusText
      : activeIdx >= 0 && activeIdx < stages.length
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
        {(busy || (done && elapsedMs !== null)) && elapsedMs !== null && (
          <span
            className={`elapsed-timer ${busy ? 'running' : 'done'}`}
            data-testid={`elapsed-${side}`}
          >
            {fmtElapsed(elapsedMs)}
          </span>
        )}
      </div>

      {(busy || done) && (
        <>
          <div className="stage-bar" data-testid={`progress-${side}`} role="progressbar">
            {stages.map((stage, idx) => {
              let fillPct = 0;
              let isActive = false;
              if (done || idx < activeIdx) {
                fillPct = 100;
              } else if (idx === activeIdx && busy) {
                isActive = true;
                if (stage.id === 'fold' && stageFraction > 0) {
                  fillPct = Math.max(8, Math.min(98, stageFraction * 100));
                } else {
                  const base = Math.max(0.08, Math.min(0.6, stageFraction || 0.12));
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
                  data-stage-state={done || idx < activeIdx ? 'done' : isActive ? 'active' : 'pending'}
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
                done || idx < activeIdx ? 'done' : idx === activeIdx && busy ? 'active' : 'pending';
              return (
                <span key={stage.id} className={`stage-legend-item ${cls}`}>
                  <span className="stage-dot" style={{ backgroundColor: stage.color }} />
                  {cls === 'done' ? `✓ ${stage.label}` : stage.label}
                </span>
              );
            })}
          </div>

          {description && (
            <p className="stage-desc" data-testid={`stage-desc-${side}`}>
              {description}
            </p>
          )}
        </>
      )}
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ScenarioId>('token');
  const [runningBoth, setRunningBoth] = useState<boolean>(false);
  const [nowMs, setNowMs] = useState<number>(() => performance.now());

  const [pqWarm, setPqWarm] = useState<WarmState>({ ready: false, message: 'Preloading…' });
  const [v6Warm, setV6Warm] = useState<WarmState>({ ready: false, message: 'Preloading…' });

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
          setPqWarm({ ready: msg.ready, message: msg.message });
          return;
        }
        const now = performance.now();
        if (msg.type === 'status') {
          setPqStates((prev) => {
            const cur = prev[msg.scenario];
            const nextStage = msg.stageId ?? cur.stageId;
            const stageChanged = nextStage !== cur.stageId;
            return {
              ...prev,
              [msg.scenario]: {
                ...cur,
                phase: msg.phase,
                stageId: nextStage,
                stageFraction: msg.stageFraction ?? (stageChanged ? 0.1 : cur.stageFraction),
                statusText: msg.message,
                error: null,
                startedAt: cur.startedAt ?? now,
                stageStartedAt: stageChanged || !cur.stageStartedAt ? now : cur.stageStartedAt,
                finishedMs: null,
              },
            };
          });
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setPqStates((prev) => {
            const cur = prev[s];
            return {
              ...prev,
              [s]: {
                phase: 'verified',
                stageId: 'verify',
                stageFraction: 1,
                statusText: 'Verified',
                result: msg.result,
                error: null,
                startedAt: cur.startedAt,
                stageStartedAt: cur.stageStartedAt,
                finishedMs: cur.startedAt !== null ? now - cur.startedAt : msg.result.proveMs,
              },
            };
          });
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
              finishedMs: null,
            },
          }));
          pqWaitersRef.current.get(msg.requestId)?.resolve();
          pqWaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        const tab = activeTabRef.current;
        setPqStates((prev) => ({
          ...prev,
          [tab]: { ...prev[tab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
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
          setV6Warm({ ready: msg.ready, message: msg.message });
          return;
        }
        const now = performance.now();
        if (msg.type === 'status') {
          setV6States((prev) => {
            const cur = prev[msg.scenario];
            const nextStage = msg.stageId ?? cur.stageId;
            const stageChanged = nextStage !== cur.stageId;
            return {
              ...prev,
              [msg.scenario]: {
                ...cur,
                phase: msg.phase,
                stageId: nextStage,
                stageFraction: msg.stageFraction ?? (stageChanged ? 0.1 : cur.stageFraction),
                statusText: msg.message,
                error: null,
                startedAt: cur.startedAt ?? now,
                stageStartedAt: stageChanged || !cur.stageStartedAt ? now : cur.stageStartedAt,
                finishedMs: null,
              },
            };
          });
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setV6States((prev) => {
            const cur = prev[s];
            return {
              ...prev,
              [s]: {
                phase: 'verified',
                stageId: 'verify',
                stageFraction: 1,
                statusText: 'Verified',
                result: msg.result,
                error: null,
                startedAt: cur.startedAt,
                stageStartedAt: cur.stageStartedAt,
                finishedMs: cur.startedAt !== null ? now - cur.startedAt : msg.result.proveMs,
              },
            };
          });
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
              finishedMs: null,
            },
          }));
          v6WaitersRef.current.get(msg.requestId)?.resolve();
          v6WaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        const tab = activeTabRef.current;
        setV6States((prev) => ({
          ...prev,
          [tab]: { ...prev[tab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
      };
      v6WorkerRef.current = worker;
    }
    return v6WorkerRef.current;
  }, []);

  // Silently preload both provers and the minimal 6 MiB compressed reference string on page load.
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
    // Brief delay if COI service worker is about to reload the page.
    const timer = window.setTimeout(startWarmup, 400);
    return () => window.clearTimeout(timer);
  }, [appBaseUrl, coi, ensurePqWorker, ensureV6Worker, hwThreads]);

  useEffect(() => {
    return () => {
      pqWorkerRef.current?.terminate();
      v6WorkerRef.current?.terminate();
    };
  }, []);

  // Tick live elapsed timer every 50 ms only while a proof is actively running.
  const anyScenarioBusy =
    runningBoth ||
    SCENARIOS.some((id) => isBusy(pqStates[id].phase) || isBusy(v6States[id].phase));

  useEffect(() => {
    if (!anyScenarioBusy) return undefined;
    setNowMs(performance.now());
    const id = window.setInterval(() => {
      setNowMs(performance.now());
    }, 50);
    return () => window.clearInterval(id);
  }, [anyScenarioBusy]);

  const runProvePq = useCallback(
    async (scenario: ScenarioId) => {
      const now = performance.now();
      setNowMs(now);
      setPqStates((prev) => ({
        ...prev,
        [scenario]: {
          ...prev[scenario],
          phase: pqWarm.ready ? 'init_pxe' : 'init_wasm',
          stageId: 'prepare',
          stageFraction: 0.1,
          statusText: pqWarm.ready
            ? 'Preparing transaction inputs…'
            : 'Finishing background load of the post-quantum prover…',
          error: null,
          startedAt: now,
          stageStartedAt: now,
          finishedMs: null,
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
    [appBaseUrl, ensurePqWorker, hwThreads, pqWarm.ready],
  );

  const runProveV6 = useCallback(
    async (scenario: ScenarioId) => {
      const now = performance.now();
      setNowMs(now);
      setV6States((prev) => ({
        ...prev,
        [scenario]: {
          ...prev[scenario],
          phase: v6Warm.ready ? 'init_pxe' : 'loading_crs',
          stageId: 'simulate',
          stageFraction: 0.1,
          statusText: v6Warm.ready
            ? 'Simulating private contract execution…'
            : 'Finishing background download of reference string (6 MiB) and Barretenberg…',
          error: null,
          startedAt: now,
          stageStartedAt: now,
          finishedMs: null,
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
    [appBaseUrl, ensureV6Worker, hwThreads, v6Warm.ready],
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

  const pqElapsedMs = pqBusy
    ? curPq.startedAt !== null
      ? nowMs - curPq.startedAt
      : 0
    : curPq.finishedMs;
  const pqStageElapsedMs =
    pqBusy && curPq.stageStartedAt !== null ? nowMs - curPq.stageStartedAt : 0;

  const v6ElapsedMs = v6Busy
    ? curV6.startedAt !== null
      ? nowMs - curV6.startedAt
      : 0
    : curV6.finishedMs;
  const v6StageElapsedMs =
    v6Busy && curV6.stageStartedAt !== null ? nowMs - curV6.stageStartedAt : 0;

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
        <p className="scenario-desc">{meta.description}</p>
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
            {!pqWarm.ready && curPq.phase === 'idle' && (
              <span className="preload-hint" data-testid="preload-pq">
                Preloading…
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
            elapsedMs={pqElapsedMs}
            stageElapsedMs={pqStageElapsedMs}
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
                <div className="running-elapsed">{fmtElapsed(pqElapsedMs ?? 0)}</div>
                <div className="running-caption">Elapsed time</div>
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
            {!v6Warm.ready && curV6.phase === 'idle' && (
              <span className="preload-hint" data-testid="preload-v6">
                Preloading…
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
            elapsedMs={v6ElapsedMs}
            stageElapsedMs={v6StageElapsedMs}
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
                <div className="running-elapsed">{fmtElapsed(v6ElapsedMs ?? 0)}</div>
                <div className="running-caption">Elapsed time</div>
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
                return (
                  <tr key={id} data-testid={`summary-row-${id}`}>
                    <td>{SCENARIO_META[id].title}</td>
                    <td className="mono">{pq.result ? fmtMs(pq.result.proveMs) : '—'}</td>
                    <td className="mono">{v6.result ? fmtMs(v6.result.proveMs) : '—'}</td>
                    <td className="mono">{speedup}</td>
                    <td className="mono">{proofSizes}</td>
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
