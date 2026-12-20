import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  PqProveResult,
  PqWorkerMessage,
  ScenarioId,
  V6ProveResult,
  V6WorkerMessage,
  WorkerPhase,
} from './types';

interface SideState<R> {
  phase: WorkerPhase;
  statusText: string;
  result: R | null;
  error: string | null;
}

const EMPTY_SIDE = <R,>(): SideState<R> => ({
  phase: 'idle',
  statusText: 'Ready',
  result: null,
  error: null,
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
    tabSub: 'Schnorr vs. leanSPHINCS',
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
      'Proves the passport holder is 18 or older without revealing identity details. Note: Mainnet v6 recursively verifies a pre-computed proof, while Post-Quantum verifies the full RSA-2048 passport signature directly.',
  },
};

function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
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

export default function App() {
  const [activeTab, setActiveTab] = useState<ScenarioId>('token');
  const [runningBoth, setRunningBoth] = useState<boolean>(false);

  const [v6States, setV6States] = useState<Record<ScenarioId, SideState<V6ProveResult>>>({
    token: EMPTY_SIDE(),
    eth_sig: EMPTY_SIDE(),
    zkpassport: EMPTY_SIDE(),
  });

  const [pqStates, setPqStates] = useState<Record<ScenarioId, SideState<PqProveResult>>>({
    token: EMPTY_SIDE(),
    eth_sig: EMPTY_SIDE(),
    zkpassport: EMPTY_SIDE(),
  });

  const coi = typeof window !== 'undefined' ? Boolean(window.crossOriginIsolated) : false;
  const hwThreads = typeof navigator !== 'undefined' ? Math.max(2, Math.min(navigator.hardwareConcurrency || 4, 8)) : 4;
  const appBaseUrl = typeof window !== 'undefined' ? new URL('./', window.location.href).href : '/';

  const v6WorkerRef = useRef<Worker | null>(null);
  const pqWorkerRef = useRef<Worker | null>(null);
  const nextReqIdRef = useRef<number>(1);
  const v6WaitersRef = useRef(new Map<number, { resolve: () => void }>());
  const pqWaitersRef = useRef(new Map<number, { resolve: () => void }>());

  const ensureV6Worker = useCallback(() => {
    if (!v6WorkerRef.current) {
      const worker = new Worker(new URL('./workers/v6-worker.ts', import.meta.url), {
        type: 'module',
      });
      worker.onmessage = (ev: MessageEvent<V6WorkerMessage>) => {
        const msg = ev.data;
        if (msg.type === 'status') {
          setV6States((prev) => ({
            ...prev,
            [msg.scenario]: {
              ...prev[msg.scenario],
              phase: msg.phase,
              statusText: msg.message,
              error: null,
            },
          }));
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setV6States((prev) => ({
            ...prev,
            [s]: {
              phase: 'verified',
              statusText: 'Verified',
              result: msg.result,
              error: null,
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
            },
          }));
          v6WaitersRef.current.get(msg.requestId)?.resolve();
          v6WaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        setV6States((prev) => ({
          ...prev,
          [activeTab]: { ...prev[activeTab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
      };
      v6WorkerRef.current = worker;
    }
    return v6WorkerRef.current;
  }, [activeTab]);

  const ensurePqWorker = useCallback(() => {
    if (!pqWorkerRef.current) {
      const worker = new Worker(new URL('./workers/pq-worker.ts', import.meta.url), {
        type: 'module',
      });
      worker.onmessage = (ev: MessageEvent<PqWorkerMessage>) => {
        const msg = ev.data;
        if (msg.type === 'status') {
          setPqStates((prev) => ({
            ...prev,
            [msg.scenario]: {
              ...prev[msg.scenario],
              phase: msg.phase,
              statusText: msg.message,
              error: null,
            },
          }));
        } else if (msg.type === 'prove_ok') {
          const s = msg.result.scenario;
          setPqStates((prev) => ({
            ...prev,
            [s]: {
              phase: 'verified',
              statusText: 'Verified',
              result: msg.result,
              error: null,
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
            },
          }));
          pqWaitersRef.current.get(msg.requestId)?.resolve();
          pqWaitersRef.current.delete(msg.requestId);
        }
      };
      worker.onerror = (ev) => {
        const errMsg = ev.message || 'Prover crashed unexpectedly';
        setPqStates((prev) => ({
          ...prev,
          [activeTab]: { ...prev[activeTab], phase: 'error', statusText: errMsg, error: errMsg },
        }));
      };
      pqWorkerRef.current = worker;
    }
    return pqWorkerRef.current;
  }, [activeTab]);

  useEffect(() => {
    return () => {
      v6WorkerRef.current?.terminate();
      pqWorkerRef.current?.terminate();
    };
  }, []);

  const runProveV6 = useCallback(
    async (scenario: ScenarioId) => {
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
    [appBaseUrl, ensureV6Worker, hwThreads],
  );

  const runProvePq = useCallback(
    async (scenario: ScenarioId) => {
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
    [appBaseUrl, ensurePqWorker, hwThreads],
  );

  const runProveBoth = useCallback(async () => {
    setRunningBoth(true);
    try {
      await runProveV6(activeTab);
      await runProvePq(activeTab);
    } finally {
      setRunningBoth(false);
    }
  }, [activeTab, runProvePq, runProveV6]);

  const meta = SCENARIO_META[activeTab];
  const curV6 = v6States[activeTab];
  const curPq = pqStates[activeTab];
  const anyBusy = runningBoth || isBusy(curV6.phase) || isBusy(curPq.phase);
  const activeSpeedup =
    curV6.result && curPq.result ? fmtSpeedup(curV6.result.proveMs, curPq.result.proveMs) : null;
  const activePqFaster =
    curV6.result && curPq.result ? curPq.result.proveMs < curV6.result.proveMs : false;

  return (
    <div className="app">
      <header className="header">
        <h1>Aztec Mainnet v6 vs. Post-Quantum</h1>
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
            className="btn btn-v6"
            disabled={anyBusy}
            onClick={() => void runProveV6(activeTab)}
            data-testid="btn-prove-v6"
          >
            Prove v6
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
        </div>
      </section>

      <section className="cards-grid">
        {/* Mainnet v6 Card */}
        <article className="card v6" data-testid="card-v6">
          <div className="card-header">
            <h2>Aztec Mainnet v6</h2>
          </div>
          <div
            className={`status-bar ${
              curV6.phase === 'verified'
                ? 'verified'
                : curV6.phase === 'error'
                  ? 'error'
                  : isBusy(curV6.phase)
                    ? 'busy'
                    : ''
            }`}
            data-testid="status-v6"
            data-phase={curV6.phase}
          >
            {curV6.phase === 'verified' ? '✓ Verified' : curV6.statusText}
          </div>
          <div className="card-body">
            {curV6.result ? (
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
            ) : (
              <div className="empty-state">
                Click <strong>Prove v6</strong> or <strong>Compare Both</strong> to run.
              </div>
            )}
          </div>
        </article>

        {/* Post-Quantum Aztec Card */}
        <article className="card pq" data-testid="card-pq">
          <div className="card-header">
            <h2>Post-Quantum Aztec</h2>
          </div>
          <div
            className={`status-bar ${
              curPq.phase === 'verified'
                ? 'verified'
                : curPq.phase === 'error'
                  ? 'error'
                  : isBusy(curPq.phase)
                    ? 'busy'
                    : ''
            }`}
            data-testid="status-pq"
            data-phase={curPq.phase}
          >
            {curPq.phase === 'verified' ? '✓ Verified' : curPq.statusText}
          </div>
          <div className="card-body">
            {curPq.result ? (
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
            ) : (
              <div className="empty-state">
                Click <strong>Prove PQ</strong> or <strong>Compare Both</strong> to run.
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
                <th>v6 Prove</th>
                <th>PQ Prove</th>
                <th>Speedup</th>
                <th>Proof Size (v6 / PQ)</th>
              </tr>
            </thead>
            <tbody>
              {SCENARIOS.map((id) => {
                const v6 = v6States[id];
                const pq = pqStates[id];
                const speedup =
                  v6.result && pq.result ? fmtSpeedup(v6.result.proveMs, pq.result.proveMs) : '—';
                const proofSizes =
                  v6.result && pq.result
                    ? `${fmtBytes(v6.result.proofBytesLen)} / ${fmtBytes(pq.result.proofBytesLen)}`
                    : v6.result
                      ? `${fmtBytes(v6.result.proofBytesLen)} / —`
                      : pq.result
                        ? `— / ${fmtBytes(pq.result.proofBytesLen)}`
                        : '—';
                return (
                  <tr key={id} data-testid={`summary-row-${id}`}>
                    <td>{SCENARIO_META[id].title}</td>
                    <td className="mono">{v6.result ? fmtMs(v6.result.proveMs) : '—'}</td>
                    <td className="mono">{pq.result ? fmtMs(pq.result.proveMs) : '—'}</td>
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
