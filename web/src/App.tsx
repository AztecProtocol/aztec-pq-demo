import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DEFAULT_ETH_MESSAGE,
  DEFAULT_ETH_NONCE,
  DEFAULT_ETH_PRIVATE_KEY_HEX,
  generateRandomEthKey,
  signEip191,
} from './lib/eth-sign';
import type {
  PqProveResult,
  PqTamperResult,
  PqWorkerMessage,
  ScenarioId,
  V6ProveResult,
  V6TamperResult,
  V6WorkerMessage,
  WorkerPhase,
} from './types';

interface SideState<R, T> {
  phase: WorkerPhase;
  statusText: string;
  result: R | null;
  tamper: T | null;
  error: string | null;
}

const EMPTY_SIDE = <R, T>(): SideState<R, T> => ({
  phase: 'idle',
  statusText: 'Idle — ready to prove offline.',
  result: null,
  tamper: null,
  error: null,
});

const SCENARIO_META: Record<
  ScenarioId,
  {
    title: string;
    tabSub: string;
    v6Arch: string;
    pqArch: string;
  }
> = {
  token: {
    title: '1. Private Token Transfer',
    tabSub: 'Token::transfer vs token_transfer',
    v6Arch: 'SchnorrAccount + SponsoredFPC + Token::transfer (§8.10 non-revealing delivery, 0 handshakes)',
    pqArch: 'leanSPHINCS + SponsoredFPC + PrivateToken::transfer (unconstrained pq-notes, 0 mulmod)',
  },
  eth_sig: {
    title: '2. Ethereum Signature Claim',
    tabSub: 'EIP-191 + secp256k1',
    v6Arch: 'SchnorrAccount + SponsoredFPC + EthSigClaim (in-circuit Keccak256 + ecdsa_secp256k1 + ClaimNote)',
    pqArch: 'leanSPHINCS + SponsoredFPC + EthSigClaim (GLV secp256k1 + fused 2R+P + unconstrained pq-notes)',
  },
  zkpassport: {
    title: '3. zkPassport Verification',
    tabSub: 'Recursive UltraHonk vs Direct PQ ICAO-9303',
    v6Arch: 'Recursively verifies pre-computed outer_count_5_age.json UltraHonk proof (zkpassport_aztec_verifier v0.2.0-beta.8, dev_mode=false)',
    pqArch: 'Direct 100% PQ ICAO-9303 (SHA-256 + O(n) poly RSA-2048 + depth-16 CSCA Merkle + anchor-bound date + unconstrained pq-notes)',
  },
};

function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return '—';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s (${Math.round(ms)} ms)`;
  return `${ms.toFixed(1)} ms`;
}

function fmtBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function shortHex(hex: string | undefined | null, keep = 10): string {
  if (!hex) return '—';
  if (hex.length <= keep * 2 + 2) return hex;
  return `${hex.slice(0, keep + 2)}…${hex.slice(-keep)}`;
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
  const [pqZk, setPqZk] = useState<boolean>(true);
  const [runningBoth, setRunningBoth] = useState<boolean>(false);

  // Scenario 1 inputs
  const [tokenAmount, setTokenAmount] = useState<number>(250);
  const [tokenSeed, setTokenSeed] = useState<number>(1);

  // Scenario 2 inputs
  const [ethMessage, setEthMessage] = useState<string>(DEFAULT_ETH_MESSAGE);
  const [ethNonce, setEthNonce] = useState<number>(DEFAULT_ETH_NONCE);
  const [ethPrivKeyHex, setEthPrivKeyHex] = useState<string>(DEFAULT_ETH_PRIVATE_KEY_HEX);

  const ethDerived = useMemo(() => {
    try {
      return { data: signEip191(ethMessage, ethPrivKeyHex, ethNonce), error: null };
    } catch (err) {
      return { data: null, error: err instanceof Error ? err.message : String(err) };
    }
  }, [ethMessage, ethPrivKeyHex, ethNonce]);

  const [v6States, setV6States] = useState<Record<ScenarioId, SideState<V6ProveResult, V6TamperResult>>>({
    token: EMPTY_SIDE(),
    eth_sig: EMPTY_SIDE(),
    zkpassport: EMPTY_SIDE(),
  });

  const [pqStates, setPqStates] = useState<Record<ScenarioId, SideState<PqProveResult, PqTamperResult>>>({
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
              statusText: `Verified locally via Barretenberg (${fmtMs(msg.result.verifyMs)})`,
              result: msg.result,
              tamper: null,
              error: null,
            },
          }));
          v6WaitersRef.current.get(msg.requestId)?.resolve();
          v6WaitersRef.current.delete(msg.requestId);
        } else if (msg.type === 'tamper_ok') {
          const s = msg.result.scenario;
          setV6States((prev) => ({
            ...prev,
            [s]: {
              ...prev[s],
              phase: 'verified',
              statusText: msg.result.verified
                ? 'WARNING: tampered proof was accepted!'
                : `Tampered field #${msg.result.fieldIndex} REJECTED (${fmtMs(msg.result.verifyMs)})`,
              tamper: msg.result,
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
        const errMsg = ev.message || 'v6 worker crashed unexpectedly';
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
              statusText: `Verified via Ring-0 verifyPqTx (ZK ${msg.result.zk ? 'ON' : 'OFF'}, ${fmtMs(msg.result.verifyMs)})`,
              result: msg.result,
              tamper: null,
              error: null,
            },
          }));
          pqWaitersRef.current.get(msg.requestId)?.resolve();
          pqWaitersRef.current.delete(msg.requestId);
        } else if (msg.type === 'tamper_ok') {
          const s = msg.result.scenario;
          const bothRejected = msg.result.proofTamperRejected && msg.result.stmtTamperRejected;
          setPqStates((prev) => ({
            ...prev,
            [s]: {
              ...prev[s],
              phase: 'verified',
              statusText: bothRejected
                ? `Tampered proof & statement REJECTED (${fmtMs(msg.result.verifyMs)})`
                : 'WARNING: tamper test did not reject both mutations!',
              tamper: msg.result,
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
        const errMsg = ev.message || 'PQ worker crashed unexpectedly';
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
      if (scenario === 'eth_sig' && !ethDerived.data) {
        setV6States((prev) => ({
          ...prev,
          eth_sig: {
            ...prev.eth_sig,
            phase: 'error',
            statusText: ethDerived.error ?? 'Invalid Eth signature parameters',
            error: ethDerived.error,
          },
        }));
        return;
      }
      const worker = ensureV6Worker();
      const requestId = nextReqIdRef.current++;
      await new Promise<void>((resolve) => {
        v6WaitersRef.current.set(requestId, { resolve });
        worker.postMessage({
          type: 'prove',
          requestId,
          scenario,
          token: scenario === 'token' ? { amount: tokenAmount, recipientSeed: tokenSeed } : undefined,
          ethSig: scenario === 'eth_sig' ? ethDerived.data ?? undefined : undefined,
          threads: hwThreads,
          baseUrl: appBaseUrl,
        });
      });
    },
    [appBaseUrl, ensureV6Worker, ethDerived, hwThreads, tokenAmount, tokenSeed],
  );

  const runProvePq = useCallback(
    async (scenario: ScenarioId) => {
      if (scenario === 'eth_sig' && !ethDerived.data) {
        setPqStates((prev) => ({
          ...prev,
          eth_sig: {
            ...prev.eth_sig,
            phase: 'error',
            statusText: ethDerived.error ?? 'Invalid Eth signature parameters',
            error: ethDerived.error,
          },
        }));
        return;
      }
      const worker = ensurePqWorker();
      const requestId = nextReqIdRef.current++;
      await new Promise<void>((resolve) => {
        pqWaitersRef.current.set(requestId, { resolve });
        worker.postMessage({
          type: 'prove',
          requestId,
          scenario,
          zk: pqZk,
          token: scenario === 'token' ? { amount: tokenAmount, recipientSeed: tokenSeed } : undefined,
          ethSig: scenario === 'eth_sig' ? ethDerived.data ?? undefined : undefined,
          threads: hwThreads,
          baseUrl: appBaseUrl,
        });
      });
    },
    [appBaseUrl, ensurePqWorker, ethDerived, hwThreads, pqZk, tokenAmount, tokenSeed],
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

  const runTamperV6 = useCallback(
    (scenario: ScenarioId) => {
      const worker = ensureV6Worker();
      const requestId = nextReqIdRef.current++;
      worker.postMessage({ type: 'tamper', requestId, scenario, baseUrl: appBaseUrl });
    },
    [appBaseUrl, ensureV6Worker],
  );

  const runTamperPq = useCallback(
    (scenario: ScenarioId) => {
      const worker = ensurePqWorker();
      const requestId = nextReqIdRef.current++;
      worker.postMessage({ type: 'tamper', requestId, scenario, baseUrl: appBaseUrl });
    },
    [appBaseUrl, ensurePqWorker],
  );

  const meta = SCENARIO_META[activeTab];
  const curV6 = v6States[activeTab];
  const curPq = pqStates[activeTab];
  const anyBusy = runningBoth || isBusy(curV6.phase) || isBusy(curPq.phase);

  const scenarios: ScenarioId[] = ['token', 'eth_sig', 'zkpassport'];

  return (
    <div className="app">
      <header className="header">
        <div className="title-block">
          <h1>Aztec Proving Benchmark: Mainnet v6 vs. Post-Quantum zkVM</h1>
          <p className="subtitle">
            Client-side offline Web Worker proving comparison — ClientIVC / Chonk (BN254/Grumpkin) vs. Binary-Field WHIR zkVM (Ring-0 KERNEL_VK).
          </p>
        </div>

        <div className="badges-row">
          <span className="badge ok" data-testid="badge-offline">
            ● OFFLINE (Zero Network)
          </span>
          <span
            className={`badge ${coi ? 'ok' : 'danger'}`}
            data-testid="badge-coi"
          >
            crossOriginIsolated: {String(coi)}
          </span>
          <span className="badge" data-testid="badge-threads">
            Threads: {coi ? hwThreads : 1} (hw={navigator.hardwareConcurrency || '?'})
          </span>
          <label className="zk-toggle" data-testid="toggle-pq-zk-label">
            <input
              type="checkbox"
              checked={pqZk}
              onChange={(e) => setPqZk(e.target.checked)}
              data-testid="toggle-pq-zk"
            />
            <span>
              {pqZk ? 'ZK Enabled (Mainnet-equivalent)' : 'ZK Disabled (Unblinded)'}
            </span>
          </label>
        </div>
      </header>

      <nav className="tabs" aria-label="Benchmark scenarios">
        {scenarios.map((id) => (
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
        <div className="arch-compare">
          <div className="arch-pill v6">
            <strong>Aztec Mainnet v6.1.0 (Chonk / ClientIVC)</strong>
            <code>{meta.v6Arch}</code>
          </div>
          <div className="arch-pill pq">
            <strong>Post-Quantum zkVM (WHIR + Ring-0 KERNEL_VK)</strong>
            <code>{meta.pqArch}</code>
          </div>
        </div>

        {activeTab === 'token' && (
          <div className="inputs-grid">
            <div className="field">
              <label htmlFor="token-amount">Amount (1–1000)</label>
              <input
                id="token-amount"
                type="number"
                min={1}
                max={1000}
                value={tokenAmount}
                onChange={(e) => {
                  const val = Math.max(1, Math.min(1000, Math.floor(Number(e.target.value) || 1)));
                  setTokenAmount(val);
                }}
                data-testid="input-token-amount"
              />
            </div>
            <div className="field">
              <label htmlFor="token-seed">Recipient Seed</label>
              <input
                id="token-seed"
                type="number"
                min={1}
                value={tokenSeed}
                onChange={(e) => setTokenSeed(Math.max(1, Math.floor(Number(e.target.value) || 1)))}
                data-testid="input-token-seed"
              />
            </div>
            <div className="text-muted mono" style={{ fontSize: 12, paddingBottom: 9 }}>
              Alice initial note: 1000 → Bob: {tokenAmount} | Change: {1000 - tokenAmount}
            </div>
          </div>
        )}

        {activeTab === 'eth_sig' && (
          <>
            <div className="inputs-grid">
              <div className="field grow">
                <label htmlFor="eth-message">Message (≤ 64 UTF-8 bytes)</label>
                <input
                  id="eth-message"
                  type="text"
                  maxLength={64}
                  value={ethMessage}
                  onChange={(e) => setEthMessage(e.target.value)}
                  data-testid="input-eth-message"
                />
              </div>
              <div className="field" style={{ minWidth: 120 }}>
                <label htmlFor="eth-nonce">Nonce</label>
                <input
                  id="eth-nonce"
                  type="number"
                  min={0}
                  value={ethNonce}
                  onChange={(e) => setEthNonce(Math.max(0, Math.floor(Number(e.target.value) || 0)))}
                  data-testid="input-eth-nonce"
                />
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setEthPrivKeyHex(generateRandomEthKey())}
                data-testid="btn-eth-gen-key"
              >
                Generate New Eth Key
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setEthPrivKeyHex(DEFAULT_ETH_PRIVATE_KEY_HEX);
                  setEthMessage(DEFAULT_ETH_MESSAGE);
                  setEthNonce(DEFAULT_ETH_NONCE);
                }}
                data-testid="btn-eth-reset-key"
              >
                Reset Default Key
              </button>
            </div>
            <div className="derived-info" data-testid="eth-derived-info">
              {ethDerived.data ? (
                <>
                  <div>
                    <span>Eth Address: </span>
                    {ethDerived.data.ethAddressHex}
                  </div>
                  <div>
                    <span>EIP-191 Digest: </span>
                    {shortHex(ethDerived.data.eip191DigestHex, 14)}
                  </div>
                  <div>
                    <span>Low-S Signature: </span>
                    {shortHex(ethDerived.data.sigRsHex, 14)}
                  </div>
                </>
              ) : (
                <div style={{ color: 'var(--danger)' }}>{ethDerived.error}</div>
              )}
            </div>
          </>
        )}

        {activeTab === 'zkpassport' && (
          <div className="derived-info" data-testid="zkpassport-policy">
            <div>
              <span>Policy: </span>age ≥ 18, non-disclosing, dev_mode = false
            </div>
            <div>
              <span>v6 Verifier: </span>zkpassport_aztec_verifier v0.2.0-beta.8 (outer_count_5_age.json)
            </div>
            <div>
              <span>PQ Verifier: </span>ICAO-9303 SHA-256 + RSA-2048 (e=65537) + CSCA Keccak Merkle (depth 16)
            </div>
            <div>
              <span>Privacy: </span>Zero MRZ / DOB / nationality in public inputs
            </div>
          </div>
        )}

        <div className="actions">
          <button
            type="button"
            className="btn btn-v6"
            disabled={anyBusy}
            onClick={() => void runProveV6(activeTab)}
            data-testid="btn-prove-v6"
          >
            Prove v6 (Mainnet)
          </button>
          <button
            type="button"
            className="btn btn-pq"
            disabled={anyBusy}
            onClick={() => void runProvePq(activeTab)}
            data-testid="btn-prove-pq"
          >
            Prove PQ (zkVM)
          </button>
          <button
            type="button"
            className="btn btn-both"
            disabled={anyBusy}
            onClick={() => void runProveBoth()}
            data-testid="btn-prove-both"
          >
            Prove Both
          </button>
          <span className="action-note">
            "Prove Both" runs v6 then PQ sequentially to prevent RAM/CPU contention.
          </span>
        </div>
      </section>

      <section className="cards-grid">
        {/* Mainnet v6 Card */}
        <article className="card v6" data-testid="card-v6">
          <div className="card-header">
            <h2>Aztec Mainnet v6.1.0</h2>
            <span className="badge" data-testid="v6-zk-badge">
              Chonk ZK: ON
            </span>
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
            {curV6.statusText}
          </div>
          <div className="card-body">
            {curV6.result ? (
              <>
                <table className="metrics-table">
                  <tbody>
                    <tr>
                      <th>Prove Time</th>
                      <td data-testid="v6-prove-ms">
                        {fmtMs(curV6.result.proveMs)}
                        {curV6.result.chonkProveMs != null || curV6.result.totalWallMs != null ? (
                          <span style={{ opacity: 0.72, fontSize: '0.85em', marginLeft: 6 }}>
                            (
                            {[
                              curV6.result.chonkProveMs != null
                                ? `Chonk: ${Math.round(curV6.result.chonkProveMs)} ms`
                                : null,
                              curV6.result.totalWallMs != null
                                ? `total w/ sync+sim: ${Math.round(curV6.result.totalWallMs)} ms`
                                : null,
                            ]
                              .filter(Boolean)
                              .join(', ')}
                            )
                          </span>
                        ) : null}
                      </td>
                    </tr>
                    <tr>
                      <th>Verify Time</th>
                      <td data-testid="v6-verify-ms">{fmtMs(curV6.result.verifyMs)}</td>
                    </tr>
                    <tr>
                      <th>Proof Size</th>
                      <td data-testid="v6-proof-size">
                        {fmtBytes(curV6.result.proofBytesLen)} ({curV6.result.proofFieldsCount} Fr)
                        {curV6.result.compressedProofBytesLen
                          ? ` | compressed: ${fmtBytes(curV6.result.compressedProofBytesLen)}`
                          : ''}
                      </td>
                    </tr>
                    <tr>
                      <th>Peak JS/WASM Heap</th>
                      <td data-testid="v6-peak-heap">{fmtBytes(curV6.result.peakWasmBytes)}</td>
                    </tr>
                    <tr>
                      <th>Gates / Circuits</th>
                      <td data-testid="v6-gates">
                        {curV6.result.totalGates
                          ? `${curV6.result.totalGates.toLocaleString()} (${curV6.result.circuitsCount ?? '?'} circuits)`
                          : 'ClientIVC / Chonk stack (BN254 + Grumpkin)'}
                      </td>
                    </tr>
                    <tr>
                      <th>Threads / Anchor</th>
                      <td>
                        {curV6.result.threadsUsed} thread(s) | Block #{curV6.result.anchorBlockNumber}
                      </td>
                    </tr>
                    <tr>
                      <th>Verification</th>
                      <td data-testid="v6-verified-badge">
                        <span className={`badge ${curV6.result.verified ? 'ok' : 'danger'}`}>
                          {curV6.result.verified ? 'VERIFIED' : 'FAILED'}
                        </span>
                      </td>
                    </tr>
                  </tbody>
                </table>

                <div className="effects-box">
                  <strong>Verified Transaction Effects</strong>
                  <div className="effect-row">
                    <span>Nullifiers</span>
                    <span>{curV6.result.nullifiers.length}</span>
                  </div>
                  <div className="effect-row">
                    <span>Note Hashes</span>
                    <span>{curV6.result.noteHashes.length}</span>
                  </div>
                  <div className="effect-row">
                    <span>Private Logs</span>
                    <span>{curV6.result.logsCount}</span>
                  </div>
                  <div className="effect-row">
                    <span>Tx Hash</span>
                    <span>{shortHex(curV6.result.txHash, 10)}</span>
                  </div>
                  <div className="effect-row">
                    <span>Fee Payer (FPC)</span>
                    <span data-testid="v6-fee-payer">{shortHex(curV6.result.feePayer, 10)}</span>
                  </div>
                  <div className="effect-row">
                    <span>First Nullifier</span>
                    <span>{shortHex(curV6.result.nullifiers[0], 10)}</span>
                  </div>
                  <div className="effect-row">
                    <span>Kernel Mode</span>
                    <span>{curV6.result.forPublic ? 'HidingKernelToPublic' : 'HidingKernelToRollup'}</span>
                  </div>
                </div>

                <div className="tamper-box">
                  <div className="tamper-controls">
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={anyBusy}
                      onClick={() => runTamperV6(activeTab)}
                      data-testid="btn-tamper-v6"
                    >
                      Tamper 1 Byte &amp; Re-verify
                    </button>
                    {curV6.tamper && (
                      <span
                        className={`badge ${curV6.tamper.verified ? 'warn' : 'danger'}`}
                        data-testid="tamper-badge-v6"
                      >
                        {curV6.tamper.verified ? 'VERIFIED (BAD)' : 'REJECTED'}
                      </span>
                    )}
                  </div>
                  {curV6.tamper && (
                    <div className="tamper-detail" data-testid="tamper-detail-v6">
                      Mutated Chonk field[{curV6.tamper.fieldIndex}] (+1 mod Fr.MODULUS) →{' '}
                      {curV6.tamper.error || 'accepted'}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="empty-state">
                Click <strong>Prove v6 (Mainnet)</strong> or <strong>Prove Both</strong> to generate and verify a real offline ClientIVC/Chonk proof.
              </div>
            )}
          </div>
        </article>

        {/* Post-Quantum zkVM Card */}
        <article className="card pq" data-testid="card-pq">
          <div className="card-header">
            <h2>Post-Quantum zkVM</h2>
            <span className={`badge ${pqZk ? 'ok' : 'warn'}`} data-testid="pq-zk-badge">
              {curPq.result ? (curPq.result.zk ? 'ZK ON' : 'ZK OFF') : pqZk ? 'ZK ON' : 'ZK OFF'}
            </span>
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
            {curPq.statusText}
          </div>
          <div className="card-body">
            {curPq.result ? (
              <>
                <table className="metrics-table">
                  <tbody>
                    <tr>
                      <th>Prove Time</th>
                      <td data-testid="pq-prove-ms">{fmtMs(curPq.result.proveMs)}</td>
                    </tr>
                    <tr>
                      <th>Verify Time</th>
                      <td data-testid="pq-verify-ms">{fmtMs(curPq.result.verifyMs)}</td>
                    </tr>
                    <tr>
                      <th>Proof Size</th>
                      <td data-testid="pq-proof-size">{fmtBytes(curPq.result.proofBytesLen)}</td>
                    </tr>
                    <tr>
                      <th>Peak WASM Heap</th>
                      <td>{fmtBytes(curPq.result.peakWasmBytes)}</td>
                    </tr>
                    <tr>
                      <th>Cycles / Mem</th>
                      <td>
                        {curPq.result.cycles.toLocaleString()} cycles | {curPq.result.memUsed.toLocaleString()} words (log₂={curPq.result.logMemory}, stack={curPq.result.stackLog})
                      </td>
                    </tr>
                    <tr>
                      <th>Keccak / ALU / MulMod</th>
                      <td data-testid="pq-rows">
                        {curPq.result.keccakRows.toLocaleString()} / {curPq.result.aluRows.toLocaleString()} /{' '}
                        {curPq.result.mulmodRows.toLocaleString()}
                      </td>
                    </tr>
                    <tr>
                      <th>Verification</th>
                      <td data-testid="pq-verified-badge">
                        <span className={`badge ${curPq.result.verified ? 'ok' : 'danger'}`}>
                          {curPq.result.verified ? 'VERIFIED' : 'FAILED'}
                        </span>{' '}
                        <span className="text-muted" style={{ fontSize: 11 }}>
                          ({curPq.result.threadsUsed} thr)
                        </span>
                      </td>
                    </tr>
                  </tbody>
                </table>

                <div className="effects-box">
                  <strong>Verified Transaction Effects</strong>
                  <div className="effect-row">
                    <span>Nullifiers</span>
                    <span>{curPq.result.nullifiers.length}</span>
                  </div>
                  <div className="effect-row">
                    <span>Note Hashes</span>
                    <span>{curPq.result.noteHashes.length}</span>
                  </div>
                  <div className="effect-row">
                    <span>Encrypted Logs</span>
                    <span>{curPq.result.logsCount}</span>
                  </div>
                  <div className="effect-row">
                    <span>Ring-0 VK ID</span>
                    <span>{shortHex(curPq.result.vkId, 10)}</span>
                  </div>
                  <div className="effect-row">
                    <span>Tx Digest</span>
                    <span>{shortHex(curPq.result.digestHex, 10)}</span>
                  </div>
                  <div className="effect-row">
                    <span>ZK Policy</span>
                    <span>
                      {curPq.result.zk
                        ? 'RequireZk (blinding ON)'
                        : curPq.result.nonZkRejectedByZkPolicy
                          ? 'AnyProof (rejected by RequireZk ✓)'
                          : 'AnyProof (unblinded)'}
                    </span>
                  </div>
                </div>

                <div className="tamper-box">
                  <div className="tamper-controls">
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={anyBusy}
                      onClick={() => runTamperPq(activeTab)}
                      data-testid="btn-tamper-pq"
                    >
                      Tamper 1 Byte &amp; Re-verify
                    </button>
                    {curPq.tamper && (
                      <span
                        className={`badge ${
                          curPq.tamper.proofTamperRejected && curPq.tamper.stmtTamperRejected
                            ? 'danger'
                            : 'warn'
                        }`}
                        data-testid="tamper-badge-pq"
                      >
                        {curPq.tamper.proofTamperRejected && curPq.tamper.stmtTamperRejected
                          ? 'REJECTED'
                          : 'UNEXPECTED'}
                      </span>
                    )}
                  </div>
                  {curPq.tamper && (
                    <div className="tamper-detail" data-testid="tamper-detail-pq">
                      Proof flip: {curPq.tamper.proofTamperRejected ? 'REJECTED' : 'ACCEPTED'} ({curPq.tamper.proofError})
                      <br />
                      Statement flip: {curPq.tamper.stmtTamperRejected ? 'REJECTED' : 'ACCEPTED'} ({curPq.tamper.stmtError})
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="empty-state">
                Click <strong>Prove PQ (zkVM)</strong> or <strong>Prove Both</strong> to execute and verify under the fixed Ring-0 KERNEL_VK.
              </div>
            )}
          </div>
        </article>
      </section>

      <section className="summary-section">
        <h2>Summary Comparison</h2>
        <div className="summary-table-wrap">
          <table className="summary-table" data-testid="summary-table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>v6 Prove</th>
                <th>v6 Verify</th>
                <th>v6 Proof</th>
                <th>v6 Tamper</th>
                <th>PQ Mode</th>
                <th>PQ Prove</th>
                <th>PQ Verify</th>
                <th>PQ Proof</th>
                <th>PQ Cycles</th>
                <th>PQ MulMod</th>
                <th>PQ Tamper</th>
              </tr>
            </thead>
            <tbody>
              {scenarios.map((id) => {
                const v6 = v6States[id];
                const pq = pqStates[id];
                return (
                  <tr key={id} data-testid={`summary-row-${id}`}>
                    <td>{SCENARIO_META[id].title}</td>
                    <td className="mono">{v6.result ? fmtMs(v6.result.proveMs) : '—'}</td>
                    <td className="mono">{v6.result ? fmtMs(v6.result.verifyMs) : '—'}</td>
                    <td className="mono">{v6.result ? fmtBytes(v6.result.proofBytesLen) : '—'}</td>
                    <td className="mono">
                      {v6.tamper ? (v6.tamper.verified ? 'ACCEPTED' : 'REJECTED') : '—'}
                    </td>
                    <td className="mono">{pq.result ? (pq.result.zk ? 'ZK ON' : 'ZK OFF') : '—'}</td>
                    <td className="mono">{pq.result ? fmtMs(pq.result.proveMs) : '—'}</td>
                    <td className="mono">{pq.result ? fmtMs(pq.result.verifyMs) : '—'}</td>
                    <td className="mono">{pq.result ? fmtBytes(pq.result.proofBytesLen) : '—'}</td>
                    <td className="mono">
                      {pq.result ? pq.result.cycles.toLocaleString() : '—'}
                    </td>
                    <td className="mono">
                      {pq.result ? pq.result.mulmodRows.toLocaleString() : '—'}
                    </td>
                    <td className="mono">
                      {pq.tamper
                        ? pq.tamper.proofTamperRejected && pq.tamper.stmtTamperRejected
                          ? 'REJECTED'
                          : 'CHECK'
                        : '—'}
                    </td>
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
