/* tslint:disable */
/* eslint-disable */

/**
 * Return the embedded shared `fixtures/crypto-vectors/vectors.json` defaults.
 */
export function defaultVectorsJson(): string;

export function initThreadPool(num_threads: number): Promise<any>;

/**
 * Fix the prover pool size and start it. Call once, after `initThreadPool(n)` (n > 1).
 */
export function initThreads(n: number): number;

/**
 * The last panic's message (a panic traps the module: report it after the trap).
 */
export function lastPanic(): string;

/**
 * Lightweight health check.
 */
export function ping(): string;

/**
 * Prove & verify Scenario 2 (Ethereum EIP-191 + secp256k1 Signature Claim) under the fixed Ring-0 `KERNEL_VK`.
 */
export function proveEthSigClaim(params_json: string, zk: boolean, on_stage?: Function | null): any;

/**
 * Prove & verify Scenario 1 (PQ Private Token Transfer) under the fixed Ring-0 `KERNEL_VK`.
 */
export function proveTokenTransfer(params_json: string, zk: boolean, on_stage?: Function | null): any;

/**
 * Prove & verify Scenario 3 (ICAO-9303 ZKPassport RSA-2048 Claim) under the fixed Ring-0 `KERNEL_VK`.
 */
export function proveZkPassportClaim(params_json: string, zk: boolean, on_stage?: Function | null): any;

/**
 * Verify raw `(statement_bytes, proof_bytes)` against the fixed Ring-0 `KERNEL_VK`
 * via `node_verifier::Registry::verify_tx` (`ClassPolicy::Zk` when `zk == true`,
 * `ClassPolicy::AnyProof` when `zk == false`).
 *
 * Returns `{ verified: true, digestHex: "...", zk: bool }` or throws `JsError`.
 */
export function verifyPqTx(statement_bytes: Uint8Array | number[], proof_bytes: Uint8Array | number[], zk: boolean): any;

/**
 * Pre-initialize the fixed Ring-0 `KERNEL_VK` registry, compile the Token Ring-1 contract,
 * and pre-build the default Token witness so clicking **Prove PQ** enters proving with zero delay.
 */
export function warmupProver(): string;

/**
 * Lazily pre-compile and prepare the witness for a specific scenario (`"token"`, `"eth_sig"`, `"zkpassport"`).
 */
export function warmupScenario(scenario: string): void;

/**
 * Return the live WASM linear memory size in bytes.
 */
export function wasmMemoryBytes(): number;

export class wbg_rayon_PoolBuilder {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    build(): void;
    numThreads(): number;
    receiver(): number;
}

export function wbg_rayon_start_worker(receiver: number): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly __wbg_wbg_rayon_poolbuilder_free: (a: number, b: number) => void;
    readonly defaultVectorsJson: () => [number, number];
    readonly initThreadPool: (a: number) => any;
    readonly initThreads: (a: number) => [number, number, number];
    readonly lastPanic: () => [number, number];
    readonly ping: () => [number, number];
    readonly proveEthSigClaim: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly proveTokenTransfer: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly proveZkPassportClaim: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly verifyPqTx: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly warmupProver: () => [number, number, number, number];
    readonly warmupScenario: (a: number, b: number) => [number, number];
    readonly wasmMemoryBytes: () => number;
    readonly wbg_rayon_poolbuilder_build: (a: number) => void;
    readonly wbg_rayon_poolbuilder_numThreads: (a: number) => number;
    readonly wbg_rayon_poolbuilder_receiver: (a: number) => number;
    readonly wbg_rayon_start_worker: (a: number) => void;
    readonly memory: WebAssembly.Memory;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_thread_destroy: (a?: number, b?: number, c?: number) => void;
    readonly __wbindgen_start: (a: number) => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number }} module - Passing `SyncInitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput, memory?: WebAssembly.Memory, thread_stack_size?: number } | SyncInitInput, memory?: WebAssembly.Memory): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number }} module_or_path - Passing `InitInput` directly is deprecated.
 * @param {WebAssembly.Memory} memory - Deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput>, memory?: WebAssembly.Memory, thread_stack_size?: number } | InitInput | Promise<InitInput>, memory?: WebAssembly.Memory): Promise<InitOutput>;
