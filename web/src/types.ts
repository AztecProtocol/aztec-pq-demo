export type ScenarioId = 'token' | 'eth_sig' | 'zkpassport';

export type PqStageId = 'execute' | 'prove';
export type V6StageId = 'witness' | 'fold' | 'finalize';
export type StageId = PqStageId | V6StageId;

export interface WorkerWarmupRequest {
  type: 'warmup';
  threads?: number;
  baseUrl?: string;
}

export type WorkerPhase =
  | 'idle'
  | 'loading_crs'
  | 'loading_fixtures'
  | 'init_wasm'
  | 'init_pxe'
  | 'proving'
  | 'verifying'
  | 'verified'
  | 'tampering'
  | 'error';

export interface TokenParams {
  amount: number;
  recipientSeed: number;
}

export interface EthSigParams {
  message: string;
  nonce: number;
  privateKeyHex: string;
  pubXHex: string;
  pubYHex: string;
  ethAddressHex: string;
  eip191DigestHex: string;
  sigRsHex: string;
  sigRHex: string;
  sigSHex: string;
}

export interface ZkPassportParams {
  // Policy constants bound by snapshot & vectors.json
  minAge: number;
  domain: string;
  scope: string;
}

export interface V6ProveRequest {
  type: 'prove';
  requestId: number;
  scenario: ScenarioId;
  token?: TokenParams;
  ethSig?: EthSigParams;
  threads?: number;
  baseUrl?: string;
}

export interface V6TamperRequest {
  type: 'tamper';
  requestId: number;
  scenario: ScenarioId;
  baseUrl?: string;
}

export type V6WorkerRequest = V6ProveRequest | V6TamperRequest | WorkerWarmupRequest;

export interface V6ProveResult {
  scenario: ScenarioId;
  proveMs: number;
  chonkProveMs?: number | null;
  totalWallMs?: number | null;
  verifyMs: number;
  proofBytesLen: number;
  compressedProofBytesLen: number | null;
  proofFieldsCount: number;
  peakWasmBytes: number | null;
  totalGates: number | null;
  circuitsCount: number | null;
  circuitBreakdown: Array<{ name: string; gates: number }>;
  nullifiers: string[];
  noteHashes: string[];
  logsCount: number;
  txHash: string;
  feePayer: string;
  forPublic: boolean;
  anchorBlockNumber: number;
  zk: true;
  verified: boolean;
  threadsUsed: number;
  details: Record<string, string | number | boolean>;
}

export interface V6TamperResult {
  scenario: ScenarioId;
  verified: boolean;
  fieldIndex: number;
  before: string;
  after: string;
  verifyMs: number;
  error: string;
}

export type V6WorkerMessage =
  | { type: 'warmup_status'; ready: boolean; message: string }
  | {
      type: 'status';
      requestId: number;
      scenario: ScenarioId;
      phase: WorkerPhase;
      message: string;
      stageId?: V6StageId;
      stageFraction?: number;
      provingStarted?: boolean;
      provingDoneMs?: number;
      activeCircuitIndex?: number;
      completedCircuits?: number;
      totalCircuits?: number;
    }
  | { type: 'prove_ok'; requestId: number; result: V6ProveResult }
  | { type: 'tamper_ok'; requestId: number; result: V6TamperResult }
  | { type: 'error'; requestId: number; scenario: ScenarioId; error: string };

export interface PqProveRequest {
  type: 'prove';
  requestId: number;
  scenario: ScenarioId;
  zk: boolean;
  token?: TokenParams;
  ethSig?: EthSigParams;
  threads?: number;
  baseUrl?: string;
}

export interface PqTamperRequest {
  type: 'tamper';
  requestId: number;
  scenario: ScenarioId;
  baseUrl?: string;
}

export type PqWorkerRequest = PqProveRequest | PqTamperRequest | WorkerWarmupRequest;

export interface PqProveResult {
  scenario: ScenarioId;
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
  digestHex: string;
  zk: boolean;
  verified: boolean;
  nonZkRejectedByZkPolicy: boolean;
  threadsUsed: number;
  summary: Record<string, unknown>;
}

export interface PqTamperResult {
  scenario: ScenarioId;
  zk: boolean;
  proofTamperRejected: boolean;
  stmtTamperRejected: boolean;
  proofError: string;
  stmtError: string;
  verifyMs: number;
}

export type PqWorkerMessage =
  | { type: 'warmup_status'; ready: boolean; message: string }
  | {
      type: 'status';
      requestId: number;
      scenario: ScenarioId;
      phase: WorkerPhase;
      message: string;
      stageId?: PqStageId;
      stageFraction?: number;
      provingStarted?: boolean;
      provingDoneMs?: number;
    }
  | { type: 'prove_ok'; requestId: number; result: PqProveResult }
  | { type: 'tamper_ok'; requestId: number; result: PqTamperResult }
  | { type: 'error'; requestId: number; scenario: ScenarioId; error: string };

export interface SnapshotDemoMetadata {
  generatedAt: string;
  anchorBlockNumber: number;
  anchorBlockHash: string;
  anchorTimestamp: string;
  nodeVersion: string;
  rollupVersion: number;
  l1ChainId: number;
  profiledGates?: Record<
    ScenarioId,
    { totalGates: number; circuitsCount: number; circuits: Array<{ name: string; gates: number }> }
  >;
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
    ageMinAge?: number;
  };
}
