import type { AztecNode } from '@aztec-labs/aztec.js/node';
import { ARCHIVE_HEIGHT, L1_TO_L2_MSG_TREE_HEIGHT, NOTE_HASH_TREE_HEIGHT } from '@aztec-labs/constants';
import { type L1ContractAddresses, L1ContractAddressesSchema } from '@aztec-labs/ethereum/l1-contract-addresses';
import type {
  BlockNumber,
  CheckpointNumber,
  CheckpointProposalHash,
  EpochNumber,
  SlotNumber,
} from '@aztec-labs/foundation/branded-types';
import { Fr } from '@aztec-labs/foundation/curves/bn254';
import type { EthAddress } from '@aztec-labs/foundation/eth-address';
import { jsonStringify } from '@aztec-labs/foundation/json-rpc';
import { MembershipWitness, SiblingPath } from '@aztec-labs/foundation/trees';
import type { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import {
  type ArchiveBlockParameter,
  type BlockData,
  BlockDataSchema,
  BlockHash,
  type BlockParameter,
  type CheckpointsQuery,
  type DataInBlock,
  type L2BlockTag,
  type L2Tips,
  L2TipsSchema,
  inspectBlockParameter,
} from '@aztec-labs/stdlib/block';
import type { CheckpointData } from '@aztec-labs/stdlib/checkpoint';
import {
  type ContractClassPublic,
  ContractClassPublicSchema,
  type ContractInstanceWithAddress,
  ContractInstanceWithAddressSchema,
  type NodeInfo,
  NodeInfoSchema,
  type ProtocolContractAddresses,
  ProtocolContractAddressesSchema,
} from '@aztec-labs/stdlib/contract';
import { type L1RollupConstants, L1RollupConstantsSchema } from '@aztec-labs/stdlib/epoch-helpers';
import { GasFees, type ManaUsageEstimate } from '@aztec-labs/stdlib/gas';
import {
  type AllowedElement,
  AllowedElementSchema,
  type BlockIncludeOptions,
  type BlockResponse,
  BlockResponseSchema,
  type BlocksIncludeOptions,
  type CheckpointIncludeOptions,
  type CheckpointParameter,
  type CheckpointResponse,
  type CheckpointTag,
  type GetTxByHashOptions,
  type PeerInfo,
  type ProposalsForSlot,
  type WorldStateSyncStatus,
  WorldStateSyncStatusSchema,
} from '@aztec-labs/stdlib/interfaces/server';
import {
  type LogCursor,
  type LogResult,
  LogResultSchema,
  type PrivateLogsQuery,
  type PublicLogsQuery,
  type SiloedTag,
  type Tag,
  type TagQuery,
} from '@aztec-labs/stdlib/logs';
import type { L2ToL1MembershipWitness } from '@aztec-labs/stdlib/messaging';
import type { CheckpointAttestation } from '@aztec-labs/stdlib/p2p';
import {
  type MerkleTreeId,
  NullifierMembershipWitness,
  PublicDataWitness,
} from '@aztec-labs/stdlib/trees';
import {
  BlockHeader,
  DroppedTxReceipt,
  type GetTxReceiptOptions,
  type IndexedTxEffect,
  type PublicSimulationOutput,
  type SimulationOverrides,
  type Tx,
  type TxEffectMembershipWitness,
  type TxHash,
  type TxReceipt,
  TxReceiptSchema,
  type TxValidationResult,
} from '@aztec-labs/stdlib/tx';
import type { SingleValidatorStats, ValidatorsStats } from '@aztec-labs/stdlib/validators';

/** Serialized leaf-index entry produced by `findLeavesIndexes`. */
export interface V6SerializedLeafIndex {
  data: string;
  l2BlockNumber: number;
  l2BlockHash: string;
}

/** Serialized L1-to-L2 message membership witness entry. */
export interface V6SerializedL1ToL2Witness {
  index: string;
  siblingPath: unknown;
}

/**
 * Self-contained, JSON-serializable Aztec v6.1.0 node snapshot.
 *
 * Values marked `unknown` store the JSON representation accepted by the matching
 * `@aztec-labs/stdlib` / `@aztec-labs/foundation` Zod schema (as emitted by
 * `jsonStringify` from `@aztec-labs/foundation/json-rpc`).
 *
 * Key conventions:
 * - `blockHeaders`, `blockData`, `blocks`: `"<blockNumber>"`
 * - `publicStorage`: `"<blockNumber>:<contractAddress>:<slot>"` (value is `Fr.toString()`)
 * - `noteHashWitnesses`: `"<blockNumber>:<noteHash>"` (`null` = explicitly absent)
 * - `nullifierWitnesses`: `"<blockNumber>:<nullifier>"` (`null` = explicitly absent)
 * - `lowNullifierWitnesses`: `"<blockNumber>:<nullifier>"` (`null` = explicitly absent)
 * - `publicDataWitnesses`: `"<blockNumber>:<leafSlot>"` (`null` = explicitly absent)
 * - `archiveWitnesses`: `"<blockNumber>:<blockHash>"` (`null` = explicitly absent)
 * - `archiveWitnessesAtArchive`: `"<archiveRoot>:<blockHash>"` (`null` = explicitly absent)
 * - `l1ToL2MessageWitnesses`: `"<blockNumber>:<l1ToL2Message>"` (`null` = explicitly absent)
 * - `l1ToL2MessageIndexes`: `"<l1ToL2Message>"` (`null` = explicitly absent)
 * - `leafIndexes`: `"<blockNumber>:<treeId>:<leafValue>"` (`null` = explicitly absent)
 * - `contractInstances`: `"<blockNumber>:<address>"` or `"<address>"` (`null` = explicitly absent)
 * - `contractClasses`: `"<classId>"` (`null` = explicitly absent)
 * - `privateLogsByTag`: `"<siloedTag>"`
 * - `publicLogsByTag`: `"<contractAddress>:<tag>"`
 * - `txReceipts`: `"<txHash>"`
 */
export interface V6Snapshot {
  version: 1;
  nodeInfo: unknown;
  chainTips: unknown;
  worldStateSyncStatus: unknown;
  protocolContractAddresses: unknown;
  l1ContractAddresses?: unknown;
  l1Constants?: unknown;
  currentMinFees?: unknown;
  predictedMinFees?: unknown[];
  maxPriorityFees?: unknown;
  allowedPublicSetup?: unknown[];
  syncedL2SlotNumber?: number;
  syncedL2EpochNumber?: number;
  syncedL1Timestamp?: string;
  blockHeaders: Record<string, unknown>;
  blockData?: Record<string, unknown>;
  blocks?: Record<string, unknown>;
  publicStorage: Record<string, string>;
  noteHashWitnesses: Record<string, unknown | null>;
  nullifierWitnesses: Record<string, unknown | null>;
  lowNullifierWitnesses: Record<string, unknown | null>;
  publicDataWitnesses: Record<string, unknown | null>;
  archiveWitnesses: Record<string, unknown | null>;
  archiveWitnessesAtArchive?: Record<string, unknown | null>;
  l1ToL2MessageWitnesses: Record<string, V6SerializedL1ToL2Witness | null>;
  l1ToL2MessageIndexes?: Record<string, string | null>;
  leafIndexes?: Record<string, V6SerializedLeafIndex | null>;
  contractInstances: Record<string, unknown | null>;
  contractClasses: Record<string, unknown | null>;
  privateLogsByTag: Record<string, unknown[]>;
  publicLogsByTag: Record<string, unknown[]>;
  txReceipts?: Record<string, unknown>;
}

/** Thrown when an `OfflineAztecNode` method is queried for a key absent from the snapshot. */
export class OfflineSnapshotMissError extends Error {
  public readonly method: string;
  public readonly key: string;

  constructor(method: string, key: string) {
    super(`OfflineAztecNode snapshot miss in ${method}: missing key "${key}"`);
    this.name = 'OfflineSnapshotMissError';
    this.method = method;
    this.key = key;
  }
}

/** Thrown when an `OfflineAztecNode` method is not supported in offline snapshot mode. */
export class OfflineUnsupportedMethodError extends Error {
  public readonly method: string;

  constructor(method: string) {
    super(`OfflineAztecNode does not support uncached RPC method "${method}" in offline mode`);
    this.name = 'OfflineUnsupportedMethodError';
    this.method = method;
  }
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function compareLogPosition(
  a: Pick<LogResult, 'blockNumber' | 'txIndexWithinBlock' | 'logIndexWithinTx'>,
  b: Pick<LogCursor, 'blockNumber' | 'txIndexWithinBlock' | 'logIndexWithinTx'>,
): number {
  if (a.blockNumber !== b.blockNumber) {
    return a.blockNumber - b.blockNumber;
  }
  if (a.txIndexWithinBlock !== b.txIndexWithinBlock) {
    return a.txIndexWithinBlock - b.txIndexWithinBlock;
  }
  return a.logIndexWithinTx - b.logIndexWithinTx;
}

function parseV6SnapshotObject(raw: unknown): V6Snapshot {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('Invalid V6Snapshot: expected a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.version !== 1) {
    throw new Error(`Unsupported V6Snapshot version: expected 1, got ${String(obj.version)}`);
  }
  const requiredObjects = [
    'nodeInfo',
    'chainTips',
    'worldStateSyncStatus',
    'protocolContractAddresses',
    'blockHeaders',
    'publicStorage',
    'noteHashWitnesses',
    'nullifierWitnesses',
    'lowNullifierWitnesses',
    'publicDataWitnesses',
    'archiveWitnesses',
    'l1ToL2MessageWitnesses',
    'contractInstances',
    'contractClasses',
    'privateLogsByTag',
    'publicLogsByTag',
  ];
  for (const field of requiredObjects) {
    if (!(field in obj) || typeof obj[field] !== 'object' || obj[field] === null) {
      throw new Error(`Invalid V6Snapshot: missing or non-object field "${field}"`);
    }
  }
  return raw as V6Snapshot;
}

/** Serializes a `V6Snapshot` to JSON using Aztec's bigint/Buffer-safe `jsonStringify`. */
export function serializeSnapshot(snapshot: V6Snapshot, prettify = true): string {
  return jsonStringify(snapshot, prettify);
}

/** Parses and validates a JSON-serialized `V6Snapshot` string. */
export function deserializeSnapshot(json: string): V6Snapshot {
  return parseV6SnapshotObject(JSON.parse(json));
}

/** Writes a serialized `V6Snapshot` to disk (Node.js only). */
export async function saveSnapshot(filePath: string, snapshot: V6Snapshot, prettify = true): Promise<void> {
  const [{ mkdir, writeFile }, { dirname }] = await Promise.all([
    import('node:fs/promises'),
    import('node:path'),
  ]);
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, serializeSnapshot(snapshot, prettify) + '\n', 'utf8');
}

/** Loads and validates a serialized `V6Snapshot` from disk (Node.js only). */
export async function loadSnapshot(filePath: string): Promise<V6Snapshot> {
  const { readFile } = await import('node:fs/promises');
  const raw = await readFile(filePath, 'utf8');
  return deserializeSnapshot(raw);
}

/**
 * Offline implementation of Aztec v6.1.0's `AztecNode` interface backed strictly by a `V6Snapshot`.
 *
 * Every missing key or uncached RPC method throws loudly (`OfflineSnapshotMissError` /
 * `OfflineUnsupportedMethodError`). There are NO silent mocks and NO network calls.
 */
export class OfflineAztecNode implements AztecNode {
  private readonly snapshot: V6Snapshot;
  private readonly nodeInfo: NodeInfo;
  private readonly chainTips: L2Tips;
  private readonly worldStateSyncStatus: WorldStateSyncStatus;
  private readonly protocolContractAddresses: ProtocolContractAddresses;
  private readonly blockNumberByHash = new Map<string, BlockNumber>();
  private readonly blockNumberByArchive = new Map<string, BlockNumber>();

  private readonly archiveWitnessSchema = MembershipWitness.schemaFor(ARCHIVE_HEIGHT);
  private readonly noteHashWitnessSchema = MembershipWitness.schemaFor(NOTE_HASH_TREE_HEIGHT);
  private readonly l1ToL2SiblingPathSchema = SiblingPath.schemaFor(L1_TO_L2_MSG_TREE_HEIGHT);

  constructor(snapshot: V6Snapshot) {
    this.snapshot = parseV6SnapshotObject(snapshot);
    this.nodeInfo = NodeInfoSchema.parse(this.snapshot.nodeInfo);
    this.chainTips = L2TipsSchema.parse(this.snapshot.chainTips);
    this.worldStateSyncStatus = WorldStateSyncStatusSchema.parse(this.snapshot.worldStateSyncStatus);
    this.protocolContractAddresses = ProtocolContractAddressesSchema.parse(this.snapshot.protocolContractAddresses);

    // Index known block hashes and post-block archive roots for BlockParameter resolution.
    if (this.snapshot.blockData) {
      for (const [blockNumStr, rawData] of Object.entries(this.snapshot.blockData)) {
        const blockNum = Number(blockNumStr) as BlockNumber;
        const data = BlockDataSchema.parse(rawData);
        this.blockNumberByHash.set(data.blockHash.toString(), blockNum);
        this.blockNumberByArchive.set(data.archive.root.toString(), blockNum);
      }
    }
    if (this.snapshot.blocks) {
      for (const [blockNumStr, rawBlock] of Object.entries(this.snapshot.blocks)) {
        const blockNum = Number(blockNumStr) as BlockNumber;
        const block = BlockResponseSchema.parse(rawBlock);
        this.blockNumberByHash.set(block.hash.toString(), blockNum);
        this.blockNumberByArchive.set(block.archive.root.toString(), blockNum);
      }
    }
  }

  /** Creates an `OfflineAztecNode` directly from a snapshot JSON file (Node.js only). */
  static async fromFile(filePath: string): Promise<OfflineAztecNode> {
    return new OfflineAztecNode(await loadSnapshot(filePath));
  }

  /** Returns the underlying raw snapshot object. */
  getSnapshot(): V6Snapshot {
    return this.snapshot;
  }

  /** Convenience helper returning a parsed `BlockHeader` from the snapshot. */
  getBlockHeader(referenceBlock: BlockParameter): BlockHeader {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getBlockHeader');
    const key = String(blockNumber);
    if (!hasOwn(this.snapshot.blockHeaders, key)) {
      throw new OfflineSnapshotMissError('getBlockHeader', key);
    }
    return BlockHeader.schema.parse(this.snapshot.blockHeaders[key]);
  }

  private resolveBlockTag(tag: L2BlockTag | 'latest'): BlockNumber {
    switch (tag) {
      case 'latest':
      case 'proposed':
        return this.chainTips.proposed.number;
      case 'checkpointed':
        return this.chainTips.checkpointed.block.number;
      case 'proven':
        return this.chainTips.proven.block.number;
      case 'finalized':
        return this.chainTips.finalized.block.number;
    }
  }

  private resolveBlockNumber(param: BlockParameter, method: string): BlockNumber {
    if (typeof param === 'number') {
      return param as BlockNumber;
    }
    if (typeof param === 'string') {
      if (
        param === 'latest' ||
        param === 'proposed' ||
        param === 'checkpointed' ||
        param === 'proven' ||
        param === 'finalized'
      ) {
        return this.resolveBlockTag(param);
      }
      // Bare BlockHash string
      const blockNum = this.blockNumberByHash.get(param);
      if (blockNum === undefined) {
        throw new OfflineSnapshotMissError(method, `blockHash:${param}`);
      }
      return blockNum;
    }
    if (BlockHash.isBlockHash(param)) {
      const hashStr = param.toString();
      const blockNum = this.blockNumberByHash.get(hashStr);
      if (blockNum === undefined) {
        throw new OfflineSnapshotMissError(method, `blockHash:${hashStr}`);
      }
      return blockNum;
    }
    if ('number' in param && 'hash' in param) {
      const expected = this.blockNumberByHash.get(param.hash.toString());
      if (expected !== undefined && expected !== param.number) {
        throw new Error(
          `OfflineAztecNode anchored block mismatch in ${method}: expected block ${param.number} for hash ${param.hash.toString()}, snapshot has block ${expected}`,
        );
      }
      return param.number;
    }
    if ('number' in param) {
      return param.number;
    }
    if ('hash' in param) {
      const hashStr = param.hash.toString();
      const blockNum = this.blockNumberByHash.get(hashStr);
      if (blockNum === undefined) {
        throw new OfflineSnapshotMissError(method, `blockHash:${hashStr}`);
      }
      return blockNum;
    }
    if ('archive' in param) {
      const archiveStr = param.archive.toString();
      const blockNum = this.blockNumberByArchive.get(archiveStr);
      if (blockNum === undefined) {
        throw new OfflineSnapshotMissError(method, `archive:${archiveStr}`);
      }
      return blockNum;
    }
    if ('tag' in param) {
      return this.resolveBlockTag(param.tag);
    }
    throw new OfflineSnapshotMissError(method, inspectBlockParameter(param));
  }

  private lookupLogs<T extends Tag | SiloedTag>(
    store: Record<string, unknown[]>,
    method: string,
    keyForTag: (tag: string) => string,
    tags: TagQuery<T>[],
    query: {
      fromBlock?: BlockNumber;
      toBlock?: BlockNumber;
      txHash?: TxHash;
      referenceBlock?: BlockHash | { number: BlockNumber; hash: BlockHash };
      includeEffects?: boolean;
      limitPerTag?: number;
    },
  ): LogResult[][] {
    let referenceCap: BlockNumber | undefined;
    if (query.referenceBlock !== undefined) {
      const refHash = BlockHash.isBlockHash(query.referenceBlock)
        ? query.referenceBlock.toString()
        : query.referenceBlock.hash.toString();
      const resolved = this.blockNumberByHash.get(refHash);
      if (resolved === undefined) {
        throw new OfflineSnapshotMissError(method, `referenceBlock:${refHash}`);
      }
      referenceCap = resolved;
    }

    const txHashFilter = query.txHash?.toString();

    return tags.map((tagEntry) => {
      const isObj = typeof tagEntry === 'object' && tagEntry !== null && 'tag' in tagEntry;
      const tagValue = (isObj ? tagEntry.tag : tagEntry).toString();
      const afterLog = isObj ? tagEntry.afterLog : undefined;
      const key = keyForTag(tagValue);

      if (!hasOwn(store, key)) {
        throw new OfflineSnapshotMissError(method, key);
      }

      const parsed = store[key].map((item) => LogResultSchema.parse(item));
      const filtered = parsed.filter((log) => {
        if (txHashFilter !== undefined && log.txHash.toString() !== txHashFilter) {
          return false;
        }
        if (query.fromBlock !== undefined && log.blockNumber < query.fromBlock) {
          return false;
        }
        if (query.toBlock !== undefined && log.blockNumber >= query.toBlock) {
          return false;
        }
        if (referenceCap !== undefined && log.blockNumber > referenceCap) {
          return false;
        }
        if (afterLog !== undefined && compareLogPosition(log, afterLog) <= 0) {
          return false;
        }
        return true;
      });

      const limited = query.limitPerTag !== undefined ? filtered.slice(0, query.limitPerTag) : filtered;
      if (query.includeEffects) {
        return limited;
      }
      return limited.map(({ noteHashes: _nh, nullifiers: _nul, ...base }) => base);
    });
  }

  // --- Metadata & Chain Tips ---

  async getWorldStateSyncStatus(): Promise<WorldStateSyncStatus> {
    return this.worldStateSyncStatus;
  }

  async isReady(): Promise<boolean> {
    return true;
  }

  async getNodeInfo(): Promise<NodeInfo> {
    return this.nodeInfo;
  }

  async getNodeVersion(): Promise<string> {
    return this.nodeInfo.nodeVersion;
  }

  async getVersion(): Promise<number> {
    return this.nodeInfo.rollupVersion;
  }

  async getChainId(): Promise<number> {
    return this.nodeInfo.l1ChainId;
  }

  async getChainTips(): Promise<L2Tips> {
    return this.chainTips;
  }

  async getBlockNumber(tip?: L2BlockTag): Promise<BlockNumber> {
    return this.resolveBlockTag(tip ?? 'proposed');
  }

  async getCheckpointNumber(tip?: CheckpointTag): Promise<CheckpointNumber> {
    const selected = tip ?? 'checkpointed';
    switch (selected) {
      case 'checkpointed':
        return this.chainTips.checkpointed.checkpoint.number;
      case 'proven':
        return this.chainTips.proven.checkpoint.number;
      case 'finalized':
        return this.chainTips.finalized.checkpoint.number;
    }
  }

  async getProtocolContractAddresses(): Promise<ProtocolContractAddresses> {
    return this.protocolContractAddresses;
  }

  async getL1ContractAddresses(): Promise<L1ContractAddresses> {
    if (this.snapshot.l1ContractAddresses === undefined) {
      throw new OfflineSnapshotMissError('getL1ContractAddresses', 'l1ContractAddresses');
    }
    return L1ContractAddressesSchema.parse(this.snapshot.l1ContractAddresses);
  }

  async getL1Constants(): Promise<L1RollupConstants> {
    if (this.snapshot.l1Constants === undefined) {
      throw new OfflineSnapshotMissError('getL1Constants', 'l1Constants');
    }
    return L1RollupConstantsSchema.parse(this.snapshot.l1Constants);
  }

  async getSyncedL2SlotNumber(): Promise<SlotNumber | undefined> {
    if (this.snapshot.syncedL2SlotNumber === undefined) {
      throw new OfflineSnapshotMissError('getSyncedL2SlotNumber', 'syncedL2SlotNumber');
    }
    return this.snapshot.syncedL2SlotNumber as SlotNumber;
  }

  async getSyncedL2EpochNumber(): Promise<EpochNumber | undefined> {
    if (this.snapshot.syncedL2EpochNumber === undefined) {
      throw new OfflineSnapshotMissError('getSyncedL2EpochNumber', 'syncedL2EpochNumber');
    }
    return this.snapshot.syncedL2EpochNumber as EpochNumber;
  }

  async getSyncedL1Timestamp(): Promise<bigint | undefined> {
    if (this.snapshot.syncedL1Timestamp === undefined) {
      throw new OfflineSnapshotMissError('getSyncedL1Timestamp', 'syncedL1Timestamp');
    }
    return BigInt(this.snapshot.syncedL1Timestamp);
  }

  async getCurrentMinFees(): Promise<GasFees> {
    if (this.snapshot.currentMinFees === undefined) {
      throw new OfflineSnapshotMissError('getCurrentMinFees', 'currentMinFees');
    }
    return GasFees.schema.parse(this.snapshot.currentMinFees);
  }

  async getPredictedMinFees(_manaUsage?: ManaUsageEstimate): Promise<GasFees[]> {
    if (this.snapshot.predictedMinFees === undefined) {
      throw new OfflineSnapshotMissError('getPredictedMinFees', 'predictedMinFees');
    }
    return this.snapshot.predictedMinFees.map((entry) => GasFees.schema.parse(entry));
  }

  async getMaxPriorityFees(): Promise<GasFees> {
    if (this.snapshot.maxPriorityFees === undefined) {
      throw new OfflineSnapshotMissError('getMaxPriorityFees', 'maxPriorityFees');
    }
    return GasFees.schema.parse(this.snapshot.maxPriorityFees);
  }

  async getAllowedPublicSetup(): Promise<AllowedElement[]> {
    if (this.snapshot.allowedPublicSetup === undefined) {
      throw new OfflineSnapshotMissError('getAllowedPublicSetup', 'allowedPublicSetup');
    }
    return this.snapshot.allowedPublicSetup.map((entry) => AllowedElementSchema.parse(entry));
  }

  // --- Blocks ---

  async getBlock<Opts extends BlockIncludeOptions = {}>(
    param: BlockParameter,
    options?: Opts,
  ): Promise<BlockResponse<Opts> | undefined> {
    const blockNumber = this.resolveBlockNumber(param, 'getBlock');
    const key = String(blockNumber);
    if (!this.snapshot.blocks || !hasOwn(this.snapshot.blocks, key)) {
      throw new OfflineSnapshotMissError('getBlock', key);
    }
    const block = BlockResponseSchema.parse(this.snapshot.blocks[key]);
    if (options?.includeTransactions && block.body === undefined) {
      throw new OfflineSnapshotMissError('getBlock', `${key}:body`);
    }
    if (options?.includeL1PublishInfo && block.l1 === undefined) {
      throw new OfflineSnapshotMissError('getBlock', `${key}:l1`);
    }
    if (options?.includeAttestations && block.attestations === undefined) {
      throw new OfflineSnapshotMissError('getBlock', `${key}:attestations`);
    }
    return block as BlockResponse<Opts>;
  }

  async getBlockData(param: BlockParameter): Promise<BlockData | undefined> {
    const blockNumber = this.resolveBlockNumber(param, 'getBlockData');
    const key = String(blockNumber);
    if (this.snapshot.blockData && hasOwn(this.snapshot.blockData, key)) {
      return BlockDataSchema.parse(this.snapshot.blockData[key]);
    }
    if (this.snapshot.blocks && hasOwn(this.snapshot.blocks, key)) {
      const b = BlockResponseSchema.parse(this.snapshot.blocks[key]);
      return {
        header: b.header,
        archive: b.archive,
        blockHash: b.hash,
        checkpointNumber: b.checkpointNumber,
        indexWithinCheckpoint: b.indexWithinCheckpoint,
      };
    }
    throw new OfflineSnapshotMissError('getBlockData', key);
  }

  async getBlocks<Opts extends BlocksIncludeOptions = {}>(
    from: BlockNumber,
    limit: number,
    options?: Opts,
  ): Promise<BlockResponse<Opts>[]> {
    const results: BlockResponse<Opts>[] = [];
    for (let i = 0; i < limit; i++) {
      const num = (from + i) as BlockNumber;
      const key = String(num);
      if (!this.snapshot.blocks || !hasOwn(this.snapshot.blocks, key)) {
        throw new OfflineSnapshotMissError('getBlocks', key);
      }
      const block = BlockResponseSchema.parse(this.snapshot.blocks[key]);
      if (options?.includeTransactions && block.body === undefined) {
        throw new OfflineSnapshotMissError('getBlocks', `${key}:body`);
      }
      if (options?.includeL1PublishInfo && block.l1 === undefined) {
        throw new OfflineSnapshotMissError('getBlocks', `${key}:l1`);
      }
      if (options?.includeAttestations && block.attestations === undefined) {
        throw new OfflineSnapshotMissError('getBlocks', `${key}:attestations`);
      }
      results.push(block as BlockResponse<Opts>);
    }
    return results;
  }

  // --- Merkle Tree Witnesses & Storage ---

  async findLeavesIndexes(
    referenceBlock: BlockParameter,
    treeId: MerkleTreeId,
    leafValues: Fr[],
  ): Promise<(DataInBlock<bigint> | undefined)[]> {
    if (!this.snapshot.leafIndexes) {
      throw new OfflineSnapshotMissError('findLeavesIndexes', 'leafIndexes');
    }
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'findLeavesIndexes');
    return leafValues.map((leaf) => {
      const key = `${blockNumber}:${treeId}:${leaf.toString()}`;
      if (!hasOwn(this.snapshot.leafIndexes!, key)) {
        throw new OfflineSnapshotMissError('findLeavesIndexes', key);
      }
      const entry = this.snapshot.leafIndexes![key];
      if (entry === null) {
        return undefined;
      }
      return {
        data: BigInt(entry.data),
        l2BlockNumber: entry.l2BlockNumber as BlockNumber,
        l2BlockHash: BlockHash.fromString(entry.l2BlockHash),
      };
    });
  }

  async getNullifierMembershipWitness(
    referenceBlock: BlockParameter,
    nullifier: Fr,
  ): Promise<NullifierMembershipWitness | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getNullifierMembershipWitness');
    const key = `${blockNumber}:${nullifier.toString()}`;
    if (!hasOwn(this.snapshot.nullifierWitnesses, key)) {
      throw new OfflineSnapshotMissError('getNullifierMembershipWitness', key);
    }
    const raw = this.snapshot.nullifierWitnesses[key];
    return raw === null ? undefined : NullifierMembershipWitness.schema.parse(raw);
  }

  async getLowNullifierMembershipWitness(
    referenceBlock: BlockParameter,
    nullifier: Fr,
  ): Promise<NullifierMembershipWitness | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getLowNullifierMembershipWitness');
    const key = `${blockNumber}:${nullifier.toString()}`;
    if (!hasOwn(this.snapshot.lowNullifierWitnesses, key)) {
      throw new OfflineSnapshotMissError('getLowNullifierMembershipWitness', key);
    }
    const raw = this.snapshot.lowNullifierWitnesses[key];
    return raw === null ? undefined : NullifierMembershipWitness.schema.parse(raw);
  }

  async getPublicDataWitness(
    referenceBlock: BlockParameter,
    leafSlot: Fr,
  ): Promise<PublicDataWitness | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getPublicDataWitness');
    const key = `${blockNumber}:${leafSlot.toString()}`;
    if (!hasOwn(this.snapshot.publicDataWitnesses, key)) {
      throw new OfflineSnapshotMissError('getPublicDataWitness', key);
    }
    const raw = this.snapshot.publicDataWitnesses[key];
    return raw === null ? undefined : PublicDataWitness.schema.parse(raw);
  }

  async getBlockHashMembershipWitness(
    referenceBlock: BlockParameter,
    blockHash: BlockHash,
  ): Promise<MembershipWitness<typeof ARCHIVE_HEIGHT> | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getBlockHashMembershipWitness');
    const key = `${blockNumber}:${blockHash.toString()}`;
    if (!hasOwn(this.snapshot.archiveWitnesses, key)) {
      throw new OfflineSnapshotMissError('getBlockHashMembershipWitness', key);
    }
    const raw = this.snapshot.archiveWitnesses[key];
    return raw === null ? undefined : this.archiveWitnessSchema.parse(raw);
  }

  async getBlockHashMembershipWitnessAtArchive(
    reference: ArchiveBlockParameter,
    blockHash: BlockHash,
  ): Promise<MembershipWitness<typeof ARCHIVE_HEIGHT> | undefined> {
    if (!this.snapshot.archiveWitnessesAtArchive) {
      throw new OfflineSnapshotMissError('getBlockHashMembershipWitnessAtArchive', 'archiveWitnessesAtArchive');
    }
    const key = `${reference.archive.toString()}:${blockHash.toString()}`;
    if (!hasOwn(this.snapshot.archiveWitnessesAtArchive, key)) {
      throw new OfflineSnapshotMissError('getBlockHashMembershipWitnessAtArchive', key);
    }
    const raw = this.snapshot.archiveWitnessesAtArchive[key];
    return raw === null ? undefined : this.archiveWitnessSchema.parse(raw);
  }

  async getNoteHashMembershipWitness(
    referenceBlock: BlockParameter,
    noteHash: Fr,
  ): Promise<MembershipWitness<typeof NOTE_HASH_TREE_HEIGHT> | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getNoteHashMembershipWitness');
    const key = `${blockNumber}:${noteHash.toString()}`;
    if (!hasOwn(this.snapshot.noteHashWitnesses, key)) {
      throw new OfflineSnapshotMissError('getNoteHashMembershipWitness', key);
    }
    const raw = this.snapshot.noteHashWitnesses[key];
    return raw === null ? undefined : this.noteHashWitnessSchema.parse(raw);
  }

  async getL1ToL2MessageMembershipWitness(
    referenceBlock: BlockParameter,
    l1ToL2Message: Fr,
  ): Promise<[bigint, SiblingPath<typeof L1_TO_L2_MSG_TREE_HEIGHT>] | undefined> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getL1ToL2MessageMembershipWitness');
    const key = `${blockNumber}:${l1ToL2Message.toString()}`;
    if (!hasOwn(this.snapshot.l1ToL2MessageWitnesses, key)) {
      throw new OfflineSnapshotMissError('getL1ToL2MessageMembershipWitness', key);
    }
    const raw = this.snapshot.l1ToL2MessageWitnesses[key];
    if (raw === null) {
      return undefined;
    }
    return [BigInt(raw.index), this.l1ToL2SiblingPathSchema.parse(raw.siblingPath)];
  }

  async getL1ToL2MessageIndex(l1ToL2Message: Fr): Promise<bigint | undefined> {
    if (!this.snapshot.l1ToL2MessageIndexes) {
      throw new OfflineSnapshotMissError('getL1ToL2MessageIndex', 'l1ToL2MessageIndexes');
    }
    const key = l1ToL2Message.toString();
    if (!hasOwn(this.snapshot.l1ToL2MessageIndexes, key)) {
      throw new OfflineSnapshotMissError('getL1ToL2MessageIndex', key);
    }
    const raw = this.snapshot.l1ToL2MessageIndexes[key];
    return raw === null ? undefined : BigInt(raw);
  }

  async getPublicStorageAt(referenceBlock: BlockParameter, contract: AztecAddress, slot: Fr): Promise<Fr> {
    const blockNumber = this.resolveBlockNumber(referenceBlock, 'getPublicStorageAt');
    const key = `${blockNumber}:${contract.toString()}:${slot.toString()}`;
    if (!hasOwn(this.snapshot.publicStorage, key)) {
      throw new OfflineSnapshotMissError('getPublicStorageAt', key);
    }
    return Fr.fromString(this.snapshot.publicStorage[key]);
  }

  // --- Contracts ---

  async getContractClass(id: Fr): Promise<ContractClassPublic | undefined> {
    const key = id.toString();
    if (!hasOwn(this.snapshot.contractClasses, key)) {
      throw new OfflineSnapshotMissError('getContractClass', key);
    }
    const raw = this.snapshot.contractClasses[key];
    return raw === null ? undefined : ContractClassPublicSchema.parse(raw);
  }

  async getContract(
    address: AztecAddress,
    referenceBlock?: BlockParameter,
  ): Promise<ContractInstanceWithAddress | undefined> {
    const addrStr = address.toString();
    if (referenceBlock !== undefined) {
      const blockNumber = this.resolveBlockNumber(referenceBlock, 'getContract');
      const blockKey = `${blockNumber}:${addrStr}`;
      if (hasOwn(this.snapshot.contractInstances, blockKey)) {
        const raw = this.snapshot.contractInstances[blockKey];
        return raw === null ? undefined : ContractInstanceWithAddressSchema.parse(raw);
      }
    }
    if (hasOwn(this.snapshot.contractInstances, addrStr)) {
      const raw = this.snapshot.contractInstances[addrStr];
      return raw === null ? undefined : ContractInstanceWithAddressSchema.parse(raw);
    }
    throw new OfflineSnapshotMissError(
      'getContract',
      referenceBlock !== undefined ? `${inspectBlockParameter(referenceBlock)}:${addrStr}` : addrStr,
    );
  }

  // --- Logs ---

  async getPrivateLogsByTags(query: PrivateLogsQuery): Promise<LogResult[][]> {
    return this.lookupLogs(
      this.snapshot.privateLogsByTag,
      'getPrivateLogsByTags',
      (tag) => tag,
      query.tags,
      query,
    );
  }

  async getPublicLogsByTags(query: PublicLogsQuery): Promise<LogResult[][]> {
    const contractStr = query.contractAddress.toString();
    return this.lookupLogs(
      this.snapshot.publicLogsByTag,
      'getPublicLogsByTags',
      (tag) => `${contractStr}:${tag}`,
      query.tags,
      query,
    );
  }

  // --- Transaction Receipts (when cached) ---

  async getTxReceipt<TGetTxReceiptOptions extends GetTxReceiptOptions = {}>(
    txHash: TxHash,
    _options?: TGetTxReceiptOptions,
  ): Promise<TxReceipt<TGetTxReceiptOptions>> {
    const key = txHash.toString();
    if (!this.snapshot.txReceipts || !hasOwn(this.snapshot.txReceipts, key)) {
      return new DroppedTxReceipt(txHash) as TxReceipt<TGetTxReceiptOptions>;
    }
    return TxReceiptSchema.parse(this.snapshot.txReceipts[key]) as TxReceipt<TGetTxReceiptOptions>;
  }

  // --- Unsupported / Uncached RPC Methods (loudly throw) ---

  async getL2ToL1Messages(_epoch: EpochNumber): Promise<Fr[][][][]> {
    throw new OfflineUnsupportedMethodError('getL2ToL1Messages');
  }

  async getL2ToL1MembershipWitness(
    _txHash: TxHash,
    _message: Fr,
    _messageIndexInTx?: number,
  ): Promise<L2ToL1MembershipWitness | undefined> {
    throw new OfflineUnsupportedMethodError('getL2ToL1MembershipWitness');
  }

  async getTxEffectMembershipWitness(_txHash: TxHash): Promise<TxEffectMembershipWitness | undefined> {
    throw new OfflineUnsupportedMethodError('getTxEffectMembershipWitness');
  }

  async getCheckpointsData(_query: CheckpointsQuery): Promise<CheckpointData[]> {
    throw new OfflineUnsupportedMethodError('getCheckpointsData');
  }

  async getCheckpoint<Opts extends CheckpointIncludeOptions = {}>(
    _param: CheckpointParameter,
    _options?: Opts,
  ): Promise<CheckpointResponse<Opts> | undefined> {
    throw new OfflineUnsupportedMethodError('getCheckpoint');
  }

  async getCheckpoints<Opts extends CheckpointIncludeOptions = {}>(
    _from: CheckpointNumber,
    _limit: number,
    _options?: Opts,
  ): Promise<CheckpointResponse<Opts>[]> {
    throw new OfflineUnsupportedMethodError('getCheckpoints');
  }

  async sendTx(_tx: Tx): Promise<void> {
    throw new OfflineUnsupportedMethodError('sendTx');
  }

  async getTxEffect(_txHash: TxHash): Promise<IndexedTxEffect | undefined> {
    throw new OfflineUnsupportedMethodError('getTxEffect');
  }

  async getPendingTxs(_limit?: number, _after?: TxHash, _options?: GetTxByHashOptions): Promise<Tx[]> {
    throw new OfflineUnsupportedMethodError('getPendingTxs');
  }

  async getPendingTxCount(): Promise<number> {
    throw new OfflineUnsupportedMethodError('getPendingTxCount');
  }

  async getTxByHash(_txHash: TxHash, _options?: GetTxByHashOptions): Promise<Tx | undefined> {
    throw new OfflineUnsupportedMethodError('getTxByHash');
  }

  async getTxsByHash(_txHashes: TxHash[], _options?: GetTxByHashOptions): Promise<Tx[]> {
    throw new OfflineUnsupportedMethodError('getTxsByHash');
  }

  async getValidatorsStats(): Promise<ValidatorsStats> {
    throw new OfflineUnsupportedMethodError('getValidatorsStats');
  }

  async getValidatorStats(
    _validatorAddress: EthAddress,
    _fromSlot?: SlotNumber,
    _toSlot?: SlotNumber,
  ): Promise<SingleValidatorStats | undefined> {
    throw new OfflineUnsupportedMethodError('getValidatorStats');
  }

  async getValidatorStatsBatch(
    _validatorAddresses: EthAddress[],
    _fromSlot?: SlotNumber,
    _toSlot?: SlotNumber,
  ): Promise<(SingleValidatorStats | null)[]> {
    throw new OfflineUnsupportedMethodError('getValidatorStatsBatch');
  }

  async simulatePublicCalls(
    _tx: Tx,
    _skipFeeEnforcement?: boolean,
    _overrides?: SimulationOverrides,
  ): Promise<PublicSimulationOutput> {
    throw new OfflineUnsupportedMethodError('simulatePublicCalls');
  }

  async isValidTx(
    _tx: Tx,
    _options?: { isSimulation?: boolean; skipFeeEnforcement?: boolean },
  ): Promise<TxValidationResult> {
    throw new OfflineUnsupportedMethodError('isValidTx');
  }

  async getEncodedEnr(): Promise<string | undefined> {
    throw new OfflineUnsupportedMethodError('getEncodedEnr');
  }

  async getPeers(_includePending?: boolean): Promise<PeerInfo[]> {
    throw new OfflineUnsupportedMethodError('getPeers');
  }

  async getCheckpointAttestationsForSlot(
    _slot: SlotNumber,
    _proposalPayloadHash?: CheckpointProposalHash,
  ): Promise<CheckpointAttestation[]> {
    throw new OfflineUnsupportedMethodError('getCheckpointAttestationsForSlot');
  }

  async getProposalsForSlot(_slot: SlotNumber): Promise<ProposalsForSlot> {
    throw new OfflineUnsupportedMethodError('getProposalsForSlot');
  }
}
