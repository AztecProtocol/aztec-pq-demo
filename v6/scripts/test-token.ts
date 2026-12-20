#!/usr/bin/env -S node --experimental-strip-types
/**
 * Node 2a: Aztec v6.1.0 Private Token Transfer (SchnorrAccount + Canonical Token)
 *
 * Demonstrates and measures a real client-proved (proverEnabled: true) private
 * token transfer on Aztec v6.1.0 using:
 * - Canonical `TokenContract` from `@aztec-labs/noir-contracts.js@6.1.0`
 * - `SchnorrAccountContract` from `@aztec-labs/accounts` (via `EmbeddedWallet`)
 * - §8.10-compliant non-revealing message delivery:
 *     `Token::transfer(to, amount)` uses `MessageDelivery::onchain_unconstrained()`
 *     for both sender change and recipient note (+ Transfer event). Alice's wallet
 *     installs `resolveTaggingSecretStrategy` that:
 *       - uses `address-derived` ONLY for unconstrained self-sends (change note)
 *       - uses an offchain-agreed per-pair `arbitrary-secret` for Alice -> Bob
 *       - throws on every other path (never falls back to `non-interactive-handshake`!)
 *     Bob's independent wallet/PXE registers that same `arbitrary-secret` source.
 *   (Note: `Token::transfer_in_private` uses `MessageDelivery::onchain_constrained()`
 *    which triggers a recipient-revealing HandshakeRegistry handshake even on self-send
 *    at v6.1.0 unless handled by an interactive handshake responder; `transfer_in_private_with_offchain_delivery`
 *    uses `MessageDelivery::offchain()` with zero onchain logs.)
 *
 * Usage:
 *   cd /mnt/user-data/zac/aztec-pq-demo/v6
 *   node --experimental-strip-types scripts/test-token.ts
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, openSync, closeSync, readFileSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Work around missing `with { type: 'json' }` on dynamic JSON imports inside `@aztec-labs/accounts@6.1.0` lazy loaders.
registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith('.json') && !context.importAttributes?.type) {
      return nextLoad(url, { ...context, importAttributes: { ...context.importAttributes, type: 'json' } });
    }
    return nextLoad(url, context);
  },
});

import { NO_FROM, type Account } from '@aztec-labs/aztec.js/account';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { createAztecNodeClient, waitForNode, waitForTx, type AztecNode } from '@aztec-labs/aztec.js/node';
import { BBCircuitVerifier } from '@aztec-labs/bb-prover/verifier';
import { DomainSeparator, SPONSORED_FPC_SALT } from '@aztec-labs/constants';
import { Fq, Fr } from '@aztec-labs/foundation/curves/bn254';
import { GrumpkinScalar, Point } from '@aztec-labs/foundation/curves/grumpkin';
import { createLogger } from '@aztec-labs/foundation/log';
import { MembershipWitness } from '@aztec-labs/foundation/trees';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import type { ExecutionHooks, PXE, TaggingSecretStrategy } from '@aztec-labs/pxe/server';
import { STANDARD_HANDSHAKE_REGISTRY_ADDRESS } from '@aztec-labs/standard-contracts/handshake-registry/constants';
import { poseidon2HashWithSeparator } from '@aztec-labs/foundation/crypto/poseidon';
import { AuthWitness } from '@aztec-labs/stdlib/auth-witness';
import { OnchainDeliveryMode, SiloedTag, Tag } from '@aztec-labs/stdlib/logs';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { Tx } from '@aztec-labs/stdlib/tx';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { registerInitialLocalNetworkAccountsInWallet } from '@aztec-labs/wallets/testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '../..');
const VECTORS_PATH = join(REPO_ROOT, 'fixtures/crypto-vectors/vectors.json');

const LOCAL_NET_PORT = Number(process.env.AZTEC_TEST_PORT ?? 18181);
const LOCAL_NET_ADMIN_PORT = Number(process.env.AZTEC_TEST_ADMIN_PORT ?? 18981);
const LOCAL_NET_P2P_PORT = Number(process.env.AZTEC_TEST_P2P_PORT ?? 40581);
const ANVIL_PORT = Number(process.env.AZTEC_TEST_ANVIL_PORT ?? 18645);
const NODE_URL = `http://127.0.0.1:${LOCAL_NET_PORT}`;
const ANVIL_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const MNEMONIC = 'test test test test test test test test test test test junk';
const BB_BIN = process.env.BB_BINARY_PATH ?? '/mnt/user-data/zac/.aztec/versions/6.1.0/bin/aztec-bb';

interface TokenVectors {
  alice_secret_hex: string;
  bob_secret_hex: string;
  initial_balance: number;
  default_transfer_amount: number;
  expected_change_amount: number;
  token_name: string;
  token_symbol: string;
  token_decimals: number;
}

/** Thin EmbeddedWallet subclass exposing its underlying PXE instance and optional Schnorr-authwit fault injection. */
class InspectableEmbeddedWallet extends EmbeddedWallet {
  corruptNextSignature = false;
  corruptedSignatureHits = 0;

  getPxe(): PXE {
    return this.pxe;
  }

  protected override async getAccountFromAddress(address: AztecAddress): Promise<Account> {
    const account = await super.getAccountFromAddress(address);
    if (!this.corruptNextSignature) {
      return account;
    }
    return new Proxy(account, {
      get: (target, prop, receiver) => {
        if (prop === 'createTxExecutionRequest') {
          return async (...args: Parameters<Account['createTxExecutionRequest']>) => {
            const txReq = await target.createTxExecutionRequest(...args);
            if (txReq.authWitnesses.length > 0) {
              this.corruptedSignatureHits++;
              const orig = txReq.authWitnesses[0];
              const flipped = orig.witness.map((f, i) =>
                i === 0 ? new Fr((f.toBigInt() + 1n) % Fr.MODULUS) : f,
              );
              txReq.authWitnesses[0] = new AuthWitness(orig.requestHash, flipped);
            }
            return txReq;
          };
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  }
}

/** Derive a deterministic valid Grumpkin Point from a seed string (used as offchain-agreed arbitrary secret). */
async function deriveOffchainTagSecretPoint(label: string): Promise<Point> {
  const hash = createHash('sha256').update(label).digest();
  // Reduce into valid Grumpkin field / x-coord via Point.fromXAndSign or Fr -> Point.random-free derivation.
  // Use @aztec-foundation/bb.js or Schnorr public key derivation from a scalar.
  const { Schnorr } = await import('@aztec-labs/foundation/crypto/schnorr');
  const scalar = GrumpkinScalar.fromBufferReduce(hash);
  return await new Schnorr().computePublicKey(scalar);
}

/** Compute the siloed non-interactive handshake announcement tag for an address (per §8.10 Test). */
async function computeNonInteractiveHandshakeSiloedTag(recipient: AztecAddress): Promise<SiloedTag> {
  const rawTag = await poseidon2HashWithSeparator(
    [recipient.toField()],
    DomainSeparator.NON_INTERACTIVE_HANDSHAKE_LOG_TAG,
  );
  return await SiloedTag.computeFromTagAndApp(new Tag(rawTag), STANDARD_HANDSHAKE_REGISTRY_ADDRESS);
}

/** Derive a deterministic Fr/Fq from a hex secret + domain tag so account signing keys stay distinct from master secret. */
function deriveFq(secretHex: string, domain: string): Fq {
  const digest = createHash('sha256').update(`${domain}:${secretHex}`).digest();
  return Fq.fromBufferReduce(digest);
}

/** Decode the bigint returned by `Token.methods.balance_of_private(...).simulate(...)`. */
function extractBalance(sim: unknown): bigint {
  if (typeof sim === 'bigint' || typeof sim === 'number' || typeof sim === 'string') {
    return BigInt(sim);
  }
  if (sim && typeof sim === 'object' && 'result' in sim) {
    return BigInt((sim as { result: bigint | number | string }).result);
  }
  throw new Error(`Unexpected balance_of_private simulate result: ${String(sim)}`);
}

/** Kill an entire detached process group safely. */
function killProcessGroup(proc: ChildProcess | undefined, label: string): void {
  if (!proc || proc.pid === undefined) return;
  try {
    process.kill(-proc.pid, 'SIGTERM');
  } catch {
    return;
  }
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    try {
      process.kill(-proc.pid, 0);
    } catch {
      return;
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
  try {
    console.warn(`[cleanup] Force-killing ${label} (pgid ${proc.pid})`);
    process.kill(-proc.pid, 'SIGKILL');
  } catch {
    // already exited
  }
}

async function waitForHttpReady(
  url: string,
  body: string,
  timeoutMs: number,
  label: string,
  proc?: ChildProcess,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    if (proc && proc.exitCode !== null) {
      throw new Error(`${label} exited early with code ${proc.exitCode}`);
    }
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
      });
      if (res.ok) return;
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`Timed out waiting for ${label} at ${url}: ${String(lastErr)}`);
}

/** Wrap an AztecNode to intercept the latest submitted Tx (so we capture its exact ChonkProof and public inputs). */
function wrapNodeToCaptureTx(node: AztecNode, onTx: (tx: Tx) => void): AztecNode {
  return new Proxy(node, {
    get(target, prop, receiver) {
      if (prop === 'sendTx') {
        return async (tx: Tx) => {
          onTx(tx);
          return await target.sendTx(tx);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

async function countRecipientRevealingHandshakes(node: AztecNode, addresses: AztecAddress[]): Promise<number> {
  const tags = await Promise.all(addresses.map(a => computeNonInteractiveHandshakeSiloedTag(a)));
  const results = await node.getPrivateLogsByTags({ tags });
  return results.reduce((sum, list) => sum + list.length, 0);
}

/** Clone a Tx and flip 1 bit in its ChonkProof bytes (ensuring the mutated field remains < Fr.MODULUS). */
function tamperTxChonkProof(tx: Tx): Tx {
  const cloned = Tx.fromBuffer(tx.toBuffer());
  const fields = cloned.chonkProof.fields.map(f => f);
  if (fields.length === 0) {
    throw new Error('Cannot tamper empty ChonkProof');
  }
  // Pick a proof field inside the body and tweak it by +1 mod p (flips 1 bit in almost all cases, always valid Fr).
  const idx = Math.min(10, fields.length - 1);
  const orig = fields[idx].toBigInt();
  const tampered = (orig + 1n) % Fr.MODULUS;
  fields[idx] = new Fr(tampered);
  const tamperedProof = new ChonkProof(fields);
  return new Tx(
    cloned.txHash,
    cloned.data,
    tamperedProof,
    cloned.contractClassLogFields,
    cloned.publicFunctionCalldata,
  );
}

/** Clone a Tx and mutate one public input / tx-effect field (leaving the ChonkProof untouched and valid). */
function tamperTxPublicInputs(tx: Tx): { tamperedTx: Tx; mutatedField: string; before: string; after: string } {
  const cloned = Tx.fromBuffer(tx.toBuffer());
  const pubInputsBefore = cloned.data.publicInputs().toFields();

  let mutatedField: string;
  let before: Fr;
  let after: Fr;

  if (cloned.data.forPublic) {
    const rev = cloned.data.forPublic.revertibleAccumulatedData;
    const nonRev = cloned.data.forPublic.nonRevertibleAccumulatedData;
    if (rev.noteHashes.length > 0 && !rev.noteHashes[0].isZero()) {
      mutatedField = 'forPublic.revertibleAccumulatedData.noteHashes[0]';
      before = rev.noteHashes[0];
      after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
      rev.noteHashes[0] = after;
    } else if (nonRev.nullifiers.length > 0 && !nonRev.nullifiers[0].isZero()) {
      mutatedField = 'forPublic.nonRevertibleAccumulatedData.nullifiers[0]';
      before = nonRev.nullifiers[0];
      after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
      nonRev.nullifiers[0] = after;
    } else {
      mutatedField = 'expirationTimestamp';
      before = new Fr(cloned.data.expirationTimestamp);
      cloned.data.expirationTimestamp = cloned.data.expirationTimestamp + 1n;
      after = new Fr(cloned.data.expirationTimestamp);
    }
  } else if (cloned.data.forRollup) {
    const end = cloned.data.forRollup.end;
    if (end.noteHashes.length > 0 && !end.noteHashes[0].isZero()) {
      mutatedField = 'forRollup.end.noteHashes[0]';
      before = end.noteHashes[0];
      after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
      end.noteHashes[0] = after;
    } else if (end.nullifiers.length > 0 && !end.nullifiers[0].isZero()) {
      mutatedField = 'forRollup.end.nullifiers[0]';
      before = end.nullifiers[0];
      after = new Fr((before.toBigInt() + 1n) % Fr.MODULUS);
      end.nullifiers[0] = after;
    } else {
      mutatedField = 'expirationTimestamp';
      before = new Fr(cloned.data.expirationTimestamp);
      cloned.data.expirationTimestamp = cloned.data.expirationTimestamp + 1n;
      after = new Fr(cloned.data.expirationTimestamp);
    }
  } else {
    throw new Error('Tx has neither forPublic nor forRollup public inputs');
  }

  const pubInputsAfter = cloned.data.publicInputs().toFields();
  const changedCount = pubInputsBefore.filter((f, i) => !f.equals(pubInputsAfter[i])).length;
  if (changedCount === 0) {
    throw new Error(`Mutating ${mutatedField} did not change tx.data.publicInputs().toFields()`);
  }

  const tamperedTx = new Tx(
    cloned.txHash,
    cloned.data,
    cloned.chonkProof,
    cloned.contractClassLogFields,
    cloned.publicFunctionCalldata,
  );
  return { tamperedTx, mutatedField, before: before.toString(), after: after.toString() };
}

/** Wrap an AztecNode to optionally corrupt note hash Merkle membership witnesses returned to PXE. */
function wrapNodeToCorruptNoteWitness(
  node: AztecNode,
  shouldCorrupt: () => boolean,
  onCorrupt: () => void,
): AztecNode {
  return new Proxy(node, {
    get(target, prop, receiver) {
      if (prop === 'getNoteHashMembershipWitness') {
        return async (
          referenceBlock: Parameters<AztecNode['getNoteHashMembershipWitness']>[0],
          noteHash: Parameters<AztecNode['getNoteHashMembershipWitness']>[1],
        ) => {
          const witness = await target.getNoteHashMembershipWitness(referenceBlock, noteHash);
          if (!shouldCorrupt() || !witness) {
            return witness;
          }
          onCorrupt();
          const tamperedSiblingPath = witness.siblingPath.map((f, i) =>
            i === 0 ? new Fr((f.toBigInt() + 1n) % Fr.MODULUS) : f,
          ) as typeof witness.siblingPath;
          return new MembershipWitness(witness.siblingPath.length, witness.leafIndex, tamperedSiblingPath);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

async function main(): Promise<void> {
  const vectorsRaw = JSON.parse(readFileSync(VECTORS_PATH, 'utf8'));
  const v: TokenVectors = vectorsRaw.token;
  console.log('[config] vectors:', {
    initial_balance: v.initial_balance,
    default_transfer_amount: v.default_transfer_amount,
    expected_change_amount: v.expected_change_amount,
    token_name: v.token_name,
    token_symbol: v.token_symbol,
    token_decimals: v.token_decimals,
  });

  if (!existsSync(BB_BIN)) {
    throw new Error(`aztec-bb not found at ${BB_BIN}`);
  }

  // Short TMPDIR so Unix domain sockets stay well under Linux's 107-byte limit (§20.1).
  const shortTmp = mkdtempSync('/tmp/az2a-');
  const anvilLogPath = join(shortTmp, 'anvil.log');
  const nodeLogPath = join(shortTmp, 'node.log');
  const bbWorkDir = join(shortTmp, 'bb-verify');
  mkdirSync(bbWorkDir, { recursive: true });

  let anvilProc: ChildProcess | undefined;
  let nodeProc: ChildProcess | undefined;
  let adminWallet: InspectableEmbeddedWallet | undefined;
  let aliceWallet: InspectableEmbeddedWallet | undefined;
  let bobWallet: InspectableEmbeddedWallet | undefined;
  let badWitnessWallet: InspectableEmbeddedWallet | undefined;
  let verifier: BBCircuitVerifier | undefined;
  let cleanedUp = false;

  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    killProcessGroup(nodeProc, 'aztec-local-network');
    nodeProc = undefined;
    killProcessGroup(anvilProc, 'aztec-anvil');
    anvilProc = undefined;
    try {
      rmSync(shortTmp, { recursive: true, force: true });
    } catch {
      // ignore
    }
  };

  const onExit = () => {
    cleanup();
  };
  const onSignal = (sig: NodeJS.Signals) => {
    console.warn(`[signal] Received ${sig}, cleaning up...`);
    cleanup();
    process.exit(sig === 'SIGINT' ? 130 : 143);
  };
  process.once('exit', onExit);
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    // 1. Start ephemeral anvil on ANVIL_PORT (avoiding port 8545 collisions). Automine is enabled by default.
    const anvilFd = openSync(anvilLogPath, 'a');
    anvilProc = spawn(
      'aztec-anvil',
      ['--host', '127.0.0.1', '--port', String(ANVIL_PORT), '--mnemonic', MNEMONIC],
      {
        detached: true,
        stdio: ['ignore', anvilFd, anvilFd],
        env: { ...process.env, TMPDIR: shortTmp },
      },
    );
    closeSync(anvilFd);
    await waitForHttpReady(
      ANVIL_URL,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      30_000,
      'aztec-anvil',
      anvilProc,
    );
    console.log(`[anvil] ready at ${ANVIL_URL} (pid=${anvilProc.pid})`);

    // 2. Start ephemeral Aztec v6.1.0 local network pointing at our anvil.
    const nodeFd = openSync(nodeLogPath, 'a');
    nodeProc = spawn(
      'aztec',
      [
        'start',
        '--local-network',
        '--port',
        String(LOCAL_NET_PORT),
        '--admin-port',
        String(LOCAL_NET_ADMIN_PORT),
        '--p2p.p2pPort',
        String(LOCAL_NET_P2P_PORT),
        '--l1-rpc-urls',
        ANVIL_URL,
      ],
      {
        detached: true,
        stdio: ['ignore', nodeFd, nodeFd],
        env: { ...process.env, TMPDIR: shortTmp },
      },
    );
    closeSync(nodeFd);
    console.log(`[node] starting local network at ${NODE_URL} (pid=${nodeProc.pid}, log=${nodeLogPath})...`);

    await waitForHttpReady(
      NODE_URL,
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'node_getNodeInfo', params: [] }),
      180_000,
      'aztec-local-network',
      nodeProc,
    );
    const rawNode = createAztecNodeClient(NODE_URL);
    await waitForNode(rawNode);
    const nodeInfo = await rawNode.getNodeInfo();
    console.log('[node] ready:', {
      nodeVersion: nodeInfo.nodeVersion,
      rollupVersion: nodeInfo.rollupVersion,
      l1ChainId: nodeInfo.l1ChainId,
      realProofs: nodeInfo.realProofs,
    });

    // Offchain-agreed arbitrary secrets (§8.10: never trigger recipient-revealing HandshakeRegistry).
    const deployerToAliceTagSecret = await deriveOffchainTagSecretPoint('aztec-pq-demo/node2a/deployer-to-alice-tag-secret');
    const aliceToBobTagSecret = await deriveOffchainTagSecretPoint('aztec-pq-demo/node2a/alice-to-bob-tag-secret');

    // Capture the exact Tx submitted by Alice's wallet during the proved transfer.
    const captured: { tx?: Tx } = {};
    const aliceNode = wrapNodeToCaptureTx(rawNode, tx => {
      captured.tx = tx;
    });

    // Strict §8.10 hooks: NEVER permit recipient-revealing `non-interactive-handshake`.
    let aliceAddressForHook: AztecAddress | undefined;
    let bobAddressForHook: AztecAddress | undefined;
    const adminHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          return { type: 'address-derived' };
        }
        if (
          req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          aliceAddressForHook !== undefined &&
          req.recipient.equals(aliceAddressForHook)
        ) {
          return { type: 'arbitrary-secret', secret: deployerToAliceTagSecret };
        }
        throw new Error(
          `Blocked forbidden tagging strategy on admin wallet for deliveryMode=${req.deliveryMode}, sender=${req.sender}, recipient=${req.recipient}`,
        );
      },
    };
    const aliceHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          // Unconstrained self-send (change note): address-derived, zero handshake.
          return { type: 'address-derived' };
        }
        if (
          req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED &&
          bobAddressForHook !== undefined &&
          req.recipient.equals(bobAddressForHook)
        ) {
          // Offchain-agreed per-pair arbitrary secret: zero handshake, zero HandshakeRegistry call.
          return { type: 'arbitrary-secret', secret: aliceToBobTagSecret };
        }
        throw new Error(
          `Blocked forbidden tagging strategy for deliveryMode=${req.deliveryMode}, sender=${req.sender}, recipient=${req.recipient}`,
        );
      },
    };

    const bobHooks: ExecutionHooks = {
      resolveTaggingSecretStrategy: async (req): Promise<TaggingSecretStrategy> => {
        if (req.deliveryMode === OnchainDeliveryMode.UNCONSTRAINED && req.recipient.equals(req.sender)) {
          return { type: 'address-derived' };
        }
        throw new Error(
          `Blocked forbidden tagging strategy on Bob wallet for deliveryMode=${req.deliveryMode}, recipient=${req.recipient}`,
        );
      },
    };

    // 3. Create admin wallet (proverEnabled: false for fast fixture setup) using genesis-funded test account #0.
    adminWallet = (await InspectableEmbeddedWallet.create(rawNode, {
      ephemeral: true,
      logger: createLogger('node2a:admin'),
      pxe: { proverEnabled: false, hooks: adminHooks },
    })) as InspectableEmbeddedWallet;
    const [deployer] = await registerInitialLocalNetworkAccountsInWallet(adminWallet);
    console.log('[setup] deployer (genesis test account #0):', deployer.toString());

    // Ensure SponsoredFPC is deployed (or use it if already present on local network).
    const sponsoredFpcInstance = await getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, {
      salt: new Fr(SPONSORED_FPC_SALT),
    });
    await adminWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    const existingFpc = await rawNode.getContract(sponsoredFpcInstance.address);
    if (!existingFpc) {
      const fpcDeploy = await SponsoredFPCContract.deploy(adminWallet, {
        salt: new Fr(SPONSORED_FPC_SALT),
        universalDeploy: true,
      }).send({ from: deployer });
      console.log('[setup] SponsoredFPC deployed at:', fpcDeploy.contract.address.toString());
    }
    const paymentMethod = new SponsoredFeePaymentMethod(sponsoredFpcInstance.address);
    console.log('[setup] SponsoredFPC:', sponsoredFpcInstance.address.toString(), existingFpc ? '(pre-deployed)' : '(deployed)');

    // 4. Derive deterministic Alice & Bob SchnorrAccount credentials from vectors.json.
    // Reduce 256-bit hex secrets into BN254 Fr (since e.g. alice_secret_hex >= Fr.MODULUS).
    const aliceSecret = Fr.fromBufferReduce(Buffer.from(v.alice_secret_hex.replace(/^0x/, ''), 'hex'));
    const bobSecret = Fr.fromBufferReduce(Buffer.from(v.bob_secret_hex.replace(/^0x/, ''), 'hex'));
    const aliceSigningKey = deriveFq(v.alice_secret_hex, 'aztec-pq-demo/node2a/alice-signing-key');
    const bobSigningKey = deriveFq(v.bob_secret_hex, 'aztec-pq-demo/node2a/bob-signing-key');
    const aliceSalt = Fr.fromBufferReduce(createHash('sha256').update('aztec-pq-demo/node2a/alice-salt').digest());
    const bobSalt = Fr.fromBufferReduce(createHash('sha256').update('aztec-pq-demo/node2a/bob-salt').digest());

    // 5. Create Alice & Bob EmbeddedWallets with REAL client-side Chonk proving enabled!
    aliceWallet = (await InspectableEmbeddedWallet.create(aliceNode, {
      ephemeral: true,
      logger: createLogger('node2a:alice'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
    })) as InspectableEmbeddedWallet;
    bobWallet = (await InspectableEmbeddedWallet.create(rawNode, {
      ephemeral: true,
      logger: createLogger('node2a:bob'),
      pxe: { proverEnabled: true, hooks: bobHooks },
    })) as InspectableEmbeddedWallet;

    // Register SponsoredFPC in Alice's and Bob's wallets.
    await aliceWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    await bobWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);

    // Create & deploy Alice & Bob SchnorrAccountContracts.
    const aliceAccount = await aliceWallet.createSchnorrAccount(aliceSecret, aliceSalt, aliceSigningKey, 'alice');
    const bobAccount = await bobWallet.createSchnorrAccount(bobSecret, bobSalt, bobSigningKey, 'bob');
    const aliceAddress = aliceAccount.address;
    const bobAddress = bobAccount.address;
    aliceAddressForHook = aliceAddress;
    bobAddressForHook = bobAddress;
    console.log('[accounts] alice:', aliceAddress.toString());
    console.log('[accounts] bob:  ', bobAddress.toString());

    // Deploy Alice and Bob SchnorrAccounts using adminWallet as fee-payer / sender? Self-deploy with NO_FROM + SponsoredFPC.
    console.log('[deploy] deploying Alice & Bob SchnorrAccountContracts (real proofs)...');
    const tDeployAlice = performance.now();
    const aliceDeployMethod = await aliceAccount.getDeployMethod();
    await aliceDeployMethod.send({ from: NO_FROM, fee: { paymentMethod } });
    console.log(`[deploy] Alice SchnorrAccount deployed in ${Math.round(performance.now() - tDeployAlice)} ms`);

    const tDeployBob = performance.now();
    const bobDeployMethod = await bobAccount.getDeployMethod();
    await bobDeployMethod.send({ from: NO_FROM, fee: { paymentMethod } });
    console.log(`[deploy] Bob SchnorrAccount deployed in ${Math.round(performance.now() - tDeployBob)} ms`);

    // Register offchain-agreed arbitrary tagging secrets on recipient PXEs!
    // Alice discovers deployer's mint_to_private partial note, and Bob discovers Alice's transfer note + Transfer event,
    // both with ZERO HandshakeRegistry involvement.
    await aliceWallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: aliceAddress,
      secret: deployerToAliceTagSecret,
    });
    await bobWallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: bobAddress,
      secret: aliceToBobTagSecret,
    });
    console.log('[privacy] Registered offchain arbitrary-secret tagging sources on Alice & Bob PXEs');

    // 6. Deploy canonical TokenContract (with admin = deployer) and register in Alice & Bob wallets.
    const tokenDeploy = await TokenContract.deploy(
      adminWallet,
      deployer,
      v.token_name,
      v.token_symbol,
      v.token_decimals,
    ).send({ from: deployer });
    const tokenAddress = tokenDeploy.contract.address;
    const tokenInstance = await rawNode.getContract(tokenAddress);
    if (!tokenInstance) {
      throw new Error('TokenContract instance missing from node after deploy');
    }
    await aliceWallet.registerContract(tokenInstance, TokenContract.artifact);
    await bobWallet.registerContract(tokenInstance, TokenContract.artifact);
    console.log('[token] deployed canonical TokenContract at:', tokenAddress.toString());

    const tokenAdmin = TokenContract.at(tokenAddress, adminWallet);
    const tokenAlice = TokenContract.at(tokenAddress, aliceWallet);
    const tokenBob = TokenContract.at(tokenAddress, bobWallet);

    // 7. Mint initial_balance (1000) privately to Alice.
    console.log(`[mint] mint_to_private(${aliceAddress}, ${v.initial_balance})...`);
    await tokenAdmin.methods.mint_to_private(aliceAddress, BigInt(v.initial_balance)).send({ from: deployer });
    const aliceBalBefore = extractBalance(
      await tokenAlice.methods.balance_of_private(aliceAddress).simulate({ from: aliceAddress }),
    );
    console.log('[mint] Alice private balance before transfer:', aliceBalBefore.toString());
    if (aliceBalBefore !== BigInt(v.initial_balance)) {
      throw new Error(`Expected Alice initial balance ${v.initial_balance}, got ${aliceBalBefore}`);
    }

    // 8. Profile the private transfer for exact Chonk execution-step gate counts.
    console.log('[profile] Profiling Token::transfer Chonk execution stack (profileMode: gates)...');
    const profileResult = await tokenAlice.methods
      .transfer(bobAddress, BigInt(v.default_transfer_amount))
      .profile({
        from: aliceAddress,
        profileMode: 'gates',
        skipProofGeneration: true,
        fee: { paymentMethod },
      });
    const executionSteps = profileResult.executionSteps.map(s => ({
      functionName: s.functionName,
      kind: s.kind,
      gateCount: s.gateCount ?? null,
      witgenMs: Math.round(s.timings.witgen),
      gateCountMs: s.timings.gateCount !== undefined ? Math.round(s.timings.gateCount) : null,
    }));
    const totalGates = executionSteps.reduce((acc, s) => acc + (s.gateCount ?? 0), 0);
    console.log('[profile] Chonk steps:', JSON.stringify(executionSteps, null, 2));
    console.log('[profile] Total Chonk stack gates:', totalGates);

    // 9. Construct, prove (proverEnabled: true), and send the REAL private token transfer (250: Alice -> Bob).
    console.log(`[transfer] Proving & sending transfer(${bobAddress}, ${v.default_transfer_amount}) with proverEnabled=true...`);
    captured.tx = undefined;
    const tTransferStart = performance.now();
    const { receipt: transferReceipt } = await tokenAlice.methods
      .transfer(bobAddress, BigInt(v.default_transfer_amount))
      .send({ from: aliceAddress, fee: { paymentMethod } });
    const transferWallMs = Math.round(performance.now() - tTransferStart);
    const provedTx = captured.tx as Tx | undefined;
    if (!provedTx) {
      throw new Error('Failed to capture proved Tx object');
    }
    const proofBuf = provedTx.chonkProof.toBuffer();
    const proofFieldsCount = provedTx.chonkProof.fields.length;
    const compressedBytes = provedTx.chonkProof.compressedProof?.length ?? null;
    console.log('[transfer] mined!', {
      txHash: transferReceipt.txHash.toString(),
      blockNumber: transferReceipt.blockNumber,
      status: transferReceipt.status,
      wallTimeMs: transferWallMs,
      proofFieldsCount,
      proofBufferBytes: proofBuf.length,
      compressedProofBytes: compressedBytes,
    });

    // Wait for tx effect and print public effects.
    const indexedEffect = await rawNode.getTxEffect(transferReceipt.txHash);
    const effect = indexedEffect?.data;
    if (!effect) {
      throw new Error(`Missing txEffect for ${transferReceipt.txHash}`);
    }
    console.log('[effects]', {
      revertCode: effect.revertCode.toString(),
      transactionFee: effect.transactionFee.toString(),
      noteHashesCount: effect.noteHashes.length,
      noteHashes: effect.noteHashes.map(h => h.toString()),
      nullifiersCount: effect.nullifiers.length,
      nullifiers: effect.nullifiers.map(n => n.toString()),
      privateLogsCount: effect.privateLogs.length,
      publicLogsCount: effect.publicLogs.length,
      publicDataWritesCount: effect.publicDataWrites.length,
    });

    // 10. Independently verify the real Chonk proof using Barretenberg `BBCircuitVerifier`!
    verifier = await BBCircuitVerifier.new(
      {
        bbBinaryPath: BB_BIN,
        bbWorkingDirectory: bbWorkDir,
        bbSkipCleanup: false,
        numConcurrentIVCVerifiers: 1,
        bbIVCConcurrency: 4,
        bbChonkVerifyMaxBatch: 1,
        bbChonkVerifyConcurrency: 4,
      },
      createLogger('node2a:verifier'),
    );
    const validVerify = await verifier.verifyProof(provedTx);
    console.log('[verify] Valid Chonk proof:', validVerify);
    if (!validVerify.valid) {
      throw new Error('Independent BBCircuitVerifier REJECTED the valid Chonk proof!');
    }

    // 11. Verify §8.10: ZERO recipient-revealing HandshakeRegistry announcements for Alice or Bob!
    const handshakeAnnouncements = await countRecipientRevealingHandshakes(rawNode, [aliceAddress, bobAddress]);
    console.log('[privacy] Recipient-revealing HandshakeRegistry announcements (Alice + Bob):', handshakeAnnouncements);
    if (handshakeAnnouncements !== 0) {
      throw new Error(`§8.10 violation: found ${handshakeAnnouncements} recipient-revealing handshake announcements!`);
    }

    // 12. Verify final private balances from each account's OWN independent wallet!
    const aliceBalAfter = extractBalance(
      await tokenAlice.methods.balance_of_private(aliceAddress).simulate({ from: aliceAddress }),
    );
    const bobBalAfter = extractBalance(
      await tokenBob.methods.balance_of_private(bobAddress).simulate({ from: bobAddress }),
    );
    console.log('[balances] Alice:', aliceBalAfter.toString(), 'Bob:', bobBalAfter.toString());
    if (aliceBalAfter !== BigInt(v.expected_change_amount)) {
      throw new Error(`Expected Alice balance ${v.expected_change_amount}, got ${aliceBalAfter}`);
    }
    if (bobBalAfter !== BigInt(v.default_transfer_amount)) {
      throw new Error(`Expected Bob balance ${v.default_transfer_amount}, got ${bobBalAfter}`);
    }

    // 13. Negative test (a): transfer 1500 (> 750) MUST fail.
    console.log('[negative-a] Attempting over-balance transfer of 1500 (> 750)...');
    let overBalanceFailed = false;
    let overBalanceError = '';
    try {
      await tokenAlice.methods.transfer(bobAddress, 1500n).send({ from: aliceAddress, fee: { paymentMethod } });
    } catch (err) {
      overBalanceFailed = true;
      overBalanceError = err instanceof Error ? err.message : String(err);
    }
    console.log('[negative-a] result:', { rejected: overBalanceFailed, error: overBalanceError.slice(0, 240) });
    if (!overBalanceFailed) {
      throw new Error('NEGATIVE TEST FAILED: transfer of 1500 (> 750) unexpectedly succeeded!');
    }

    // 14. Negative test (b): 1-field-tampered Chonk proof MUST be rejected by BBCircuitVerifier.
    console.log('[negative-b] Verifying 1-field-tampered Chonk proof via BBCircuitVerifier...');
    const tamperedTx = tamperTxChonkProof(provedTx);
    const tamperedVerify = await verifier.verifyProof(tamperedTx);
    console.log('[negative-b] result:', { rejected: !tamperedVerify.valid, verifyResult: tamperedVerify });
    if (tamperedVerify.valid) {
      throw new Error('NEGATIVE TEST FAILED: BBCircuitVerifier ACCEPTED a tampered Chonk proof!');
    }

    // 15. Negative test (c): flipped Schnorr account signature / invalid authwit MUST be rejected.
    console.log('[negative-c] Attempting transfer with flipped Schnorr account authwit signature...');
    let badSigFailed = false;
    let badSigError = '';
    aliceWallet.corruptedSignatureHits = 0;
    aliceWallet.corruptNextSignature = true;
    try {
      await tokenAlice.methods.transfer(bobAddress, 1n).send({ from: aliceAddress, fee: { paymentMethod } });
    } catch (err) {
      badSigFailed = true;
      badSigError = err instanceof Error ? err.message : String(err);
    } finally {
      aliceWallet.corruptNextSignature = false;
    }
    const badSigHits = aliceWallet.corruptedSignatureHits;
    console.log('[negative-c] result:', {
      rejected: badSigFailed,
      corruptedSignatureHits: badSigHits,
      error: badSigError.slice(0, 240),
    });
    if (!badSigFailed) {
      throw new Error('NEGATIVE TEST FAILED: transfer with flipped Schnorr account signature unexpectedly succeeded!');
    }
    if (badSigHits === 0) {
      throw new Error('NEGATIVE TEST FAILED: Schnorr signature fault injection was never triggered!');
    }

    // 16. Negative test (d): tampered public inputs / statement (valid ChonkProof untouched) MUST be rejected by BBCircuitVerifier.
    console.log('[negative-d] Verifying valid Chonk proof with tampered public inputs via BBCircuitVerifier...');
    const {
      tamperedTx: tamperedPublicInputsTx,
      mutatedField,
      before: pubInputBefore,
      after: pubInputAfter,
    } = tamperTxPublicInputs(provedTx);
    const tamperedPubInputsVerify = await verifier.verifyProof(tamperedPublicInputsTx);
    console.log('[negative-d] result:', {
      rejected: !tamperedPubInputsVerify.valid,
      mutatedField,
      before: pubInputBefore,
      after: pubInputAfter,
      verifyResult: tamperedPubInputsVerify,
    });
    if (tamperedPubInputsVerify.valid) {
      throw new Error('NEGATIVE TEST FAILED: BBCircuitVerifier ACCEPTED a valid Chonk proof with tampered public inputs!');
    }

    // 17. Negative test (e): corrupted note hash Merkle membership witness MUST be rejected.
    console.log('[negative-e] Attempting transfer with corrupted note hash Merkle membership witness...');
    let corruptNoteWitness = false;
    let corruptedNoteWitnessHits = 0;
    const badWitnessNode = wrapNodeToCorruptNoteWitness(
      rawNode,
      () => corruptNoteWitness,
      () => {
        corruptedNoteWitnessHits++;
      },
    );
    badWitnessWallet = (await InspectableEmbeddedWallet.create(badWitnessNode, {
      ephemeral: true,
      logger: createLogger('node2a:alice-bad-witness'),
      pxe: { proverEnabled: true, hooks: aliceHooks },
    })) as InspectableEmbeddedWallet;
    await badWitnessWallet.registerContract(sponsoredFpcInstance, SponsoredFPCContract.artifact);
    await badWitnessWallet.registerContract(tokenInstance, TokenContract.artifact);
    await badWitnessWallet.createSchnorrAccount(aliceSecret, aliceSalt, aliceSigningKey, 'alice-bad-witness');
    await badWitnessWallet.getPxe().registerTaggingSecretSource({
      kind: 'arbitrary-secret',
      recipient: aliceAddress,
      secret: deployerToAliceTagSecret,
    });
    const tokenAliceBadWitness = TokenContract.at(tokenAddress, badWitnessWallet);

    let badWitnessFailed = false;
    let badWitnessError = '';
    corruptNoteWitness = true;
    try {
      await tokenAliceBadWitness.methods.transfer(bobAddress, 1n).send({ from: aliceAddress, fee: { paymentMethod } });
    } catch (err) {
      badWitnessFailed = true;
      badWitnessError = err instanceof Error ? err.message : String(err);
    } finally {
      corruptNoteWitness = false;
    }
    console.log('[negative-e] result:', {
      rejected: badWitnessFailed,
      corruptedNoteWitnessHits,
      error: badWitnessError.slice(0, 240),
    });
    if (!badWitnessFailed) {
      throw new Error('NEGATIVE TEST FAILED: transfer with corrupted note Merkle proof unexpectedly succeeded!');
    }
    if (corruptedNoteWitnessHits === 0) {
      throw new Error('NEGATIVE TEST FAILED: note Merkle witness fault injection was never triggered!');
    }

    // Re-check balances after all negative tests to ensure zero state corruption.
    const aliceBalFinal = extractBalance(
      await tokenAlice.methods.balance_of_private(aliceAddress).simulate({ from: aliceAddress }),
    );
    const bobBalFinal = extractBalance(
      await tokenBob.methods.balance_of_private(bobAddress).simulate({ from: bobAddress }),
    );
    if (aliceBalFinal !== BigInt(v.expected_change_amount) || bobBalFinal !== BigInt(v.default_transfer_amount)) {
      throw new Error(
        `State mutated by negative tests! Expected Alice=${v.expected_change_amount} Bob=${v.default_transfer_amount}, got Alice=${aliceBalFinal} Bob=${bobBalFinal}`,
      );
    }

    // Summary JSON line for easy parsing.
    const summary = {
      status: 'PASS',
      nodeVersion: nodeInfo.nodeVersion,
      rollupVersion: nodeInfo.rollupVersion,
      ports: {
        anvil: ANVIL_PORT,
        node: LOCAL_NET_PORT,
        admin: LOCAL_NET_ADMIN_PORT,
        p2p: LOCAL_NET_P2P_PORT,
      },
      deliveryMode: 'MessageDelivery::onchain_unconstrained() via arbitrary-secret (Alice->Bob) + address-derived (self change)',
      recipientRevealingHandshakes: handshakeAnnouncements,
      balances: {
        aliceBefore: aliceBalBefore.toString(),
        aliceAfter: aliceBalAfter.toString(),
        bobAfter: bobBalAfter.toString(),
        aliceFinalAfterNegatives: aliceBalFinal.toString(),
        bobFinalAfterNegatives: bobBalFinal.toString(),
      },
      chonk: {
        totalGates,
        steps: executionSteps,
        proofFieldsCount,
        proofBufferBytes: proofBuf.length,
        compressedProofBytes: compressedBytes,
        transferWallMs,
        verifyDurationMs: validVerify.durationMs,
        verifyTotalDurationMs: validVerify.totalDurationMs,
      },
      effects: {
        txHash: transferReceipt.txHash.toString(),
        blockNumber: transferReceipt.blockNumber,
        noteHashesCount: effect.noteHashes.length,
        nullifiersCount: effect.nullifiers.length,
        privateLogsCount: effect.privateLogs.length,
        publicLogsCount: effect.publicLogs.length,
        transactionFee: effect.transactionFee.toString(),
      },
      negativeTests: {
        overBalanceRejected: overBalanceFailed,
        overBalanceError: overBalanceError.slice(0, 240),
        tamperedProofRejected: !tamperedVerify.valid,
        badSchnorrSignatureRejected: badSigFailed,
        badSchnorrSignatureHits: badSigHits,
        badSchnorrSignatureError: badSigError.slice(0, 240),
        tamperedPublicInputsRejected: !tamperedPubInputsVerify.valid,
        tamperedPublicInputsField: mutatedField,
        badNoteMerkleWitnessRejected: badWitnessFailed,
        badNoteMerkleWitnessHits: corruptedNoteWitnessHits,
        badNoteMerkleWitnessError: badWitnessError.slice(0, 240),
        zeroHandshakes: handshakeAnnouncements === 0,
      },
    };
    console.log('\n=== NODE 2A SUMMARY ===');
    console.log(JSON.stringify(summary, null, 2));
  } finally {
    await verifier?.stop().catch(() => {});
    await badWitnessWallet?.stop().catch(() => {});
    await bobWallet?.stop().catch(() => {});
    await aliceWallet?.stop().catch(() => {});
    await adminWallet?.stop().catch(() => {});
    cleanup();
    process.off('exit', onExit);
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    console.log('[cleanup] Ephemeral local network and anvil stopped.');
  }
}

main().catch(err => {
  console.error('[FATAL]', err);
  process.exit(1);
});
