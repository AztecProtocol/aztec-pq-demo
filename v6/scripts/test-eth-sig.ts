import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { getContractInstanceFromInstantiationParams } from '@aztec-labs/aztec.js/contracts';
import { SponsoredFeePaymentMethod } from '@aztec-labs/aztec.js/fee';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { SPONSORED_FPC_SALT } from '@aztec-labs/constants';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { AztecAddress } from '@aztec-labs/stdlib/aztec-address';
import { PublicKeys } from '@aztec-labs/stdlib/keys';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';

import {
  EthSigClaimContract,
  EthSigClaimContractArtifact,
} from '../contracts/eth_sig_claim/src/artifacts/EthSigClaim.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const NODE_PORT = 18082;
const ADMIN_PORT = 18882;
const ANVIL_PORT = 18545;
const NODE_URL = `http://127.0.0.1:${NODE_PORT}`;
const L1_URL = `http://127.0.0.1:${ANVIL_PORT}`;

const VECTORS_PATH = resolve(__dirname, '../../fixtures/crypto-vectors/vectors.json');

interface Vectors {
  token: {
    alice_secret_hex: string;
  };
  eth_sig: {
    pub_x_hex: string;
    pub_y_hex: string;
    eth_address_hex: string;
    message: string;
    message_hex: string;
    msg_len: number;
    sig_rs_hex: string;
    nonce: number;
    negatives: {
      bad_r_sig_hex: string;
      bad_s_sig_hex: string;
      high_s_sig_hex: string;
      wrong_eth_address_hex: string;
      off_curve_pub_y_hex: string;
      tampered_message: string;
    };
  };
}

function hexToBytes(hex: string, expectedLen?: number): number[] {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex length: ${hex}`);
  }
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

function utf8Bytes(str: string): number[] {
  return Array.from(Buffer.from(str, 'utf8'));
}

function killProcessGroup(proc: ChildProcess | null, signal: NodeJS.Signals = 'SIGTERM'): void {
  if (!proc || proc.pid === undefined || proc.exitCode !== null) {
    return;
  }
  try {
    process.kill(-proc.pid, signal);
  } catch {
    try {
      proc.kill(signal);
    } catch {
      // Process already exited.
    }
  }
}

async function waitForChildExit(proc: ChildProcess | null, timeoutMs = 8000): Promise<void> {
  if (!proc || proc.exitCode !== null) {
    return;
  }
  await new Promise<void>((res) => {
    const timer = setTimeout(() => {
      killProcessGroup(proc, 'SIGKILL');
      res();
    }, timeoutMs);
    proc.once('exit', () => {
      clearTimeout(timer);
      res();
    });
  });
}

async function waitForRpc(url: string, label: string, proc: ChildProcess, timeoutMs = 120_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`${label} exited prematurely with code ${proc.exitCode}`);
    }
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'node_getNodeInfo', params: [] }),
      });
      if (resp.ok) {
        const json = (await resp.json()) as { result?: { l1ChainId?: number } };
        if (json?.result?.l1ChainId !== undefined) {
          return;
        }
      }
    } catch {
      // Still booting.
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`Timed out waiting for ${label} at ${url}`);
}

async function waitForAnvil(url: string, proc: ChildProcess, timeoutMs = 30_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`anvil exited prematurely with code ${proc.exitCode}`);
    }
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (resp.ok) {
        return;
      }
    } catch {
      // Still booting.
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for anvil at ${url}`);
}

async function expectReject(label: string, fn: () => Promise<unknown>): Promise<void> {
  let succeeded = false;
  try {
    await fn();
    succeeded = true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const shortMsg = msg.split('\n')[0].slice(0, 180);
    console.log(`  [PASS negative] ${label} rejected: ${shortMsg}`);
  }
  if (succeeded) {
    throw new Error(`Expected failure for "${label}", but call succeeded!`);
  }
}

async function main(): Promise<void> {
  const vectors = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')) as Vectors;
  const v = vectors.eth_sig;

  const tempDir = mkdtempSync(join(tmpdir(), 'aztec-eth-sig-e2e-'));
  let anvilProc: ChildProcess | null = null;
  let nodeProc: ChildProcess | null = null;
  let wallet: EmbeddedWallet | null = null;
  let cleaned = false;

  const cleanup = async () => {
    if (cleaned) return;
    cleaned = true;
    console.log('Cleaning up ephemeral wallet, Aztec local network, and anvil...');
    if (wallet) {
      try {
        await wallet.stop();
      } catch (e) {
        console.warn('wallet.stop() error:', e);
      }
      wallet = null;
    }
    killProcessGroup(nodeProc, 'SIGTERM');
    await waitForChildExit(nodeProc, 10_000);
    killProcessGroup(anvilProc, 'SIGTERM');
    await waitForChildExit(anvilProc, 5_000);
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors.
    }
  };

  const onSignal = (sig: NodeJS.Signals) => {
    console.error(`Received ${sig}, shutting down...`);
    cleanup().finally(() => process.exit(1));
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    // 1. Start isolated anvil L1 (avoids port 8545 collisions).
    console.log(`[1/6] Starting isolated anvil on ${L1_URL}...`);
    anvilProc = spawn(
      'anvil',
      ['--host', '127.0.0.1', '--port', String(ANVIL_PORT), '--chain-id', '31337', '--silent'],
      { detached: true, stdio: 'ignore' },
    );
    await waitForAnvil(L1_URL, anvilProc);

    // 2. Start ephemeral Aztec v6.1.0 local network on port 18082.
    console.log(`[2/6] Starting ephemeral Aztec v6.1.0 local network on ${NODE_URL}...`);
    nodeProc = spawn(
      'aztec',
      [
        'start',
        '--local-network',
        '--port',
        String(NODE_PORT),
        '--admin-port',
        String(ADMIN_PORT),
        '--l1-rpc-urls',
        L1_URL,
        '--data-directory',
        join(tempDir, 'node-data'),
      ],
      {
        detached: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    nodeProc.stderr?.on('data', (chunk: Buffer) => {
      const text = chunk.toString();
      if (text.includes('ERROR') || text.includes('FATAL')) {
        process.stderr.write(`[local-net] ${text}`);
      }
    });
    await waitForRpc(NODE_URL, 'aztec local-network', nodeProc);
    console.log('  Local network ready.');

    // 3. Create EmbeddedWallet with real Chonk proving enabled (ephemeral in-memory store).
    console.log('[3/6] Creating EmbeddedWallet (proverEnabled: true, ephemeral: true)...');
    const node = createAztecNodeClient(NODE_URL);
    wallet = await EmbeddedWallet.create(node, {
      ephemeral: true,
      pxe: { proverEnabled: true },
    });

    // Register pre-deployed SponsoredFPC (salt = 0).
    const fpcInstance = await getContractInstanceFromInstantiationParams(SponsoredFPCContract.artifact, {
      salt: new Fr(SPONSORED_FPC_SALT),
    });
    await wallet.registerContract(fpcInstance, SponsoredFPCContract.artifact);
    const sponsoredPaymentMethod = new SponsoredFeePaymentMethod(fpcInstance.address);

    // 4. Deploy Alice SchnorrAccountContract (private-only deployment per aztec-v6 §14.3).
    console.log('[4/6] Creating and deploying Alice SchnorrAccountContract...');
    const aliceSecretBytes = Buffer.from(vectors.token.alice_secret_hex.replace(/^0x/, ''), 'hex');
    const aliceSecret = Fr.fromBufferReduce(aliceSecretBytes);
    const aliceSigningKey = Fq.fromBufferReduce(aliceSecretBytes);
    const aliceManager = await wallet.createSchnorrAccount(aliceSecret, Fr.ZERO, aliceSigningKey, 'alice');
    const deployAlice = await aliceManager.getDeployMethod();
    await deployAlice.send({
      from: NO_FROM,
      fee: { paymentMethod: sponsoredPaymentMethod },
      skipClassPublication: true,
      skipInstancePublication: true,
    });
    const alice = aliceManager.address;
    console.log(`  Alice deployed (unpublished private-only): ${alice.toString()}`);

    // Register EthSigClaim (private-function-only contract per aztec-v6 §14.3: no initializer/public fns).
    const claimInstance = await getContractInstanceFromInstantiationParams(EthSigClaimContractArtifact, {
      salt: Fr.random(),
      publicKeys: PublicKeys.default(),
      deployer: AztecAddress.ZERO,
    });
    await wallet.registerContract(claimInstance, EthSigClaimContractArtifact);
    const claimContract = EthSigClaimContract.at(claimInstance.address, wallet);
    console.log(`  EthSigClaim registered (private-only): ${claimInstance.address.toString()}`);

    // Prepare vector inputs.
    const pubX = hexToBytes(v.pub_x_hex, 32);
    const pubY = hexToBytes(v.pub_y_hex, 32);
    const sigRs = hexToBytes(v.sig_rs_hex, 64);
    const msgRaw = hexToBytes(v.message_hex, v.msg_len);
    const msgPadded = padMessage64(msgRaw);
    const ethAddr = hexToBytes(v.eth_address_hex, 20);
    const nonce = BigInt(v.nonce);

    // Verify initial claim count is 0.
    const initialSim = await claimContract.methods.get_claim_count(alice).simulate({ from: alice });
    const initialCount = Number(
      typeof initialSim === 'object' && initialSim !== null && 'result' in initialSim
        ? (initialSim as { result: bigint | number }).result
        : initialSim,
    );
    assert.equal(initialCount, 0, `Expected initial claim count 0, got ${String(initialCount)}`);

    // 5. Execute real proved claim_with_eth_sig.
    console.log('[5/6] Executing real proved claim_with_eth_sig with vectors.json eth_sig...');
    const t0 = Date.now();
    const { receipt } = await claimContract.methods
      .claim_with_eth_sig(pubX, pubY, sigRs, msgPadded, v.msg_len, ethAddr, nonce)
      .send({
        from: alice,
        fee: { paymentMethod: sponsoredPaymentMethod },
      });
    const elapsedSec = ((Date.now() - t0) / 1000).toFixed(2);
    console.log(`  [PASS] claim_with_eth_sig mined! txHash=${receipt.txHash.toString()} (${elapsedSec}s)`);

    // Assert claim count == 1.
    const afterSim = await claimContract.methods.get_claim_count(alice).simulate({ from: alice });
    const countAfterClaim = Number(
      typeof afterSim === 'object' && afterSim !== null && 'result' in afterSim
        ? (afterSim as { result: bigint | number }).result
        : afterSim,
    );
    assert.equal(countAfterClaim, 1, `Expected claim count 1 after valid claim, got ${String(countAfterClaim)}`);
    console.log(`  [PASS] get_claim_count(alice) == ${countAfterClaim}`);

    // 6. Negative tests (duplicate nullifier + bad crypto inputs).
    console.log('[6/6] Running negative tests...');
    await expectReject('duplicate claim (nullifier collision)', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, sigRs, msgPadded, v.msg_len, ethAddr, nonce)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const highS = hexToBytes(v.negatives.high_s_sig_hex, 64);
    await expectReject('high-S signature', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, highS, msgPadded, v.msg_len, ethAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const badR = hexToBytes(v.negatives.bad_r_sig_hex, 64);
    await expectReject('bad r signature', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, badR, msgPadded, v.msg_len, ethAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const badS = hexToBytes(v.negatives.bad_s_sig_hex, 64);
    await expectReject('bad s signature', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, badS, msgPadded, v.msg_len, ethAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const wrongAddr = hexToBytes(v.negatives.wrong_eth_address_hex, 20);
    await expectReject('wrong expected_eth_address', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, sigRs, msgPadded, v.msg_len, wrongAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const offCurveY = hexToBytes(v.negatives.off_curve_pub_y_hex, 32);
    await expectReject('off-curve pubkey y', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, offCurveY, sigRs, msgPadded, v.msg_len, ethAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    const tamperedRaw = utf8Bytes(v.negatives.tampered_message);
    const tamperedPadded = padMessage64(tamperedRaw);
    await expectReject('tampered message', () =>
      claimContract.methods
        .claim_with_eth_sig(pubX, pubY, sigRs, tamperedPadded, tamperedRaw.length, ethAddr, nonce + 1n)
        .send({ from: alice, fee: { paymentMethod: sponsoredPaymentMethod } }),
    );

    // Final count invariant.
    const finalSim = await claimContract.methods.get_claim_count(alice).simulate({ from: alice });
    const finalCount = Number(
      typeof finalSim === 'object' && finalSim !== null && 'result' in finalSim
        ? (finalSim as { result: bigint | number }).result
        : finalSim,
    );
    assert.equal(finalCount, 1, `Expected final claim count 1, got ${String(finalCount)}`);
    console.log(`  [PASS] Final get_claim_count(alice) == ${finalCount}`);
    console.log('ALL EthSigClaim E2E CHECKS PASSED!');
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    await cleanup();
  }
}

main().catch((err) => {
  console.error('FAILED:', err);
  process.exit(1);
});
