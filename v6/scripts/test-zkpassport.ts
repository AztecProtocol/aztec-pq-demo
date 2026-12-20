/**
 * End-to-end local-network verification for Node 2c: `ZKPassportCredentials`
 * using first-party `zkpassport_aztec_verifier` (`v0.2.0-beta.8`) and the real
 * `bb` 6.1.0-compatible `outer_count_5_age.json` proof fixture (non-dev-mode:
 * `nullifier_type = 0`, `verification_method = 100`, `domain = "example.com"`,
 * `scope = 0`, `age >= 18`, synthetic passport/certs on real 0.23.0 circuits).
 *
 * Flow:
 *   1. Spins up an ephemeral Aztec v6.1.0 local network on port 18083 (with
 *      cleanup trap on exit / SIGINT / SIGTERM).
 *   2. Registers the pre-deployed Schnorr test accounts (admin, operator, alice).
 *      `alice` (account index 2) is the exact bound address in `fixture.json`.
 *   3. Deploys `ZKPassportRegistry` universally with `LOCAL_NETWORK_REGISTRY_SALT`
 *      and `ZKPassportCredentials` configured for `fixture.json`'s domain/scope.
 *   4. Seeds certificate root, circuit root, accepted VK hash, and circuit version.
 *   5. Warps L2 time past the 24h `DelayedPublicMutable` delay and into the proof's
 *      7-day freshness window (`nowTimestamp = 2524608000`, 2050-01-01).
 *   6. With REAL ClientIVC proving (`proverEnabled: true`):
 *      - Asserts 1-bit tampered proof field FAILS.
 *      - Asserts 1-bit tampered public input FAILS.
 *      - Executes valid `claim_age_18(registry, alice)` and asserts it MINES.
 *      - Asserts `has_credential(alice) === true` and `has_credential(admin) === false`.
 *      - Asserts duplicate claim with the same passport FAILS (uniqueness nullifier).
 *   7. Stops the wallet and kills the ephemeral local network cleanly.
 */
import { loadContractArtifact, type NoirCompiledContract } from "@aztec-labs/aztec.js/abi";
import { AztecAddress } from "@aztec-labs/aztec.js/addresses";
import { Contract } from "@aztec-labs/aztec.js/contracts";
import { Fr } from "@aztec-labs/aztec.js/fields";
import { createAztecNodeClient } from "@aztec-labs/aztec.js/node";
import { Capsule } from "@aztec-labs/aztec.js/tx";
import { createAztecNodeDebugClient } from "@aztec-labs/stdlib/interfaces/client";
import { EmbeddedWallet } from "@aztec-labs/wallets/embedded";
import { registerInitialLocalNetworkAccountsInWallet } from "@aztec-labs/wallets/testing";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_ROOT = resolve(__dirname, "../contracts/zkpassport_credentials");

const PORT = Number(process.env.ZKP_PORT ?? 18083);
const ADMIN_PORT = Number(process.env.ZKP_ADMIN_PORT ?? 18883);
const P2P_PORT = Number(process.env.ZKP_P2P_PORT ?? 40483);
const ANVIL_PORT = Number(process.env.ZKP_ANVIL_PORT ?? 18546);
const L1_RPC_URL = `http://127.0.0.1:${ANVIL_PORT}`;
const NODE_URL = `http://127.0.0.1:${PORT}`;
const USE_EXTERNAL_NODE = Boolean(process.env.AZTEC_NODE_URL);
const TARGET_URL = process.env.AZTEC_NODE_URL ?? NODE_URL;

// Constants mirroring zkpassport_registry_contract and zkpassport::constants.
const DELAY = 86400n;
const VALIDITY_WINDOW = 86400n;
const REGISTRY_CERTIFICATE = 1n;
const REGISTRY_CIRCUIT = 2n;
const MODE_VALID_WITHIN_WINDOW = 3;
const PROOF_CAPSULE_SLOT = new Fr(1n);
const VK_FIELDS = 115;
const PROOF_FIELDS = 458;

const EXPECTED_LOCAL_REGISTRY =
  "0x1127d640c6cab8a620b0a99f4823d04a19df04b6231bd6560823cb0bcbd9f0f1";

function scopeHash(value: string): Fr {
  if (value.length === 0) return Fr.ZERO;
  const digest = createHash("sha256").update(value).digest().subarray(0, 31);
  return Fr.fromHexString(`0x${digest.toString("hex")}`);
}

const LOCAL_NETWORK_REGISTRY_SALT = scopeHash("ZKPASSPORT::AZTEC::LOCAL_NETWORK_REGISTRY");
// `outer_count_5_age.json` from zkpassport-packages v0.2.0-beta.8 is proved for domain="example.com", scope=0.
const FIXTURE_DOMAIN = scopeHash("example.com");
const FIXTURE_SCOPE = 0n;

// Real client-IVC proving of recursive UltraHonk takes minutes; never time out prematurely.
const WAIT = { timeout: 3600, interval: 1 } as const;

type Fixture = {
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
};

const FIXTURE: Fixture = JSON.parse(
  readFileSync(resolve(CONTRACT_ROOT, "fixture.json"), "utf8"),
);

const t0 = Date.now();
const log = (msg: string) =>
  console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s] ${msg}`);

function describeError(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return msg.replace(/\s+/g, " ").slice(0, 400);
}

async function timed<T>(label: string, fn: () => Promise<T>): Promise<[T, number]> {
  const start = Date.now();
  const out = await fn();
  const secs = (Date.now() - start) / 1000;
  log(`${label} took ${secs.toFixed(1)}s`);
  return [out, secs];
}

async function stopChild(proc: ChildProcess | null): Promise<void> {
  if (!proc || proc.exitCode !== null || !proc.pid) return;
  log(`stopping local network (pid=${proc.pid})...`);
  try {
    process.kill(-proc.pid, "SIGTERM");
  } catch {
    try {
      proc.kill("SIGTERM");
    } catch {
      return;
    }
  }
  const exited = await Promise.race([
    new Promise<boolean>((res) => proc.once("exit", () => res(true))),
    new Promise<boolean>((res) => setTimeout(() => res(false), 10_000)),
  ]);
  if (!exited) {
    try {
      process.kill(-proc.pid, "SIGKILL");
    } catch {
      try {
        proc.kill("SIGKILL");
      } catch {
        // already dead
      }
    }
  }
}

async function waitForNode(url: string, timeoutMs = 180_000): Promise<void> {
  const node = createAztecNodeClient(url);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const info = await node.getNodeInfo();
      log(
        `local network ready: version=${info.nodeVersion} l1ChainId=${info.l1ChainId} rollupVersion=${info.rollupVersion}`,
      );
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw new Error(`Timed out waiting for local network at ${url} after ${timeoutMs}ms`);
}

async function l2Timestamp(node: ReturnType<typeof createAztecNodeClient>): Promise<bigint> {
  const data = await node.getBlockData("latest");
  return BigInt((data as any).header.globalVariables.timestamp);
}

function assembleProofCapsule(fixture: Fixture): Fr[] {
  if (fixture.vkeyFields.length !== VK_FIELDS) {
    throw new Error(`Expected ${VK_FIELDS} VK fields, got ${fixture.vkeyFields.length}`);
  }
  if (fixture.proof.length !== PROOF_FIELDS) {
    throw new Error(`Expected ${PROOF_FIELDS} proof fields, got ${fixture.proof.length}`);
  }
  if (fixture.publicInputs.length !== 11) {
    throw new Error(`Expected 11 public inputs for outer_count_5, got ${fixture.publicInputs.length}`);
  }
  return [
    ...fixture.vkeyFields,
    ...fixture.proof,
    ...fixture.publicInputs,
    fixture.circuitVersionPacked,
  ].map((h) => Fr.fromHexString(h));
}

async function waitForAnvil(url: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "eth_chainId", params: [], id: 1 }),
      });
      if (res.ok) {
        const json = (await res.json()) as { result?: string };
        if (json.result) {
          log(`anvil ready at ${url} (chainId=${parseInt(json.result, 16)})`);
          return;
        }
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for anvil at ${url} after ${timeoutMs}ms`);
}

async function main(): Promise<void> {
  const proverEnabled = process.env.E2E_PROVER_ENABLED !== "false";
  let anvilProc: ChildProcess | null = null;
  let localNet: ChildProcess | null = null;
  let dataRoot: string | null = null;
  let wallet: EmbeddedWallet | null = null;

  const cleanup = async () => {
    if (wallet) {
      try {
        await wallet.stop();
      } catch {
        // ignore
      }
      wallet = null;
    }
    await stopChild(localNet);
    localNet = null;
    await stopChild(anvilProc);
    anvilProc = null;
    if (dataRoot) {
      try {
        rmSync(dataRoot, { recursive: true, force: true });
      } catch {
        // ignore
      }
      dataRoot = null;
    }
  };

  const onSignal = (sig: string) => {
    log(`received ${sig}, cleaning up...`);
    void cleanup().then(() => process.exit(130));
  };
  process.once("SIGINT", () => onSignal("SIGINT"));
  process.once("SIGTERM", () => onSignal("SIGTERM"));

  try {
    if (!USE_EXTERNAL_NODE) {
      dataRoot = mkdtempSync(join(tmpdir(), "aztec-zkpassport-e2e-"));
      log(`spawning isolated fresh anvil on ${L1_RPC_URL}`);
      anvilProc = spawn(
        "anvil",
        ["--host", "127.0.0.1", "--port", String(ANVIL_PORT), "--chain-id", "31337", "--silent"],
        { detached: true, stdio: ["ignore", "ignore", "pipe"], env: process.env },
      );
      anvilProc.stderr?.on("data", (chunk) => {
        const s = chunk.toString().trim();
        if (s) log(`[anvil:err] ${s.slice(0, 240)}`);
      });
      await waitForAnvil(L1_RPC_URL);

      log(`spawning ephemeral local network on ${NODE_URL} (admin=${ADMIN_PORT}, p2p=${P2P_PORT})`);
      localNet = spawn(
        "aztec",
        [
          "start",
          "--local-network",
          "--node-debug",
          "--port",
          String(PORT),
          "--admin-port",
          String(ADMIN_PORT),
          "--p2p.p2pPort",
          String(P2P_PORT),
          "--l1-rpc-urls",
          L1_RPC_URL,
          "--data-directory",
          join(dataRoot, "node-data"),
        ],
        {
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: process.env,
        },
      );
      localNet.stderr?.on("data", (chunk) => {
        const s = chunk.toString().trim();
        if (s.includes("ERROR")) log(`[node:err] ${s.slice(0, 240)}`);
      });
      await waitForNode(TARGET_URL);
    }

    const node = createAztecNodeClient(TARGET_URL);
    const nodeDebug = createAztecNodeDebugClient(TARGET_URL);
    const info = await node.getNodeInfo();
    log(
      `target=${TARGET_URL} proverEnabled=${proverEnabled} fixture=${FIXTURE.circuit} bb=${FIXTURE.bbVersion} circuitVersion=${FIXTURE.circuitVersion}`,
    );
    if (Number(info.rollupVersion) !== FIXTURE.bindChainId) {
      log(
        `WARNING: node rollupVersion=${info.rollupVersion} != fixture.bindChainId=${FIXTURE.bindChainId}`,
      );
    }

    wallet = await EmbeddedWallet.create(TARGET_URL, {
      ephemeral: true,
      pxe: { proverEnabled },
    });

    // Local network pre-deployed SchnorrAccountContracts: [0]=admin, [1]=operator, [2]=alice.
    const [admin, operator, alice] = await registerInitialLocalNetworkAccountsInWallet(wallet);
    log(`accounts admin=${admin} operator=${operator} alice=${alice}`);
    if (!Fr.fromHexString(FIXTURE.bindAddress).equals(alice.toField())) {
      throw new Error(
        `Fixture bindAddress (${FIXTURE.bindAddress}) does not match Schnorr account alice (${alice})`,
      );
    }

    // Load compiled contract artifacts.
    const registryArtifact = loadContractArtifact(
      JSON.parse(
        readFileSync(
          resolve(
            CONTRACT_ROOT,
            "registry_target/zkpassport_registry_contract-ZKPassportRegistry.json",
          ),
          "utf8",
        ),
      ) as NoirCompiledContract,
    );
    const credentialsArtifact = loadContractArtifact(
      JSON.parse(
        readFileSync(
          resolve(
            CONTRACT_ROOT,
            "target/zkpassport_credentials_contract-ZKPassportCredentials.json",
          ),
          "utf8",
        ),
      ) as NoirCompiledContract,
    );

    // 1. Deploy ZKPassportRegistry + ZKPassportCredentials.
    const [{ contract: registry }] = await timed("deploy ZKPassportRegistry", () =>
      Contract.deploy(
        wallet!,
        registryArtifact,
        [admin, operator, MODE_VALID_WITHIN_WINDOW, VALIDITY_WINDOW],
        undefined,
        { salt: LOCAL_NETWORK_REGISTRY_SALT, universalDeploy: true },
      ).send({ from: admin, wait: WAIT }),
    );
    log(
      `ZKPassportRegistry deployed at ${registry.address} (matches expected=${registry.address.toString().toLowerCase() === EXPECTED_LOCAL_REGISTRY})`,
    );

    const [{ contract: credentials }] = await timed("deploy ZKPassportCredentials", () =>
      Contract.deploy(wallet!, credentialsArtifact, [FIXTURE_DOMAIN, FIXTURE_SCOPE]).send({
        from: admin,
        wait: WAIT,
      }),
    );
    log(`ZKPassportCredentials deployed at ${credentials.address}`);

    // 2. Seed registry roots (operator) and accepted VK + version (admin).
    const circuitVersion = Fr.fromHexString(FIXTURE.circuitVersionPacked);
    const validFrom = BigInt(FIXTURE.nowTimestamp) - 100n;
    await timed("seed certificate root", () =>
      registry.methods
        .update_root(
          REGISTRY_CERTIFICATE,
          Fr.fromHexString(FIXTURE.certificateRegistryRoot),
          0n,
          validFrom,
        )
        .send({ from: operator, wait: WAIT }),
    );
    await timed("seed circuit root", () =>
      registry.methods
        .update_root(
          REGISTRY_CIRCUIT,
          Fr.fromHexString(FIXTURE.circuitRegistryRoot),
          0n,
          validFrom,
        )
        .send({ from: operator, wait: WAIT }),
    );
    await timed("add accepted VK", () =>
      registry.methods
        .add_accepted_vk(circuitVersion, Fr.fromHexString(FIXTURE.vkeyHashBB))
        .send({ from: admin, wait: WAIT }),
    );
    await timed("enable circuit version", () =>
      registry.methods.set_version_status(circuitVersion, true).send({ from: admin, wait: WAIT }),
    );

    // 3. Warp past 24h DelayedPublicMutable delay and into fixture's freshness window.
    const before = await l2Timestamp(node);
    const target = BigInt(FIXTURE.nowTimestamp) + DELAY + 120n;
    const bump = target > before ? target - before : DELAY + 120n;
    await timed("warp L2 time", () => nodeDebug.warpL2TimeAtLeastBy(Number(bump)));
    const after = await l2Timestamp(node);
    log(`L2 timestamp warped: ${before} -> ${after} (+${after - before}s)`);

    const vkAcceptedRaw = await registry.methods
      .is_vk_accepted(circuitVersion, Fr.fromHexString(FIXTURE.vkeyHashBB))
      .simulate({ from: admin });
    const vkAccepted = (vkAcceptedRaw as any).result ?? vkAcceptedRaw;
    log(`is_vk_accepted after warp: ${vkAccepted}`);
    if (!vkAccepted) {
      throw new Error("VK not accepted after warp — DelayedPublicMutable did not activate");
    }

    // 4. Assemble proof capsule (slot 1, scoped to alice).
    const blob = assembleProofCapsule(FIXTURE);
    log(`assembled proof capsule: ${blob.length} fields`);
    const makeCapsule = (fields: Fr[]) =>
      new Capsule(credentials.address, PROOF_CAPSULE_SLOT, fields, alice as AztecAddress);

    // 5a. Negative test: 1-bit tampered proof field MUST fail.
    const tamperedProof = [...blob];
    const proofIdx = VK_FIELDS + 229;
    tamperedProof[proofIdx] = new Fr(tamperedProof[proofIdx].toBigInt() ^ 1n);
    let tamperedProofRejected = false;
    try {
      await credentials.methods
        .claim_age_18(registry.address, alice)
        .send({ from: alice, capsules: [makeCapsule(tamperedProof)], wait: WAIT });
      console.log("TAMPERED PROOF REJECTED: false (CRITICAL FAILURE)");
    } catch (e) {
      tamperedProofRejected = true;
      log(`tampered proof rejected as expected: ${describeError(e)}`);
      console.log("TAMPERED PROOF REJECTED: true");
    }
    if (!tamperedProofRejected) {
      throw new Error("CRITICAL: tampered proof was ACCEPTED!");
    }

    // 5b. Negative test: 1-bit tampered public input MUST fail.
    const tamperedPi = [...blob];
    const piIdx = VK_FIELDS + PROOF_FIELDS + 5;
    tamperedPi[piIdx] = new Fr(tamperedPi[piIdx].toBigInt() ^ 1n);
    let tamperedPiRejected = false;
    try {
      await credentials.methods
        .claim_age_18(registry.address, alice)
        .send({ from: alice, capsules: [makeCapsule(tamperedPi)], wait: WAIT });
      console.log("TAMPERED PUBLIC INPUT REJECTED: false (CRITICAL FAILURE)");
    } catch (e) {
      tamperedPiRejected = true;
      log(`tampered public input rejected as expected: ${describeError(e)}`);
      console.log("TAMPERED PUBLIC INPUT REJECTED: true");
    }
    if (!tamperedPiRejected) {
      throw new Error("CRITICAL: tampered public input was ACCEPTED!");
    }

    // 5c. Positive test: valid real outer proof capsule MUST succeed and issue CredentialNote.
    const [{ receipt }, claimSecs] = await timed("claim_age_18 (real ClientIVC proving)", () =>
      credentials.methods
        .claim_age_18(registry.address, alice)
        .send({ from: alice, capsules: [makeCapsule(blob)], wait: WAIT }),
    );
    console.log(`CLAIM MINED: ${receipt.txHash.toString()} (${claimSecs.toFixed(1)}s)`);

    const aliceCredRaw = await credentials.methods
      .has_credential(alice)
      .simulate({ from: alice });
    const aliceHasCred = Boolean((aliceCredRaw as any).result ?? aliceCredRaw);
    console.log(`ALICE HAS CREDENTIAL: ${aliceHasCred}`);
    if (!aliceHasCred) {
      throw new Error("FAILED: alice does not hold credential note after valid claim");
    }

    const adminCredRaw = await credentials.methods
      .has_credential(admin)
      .simulate({ from: admin });
    const adminHasCred = Boolean((adminCredRaw as any).result ?? adminCredRaw);
    console.log(`ADMIN HAS CREDENTIAL: ${adminHasCred}`);
    if (adminHasCred) {
      throw new Error("FAILED: admin unexpectedly holds credential note");
    }

    // 5d. Negative test: duplicate claim with the same passport MUST fail (uniqueness nullifier).
    let duplicateRejected = false;
    try {
      await credentials.methods
        .claim_age_18(registry.address, alice)
        .send({ from: alice, capsules: [makeCapsule(blob)], wait: WAIT });
      console.log("DUPLICATE CLAIM REJECTED: false (CRITICAL FAILURE)");
    } catch (e) {
      duplicateRejected = true;
      log(`duplicate claim rejected as expected: ${describeError(e)}`);
      console.log("DUPLICATE CLAIM REJECTED: true");
    }
    if (!duplicateRejected) {
      throw new Error("CRITICAL: duplicate claim was NOT rejected!");
    }

    console.log("ALL ZKPASSPORT E2E CHECKS PASSED.");
  } finally {
    await cleanup();
  }
}

main().catch((e) => {
  console.error("E2E FAILED:", e);
  process.exit(1);
});
