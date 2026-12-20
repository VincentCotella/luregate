import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  createDecoyServer,
  DecoyEngine,
  DecoyScaleConfigError,
  MemoryDecoyStateStore,
  parseDecoyReplicasFromEnv,
  type DecoyStateStore,
  type DedupClaimResult,
  type DedupEntry,
  type StoredJourney,
} from "./index.js";

const DECOY_BIN_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));

class SharedMemoryStore implements DecoyStateStore {
  public readonly shared = true;
  private readonly inner = new MemoryDecoyStateStore();

  public setJourney(journey: StoredJourney): void {
    this.inner.setJourney(journey);
  }
  public getJourney(tokenHash: string): StoredJourney | undefined {
    return this.inner.getJourney(tokenHash);
  }
  public pruneJourneys(nowMs: number, retentionMaxDays: number): number {
    return this.inner.pruneJourneys(nowMs, retentionMaxDays);
  }
  public evictOldestJourneys(maxJourneys: number): number {
    return this.inner.evictOldestJourneys(maxJourneys);
  }
  public claimDedupIfAbsent(key: string, entry: DedupEntry, nowMs: number): DedupClaimResult {
    return this.inner.claimDedupIfAbsent(key, entry, nowMs);
  }
  public pruneDedup(nowMs: number): number {
    return this.inner.pruneDedup(nowMs);
  }
  public checkAndIncrementRateLimit(keyHash: string, nowMs: number, maxPerMinute: number): boolean {
    return this.inner.checkAndIncrementRateLimit(keyHash, nowMs, maxPerMinute);
  }
  public incrementScenarioProbe(scenarioId: string): number {
    return this.inner.incrementScenarioProbe(scenarioId);
  }
}

class UndeclaredStore implements DecoyStateStore {
  public setJourney(): void {}
  public getJourney(): StoredJourney | undefined {
    return undefined;
  }
  public pruneJourneys(): number {
    return 0;
  }
  public evictOldestJourneys(): number {
    return 0;
  }
  public claimDedupIfAbsent(): DedupClaimResult {
    return { claimed: true };
  }
  public pruneDedup(): number {
    return 0;
  }
  public checkAndIncrementRateLimit(): boolean {
    return true;
  }
  public incrementScenarioProbe(): number {
    return 1;
  }
}

function makeMalformedRegistryFile(): { dir: string; file: string } {
  const dir = mkdtempSync(join(tmpdir(), "luregate-scale-"));
  const file = join(dir, "bad-canary.json");
  writeFileSync(file, "{ not valid json", "utf8");
  return { dir, file };
}

function runDecoyCli(
  envOverrides: Record<string, string | undefined>,
  options: { stopOnListening?: boolean; timeoutMs?: number } = {},
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.LUREGATE_DECOY_REPLICAS;
  for (const [key, value] of Object.entries(envOverrides)) {
    if (value === undefined) {
      delete env[key];
    } else {
      env[key] = value;
    }
  }

  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [DECOY_BIN_PATH], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let stoppedForListen = false;

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`decoy CLI timed out after ${timeoutMs}ms\nstdout=${stdout}\nstderr=${stderr}`));
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      if (options.stopOnListening && !stoppedForListen && stdout.includes("LUREGATE decoy ·")) {
        stoppedForListen = true;
        child.kill("SIGTERM");
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

test("DecoyEngine defaults to replicas=1 with memory store and validates before reading canary registry", () => {
  const bare = new DecoyEngine();
  assert.equal(bare.getConfigSummary().replicas, 1);

  const explicitOne = new DecoyEngine({ replicas: 1 });
  assert.equal(explicitOne.getConfigSummary().replicas, 1);

  const { dir, file } = makeMalformedRegistryFile();
  try {
    assert.throws(
      () => new DecoyEngine({ replicas: 2, canaryHashRegistryFile: file }),
      (err: unknown) =>
        err instanceof DecoyScaleConfigError &&
        /replicas=2/.test(err.message) &&
        /default MemoryDecoyStateStore/.test(err.message),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("DecoyEngine rejects invalid replicas and unshared stores, accepts explicit shared store", () => {
  const shared = new SharedMemoryStore();

  for (const invalid of [
    0,
    -1,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.MAX_SAFE_INTEGER + 1,
    null as unknown as number,
    "2" as unknown as number,
  ]) {
    assert.throws(
      () => new DecoyEngine({ replicas: invalid }, { store: shared }),
      (err: unknown) => err instanceof DecoyScaleConfigError && /integer >= 1/.test(err.message),
      `expected replicas=${String(invalid)} to fail even with a shared store`,
    );
  }

  assert.throws(
    () => new DecoyEngine({ replicas: 2 }, { store: new MemoryDecoyStateStore() }),
    (err: unknown) => err instanceof DecoyScaleConfigError && /MemoryDecoyStateStore/.test(err.message),
  );
  assert.throws(
    () => new DecoyEngine({ replicas: 2 }, { store: new UndeclaredStore() }),
    (err: unknown) => err instanceof DecoyScaleConfigError && /UndeclaredStore/.test(err.message),
  );

  const scaled = new DecoyEngine({ replicas: 3 }, { store: shared });
  assert.equal(scaled.getConfigSummary().replicas, 3);
  assert.doesNotThrow(() => scaled.validateScaleConfig());
  assert.doesNotThrow(() => scaled.validateScaleConfig(4));
  assert.throws(() => scaled.validateScaleConfig(0), DecoyScaleConfigError);
});

test("createDecoyServer validates scale config before mounting scenarios or listening", async () => {
  const memoryEngine = new DecoyEngine({ activePacks: ["web-api"] });
  assert.equal(memoryEngine.getActiveScenarios().length, 0);

  assert.throws(
    () => createDecoyServer(memoryEngine, { replicas: 2 }),
    (err: unknown) => err instanceof DecoyScaleConfigError && /replicas=2/.test(err.message),
  );
  // Scenario mounting must not have run when scale validation fails.
  assert.equal(memoryEngine.getActiveScenarios().length, 0);

  const shared = new SharedMemoryStore();
  const sharedEngine = new DecoyEngine({ replicas: 3 }, { store: shared });
  for (const invalid of [0, -2, 2.5, null as unknown as number, "2" as unknown as number]) {
    assert.throws(
      () => createDecoyServer(sharedEngine, { replicas: invalid }),
      DecoyScaleConfigError,
      `expected createDecoyServer replicas=${String(invalid)} to fail`,
    );
  }

  // Compatible with an explicit shared injected store (both engine-level and server-level options).
  const server = createDecoyServer(sharedEngine, { replicas: 3 });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  try {
    const addr = server.address() as AddressInfo;
    const res = await fetch(`http://127.0.0.1:${addr.port}/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { service: string };
    assert.equal(body.service, "luregate-decoy");
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }

  // Engine defaulting to 1 with an explicit shared store also accepts server replicas > 1.
  const defaultSharedEngine = new DecoyEngine({}, { store: shared });
  const serverFromDefault = createDecoyServer(defaultSharedEngine, { replicas: 2 });
  assert.ok(serverFromDefault);
});

test("parseDecoyReplicasFromEnv strictly validates LUREGATE_DECOY_REPLICAS", () => {
  assert.equal(parseDecoyReplicasFromEnv(undefined), 1);
  assert.equal(parseDecoyReplicasFromEnv("1"), 1);
  assert.equal(parseDecoyReplicasFromEnv(" 1 "), 1);
  assert.equal(parseDecoyReplicasFromEnv("3"), 3);

  for (const invalid of [
    "",
    "   ",
    "0",
    "01",
    "-1",
    "+1",
    "1.5",
    "2.0",
    "1e2",
    "0x2",
    "2abc",
    "NaN",
    "Infinity",
    "99999999999999999999",
  ]) {
    assert.throws(
      () => parseDecoyReplicasFromEnv(invalid),
      (err: unknown) =>
        err instanceof DecoyScaleConfigError && /LUREGATE_DECOY_REPLICAS/.test(err.message),
      `expected LUREGATE_DECOY_REPLICAS=${JSON.stringify(invalid)} to be rejected`,
    );
  }
});

test("decoy CLI rejects invalid LUREGATE_DECOY_REPLICAS and >1 before binding a port", async () => {
  const { dir, file } = makeMalformedRegistryFile();
  try {
    for (const invalid of ["", "   ", "0", "01", "-2", "1.5", "2abc", "1e1", "+2", "private-sentinel"]) {
      const res = await runDecoyCli({
        PORT: "0",
        HOST: "127.0.0.1",
        LUREGATE_DECOY_REPLICAS: invalid,
        LUREGATE_CANARY_REGISTRY_FILE: file,
      });
      assert.equal(res.code, 1, `expected exit code 1 for ${JSON.stringify(invalid)}`);
      assert.equal(res.stdout, "", `expected no stdout/listen banner for ${JSON.stringify(invalid)}`);
      assert.match(res.stderr, /LUREGATE_DECOY_REPLICAS/);
      assert.doesNotMatch(res.stderr, /private-sentinel/);
    }

    const scaleOut = await runDecoyCli({
      PORT: "0",
      HOST: "127.0.0.1",
      LUREGATE_DECOY_REPLICAS: "2",
      LUREGATE_CANARY_REGISTRY_FILE: file,
    });
    assert.equal(scaleOut.code, 1);
    assert.equal(scaleOut.stdout, "");
    assert.match(scaleOut.stderr, /replicas=2/);
    assert.match(scaleOut.stderr, /shared === true/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("decoy CLI starts with default replicas=1 and explicit LUREGATE_DECOY_REPLICAS=1", async () => {
  const defaultRun = await runDecoyCli(
    { PORT: "0", HOST: "127.0.0.1" },
    { stopOnListening: true },
  );
  assert.match(defaultRun.stdout, /LUREGATE decoy · http:\/\/127\.0\.0\.1:0 .*replicas=1/);
  assert.equal(defaultRun.stderr, "");

  const explicitRun = await runDecoyCli(
    { PORT: "0", HOST: "127.0.0.1", LUREGATE_DECOY_REPLICAS: "1" },
    { stopOnListening: true },
  );
  assert.match(explicitRun.stdout, /LUREGATE decoy · http:\/\/127\.0\.0\.1:0 .*replicas=1/);
  assert.equal(explicitRun.stderr, "");
});
