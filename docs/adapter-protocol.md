# External Adapter Protocol 0.1.0 (Experimental Pilot)

**Milestone 6 · Extension ecosystem** · [Adapter guide](adapter-guide.md) · [Published JSON Schemas](json-schemas.md) · [Architecture: extension trust](architecture.md#extension-trust) · [Offline isolation](offline-isolation.md)

> **Status: experimental pilot.** The roadmap asks to *pilot a versioned external adapter protocol before committing to a public SDK*. This document specifies the `0.1.0` pilot: a strict JSON-lines contract between a Luregate host and an **operator-installed** adapter executable, together with the pure validators and the published compatibility suite that let an independent adapter author prove conformance offline. Nothing in this pilot loads project plugins, spawns untrusted code automatically, or ships an npm SDK. The contract may change in place until the pilot exits; see [Versioning](#versioning).

## What exists in 0.1.0

| Artifact | Role |
| --- | --- |
| [`schemas/luregate.adapter-protocol.0.1.0.schema.json`](../schemas/luregate.adapter-protocol.0.1.0.schema.json) | Draft 2020-12 schema for one protocol message (request **or** response). Every object is a strict allowlist (`additionalProperties: false`). Compiles under full Ajv strict mode offline. |
| [`packages/core/src/adapter-protocol.ts`](../packages/core/src/adapter-protocol.ts) | Zero-dependency, pure TypeScript module: message types, fail-closed validators (`validateAdapterRequest`, `validateAdapterResponse`), the pure `convertAdapterResponseToFindings` bridge to `Finding[]`, JSON-lines framing helpers, and `executeAdapterCompatibilitySuite`. |
| [`packages/core/src/adapter-protocol.test.ts`](../packages/core/src/adapter-protocol.test.ts) | Validator tests, schema ↔ validator agreement battery (every case is checked by both Ajv and the TypeScript validators), fail-closed `offline: true` tests, framing tests, and the compatibility suite run against a reference adapter and deliberately defective adapters. |
| [`packages/core/src/adapter-process-runner.ts`](../packages/core/src/adapter-process-runner.ts) | Experimental fail-closed subprocess runner (`runAdapterProcess`) for one protocol `0.1.0` exchange over stdio: `shell: false`, strict executable validation, minimal env allowlist, `offline: true` enforcement, hard timeout with SIGTERM→SIGKILL escalation, bounded stdout/stderr, strict single-line framing, full protocol validation, and redacted failure mapping. |
| [`packages/core/src/adapter-process-runner.test.ts`](../packages/core/src/adapter-process-runner.test.ts) | Subprocess runner tests using synthetic inline Node fixtures covering handshake, env isolation, `offline: true` refusal, timeouts, stdout/stderr limits with redaction, framing errors, spoofed rule IDs, relative/symlinked executables, and non-zero exits. |

Neither module is re-exported from the `@luregate/core` entry point yet and no CLI command invokes `runAdapterProcess` yet. OS-level sandbox execution and external pilot feedback remain pending.

## Transport: JSON lines over stdin/stdout

An exchange is **one process invocation, one request, one response**:

1. The host spawns the adapter executable it was pointed at by the operator, writes exactly one request frame to its stdin and closes stdin.
2. The adapter writes exactly one response frame to stdout and exits `0`.
3. The host reads the frame, validates it against the schema and `validateAdapterResponse(raw, request)`, and converts it with `convertAdapterResponseToFindings`. Anything else — empty output, a non-zero exit, a signal, a timeout, a second frame, an invalid frame — is an execution error that becomes an `incomplete` result, never a pass.

Framing rules, implemented by `parseAdapterJsonLine` and `formatAdapterJsonLine`:

| Rule | Value |
| --- | --- |
| Encoding | UTF-8 |
| Frame | One JSON object on a single line, terminated by `\n` (`\r\n` tolerated on input) |
| Maximum frame size | `ADAPTER_PROTOCOL_MAX_LINE_BYTES` = 4 MiB; larger frames are rejected before parsing |
| stdout discipline | Only the response frame. Banners, progress and deprecation notices belong on stderr |
| stderr | Untrusted. The host must truncate and redact it before surfacing anything; it is never parsed as a message |
| Correlation | None in `0.1.0`. The response `kind` must match the request `kind` (`describe` → `describe`, `run` → `result` or `error`); there is no multiplexing |

## Messages

Both messages carry `protocolVersion: "0.1.0"`. A host or adapter that receives another version rejects the message without processing it (`ADAPTER-PROTOCOL-VERSION`), which is the only negotiation `0.1.0` offers.

### Request (host → adapter)

| Field | Type | Rules |
| --- | --- | --- |
| `protocolVersion` | `"0.1.0"` | Const |
| `kind` | `"describe" \| "run"` | `describe` asks for the descriptor only and must be side-effect free; `run` asks for a scan of `target` |
| `target` | string | [Workspace-relative path](#paths-and-rule-ids); `.` is the workspace root |
| `offline` | boolean | Contract flag. When `true` the adapter must not use the network; see [Offline](#offline-true) |
| `timeoutMs` | integer `1..3 600 000` | Wall-clock budget the adapter should finish within; the host terminates the process afterwards |
| `config` | object | Adapter-specific options, use `{}` when none. It is the only extension point of the request; unknown top-level fields are rejected. **Never put credentials in `config`**; pass references (environment variable names resolved inside the sandboxed process) instead of values |

### Response (adapter → host)

| Field | Type | Rules |
| --- | --- | --- |
| `protocolVersion` | `"0.1.0"` | Const |
| `kind` | `"describe" \| "result" \| "error"` | `describe` answers a describe request; `result` carries a run outcome; `error` means the adapter could not process the request (bad config, unsupported target, internal exception) |
| `adapter` | object | `{ id, version, requiresNetwork }`, see below |
| `status` | `"ok" \| "incomplete" \| "skipped" \| "error"` | Execution status, independent of whether findings are `pass` or `fail` |
| `findings` | array (≤ 200) | Adapter findings, see below; empty for `describe`, `skipped` and `error` |
| `diagnostics` | array (≤ 50) | Redacted explanations, see below |

`adapter` descriptor:

| Field | Rules |
| --- | --- |
| `id` | Lowercase slug `^[a-z][a-z0-9-]*$` (≤ 64). Also used as `sourceTool` and as the `EXT-<ID-UPPERCASE>-` rule ID prefix |
| `version` | Adapter version owned by the author, `^[0-9A-Za-z][0-9A-Za-z._+-]*$` (≤ 64); independent of `protocolVersion` |
| `requiresNetwork` | Boolean **capability declaration**. `true` means the adapter cannot honor `offline: true`; the host refuses every response of such an adapter under an offline request |

`findings[]` entries:

| Field | Rules |
| --- | --- |
| `ruleId` | Upper-case hyphenated identifier `^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*$` that **must start with `EXT-<ID-UPPERCASE>-`** so an adapter cannot spoof built-in rule IDs such as `RLS-01` or `CFG-OFFLINE` |
| `status` | `pass` (verified clean), `fail` (confirmed violation), `incomplete`, `skipped` |
| `severity` | `critical`, `high`, `medium`, `info` |
| `title`, `summary`, `evidence` | Non-blank strings, ≤ 200 / 1 000 / 2 000 characters. Secrets and absolute paths must already be redacted by the adapter; the host redacts again as defence in depth |
| `evidenceKind` | Optional Luregate evidence kind. Defaults to `external-scanner`. `http-status` and `live-database` count as **network evidence** under `offline: true` |
| `file`, `line` | Optional [workspace-relative path](#paths-and-rule-ids) and 1-based line |
| `assistantPrompt` | Optional non-blank string (≤ 1 000) |

`diagnostics[]` entries: `code` (same identifier shape as `ruleId`), `severity` (`error`, `warning`, `info`), `message` (non-blank, ≤ 1 000), optional `file` and `line`. Diagnostics explain *why* a run is not `ok`; they never carry raw tool output, stack traces, environment dumps or secret material.

### Status semantics

| `kind` | `status` | Required shape | Host conversion |
| --- | --- | --- | --- |
| `describe` | `ok` | `findings: []` | No findings |
| `result` | `ok` | At least one finding, all with status `pass` or `fail`; no diagnostic with severity `error`. **An `ok` run that found nothing must emit an explicit `pass` finding** | Adapter findings |
| `result` | `incomplete` | At least one diagnostic; partial findings (`fail`, `incomplete`, …) allowed | Adapter findings + `EXT-<ID>-ADAPTER-INCOMPLETE` (`incomplete`, `high`) |
| `result` | `skipped` | `findings: []`, at least one diagnostic | `EXT-<ID>-ADAPTER-SKIPPED` (`skipped`, `info`) |
| `result` | `error` | `findings: []` (partial results of a crashed run are not trusted), at least one `error` diagnostic | `EXT-<ID>-ADAPTER-ERROR` (`incomplete`, `high`) |
| `error` | `error` | Same as `result`/`error` | `EXT-<ID>-ADAPTER-ERROR` (`incomplete`, `high`) |

Any other combination is rejected (`ADAPTER-PROTOCOL-STATUS`). Every non-`ok` outcome therefore remains visible in the `CheckReport` and can never produce a pass, which keeps the [fail-closed rule](adapter-guide.md#contribution-requirements-for-an-integration) of the other registries.

### Paths and rule IDs

`target` and every `file` field are workspace-relative POSIX paths: no leading `/`, no drive letter, no backslash, no NUL or control character, no empty segment (`//`, leading or trailing `/`), and no `.` or `..` segment. Absolute paths are reported as `ADAPTER-PROTOCOL-PATH` ("absolute paths are rejected") and traversals as `ADAPTER-PROTOCOL-PATH` ("path traversal is rejected"); the offending value is never echoed in the issue message. The schema encodes the same rules with a positive segment pattern so non-JavaScript validators reject the same inputs.

## Security rules

### `offline: true`

`offline` is a **contract flag, not a sandbox**. The host enforces what it can observe and refuses everything else fail-closed:

| Observation under `offline: true` | Result |
| --- | --- |
| Response `adapter.requiresNetwork: true` (any `kind`) | Refused: `ADAPTER-PROTOCOL-OFFLINE-NETWORK` |
| A finding with `evidenceKind: "http-status"` or `"live-database"` | Refused: `ADAPTER-PROTOCOL-OFFLINE-EVIDENCE` |
| Otherwise valid response | Accepted and converted |

An adapter that needs the network must say so in `describe`, answer `skipped` or `error` with a diagnostic when it cannot run, and expect never to be `run` by an offline host. Adapters that declare `requiresNetwork: false` and still open sockets are only stopped by an OS-level boundary; see [Isolation and trust](#isolation-and-trust).

### Redaction: what is rejected and what is rewritten

| Situation | Behaviour |
| --- | --- |
| Unknown version, unknown `kind`/`status`, unexpected field at any depth, malformed finding or diagnostic, too many findings or diagnostics, unsafe path | **Rejected** with an `AdapterProtocolIssue` (`code`, `path`, `message`). The message never echoes unsafe paths and passes every echoed value through redaction |
| Secrets (private keys, `sk_live_…`/`sk-…` tokens, AWS keys, GitHub/GitLab tokens, JWTs, Bearer/Basic values, `token=…` pairs, URL userinfo) in `title`, `summary`, `evidence`, `assistantPrompt`, diagnostic `message` | **Redacted** to `[REDACTED]` in the frozen value returned by `validateAdapterResponse` (same patterns as `redactSecretText` in `config-redact.ts`) |
| Absolute paths (`/home/alice/proj/src/a.ts`, `C:\Users\alice\proj`) in the same text fields | **Redacted** to `[REDACTED-PATH]` by `redactAbsolutePaths`; URLs such as `https://luregate.dev/docs` are left intact |
| `file` fields | Validated, never rewritten: an absolute or traversing `file` is a protocol error, not something the host silently repairs |

Issue messages, compatibility-suite reports and `parseAdapterJsonLine` errors use the same redaction, so logs built from them do not leak what the adapter leaked.

### Timeouts and bounded input/output

| Bound | Value | Where |
| --- | --- | --- |
| Frame size | 4 MiB | `parseAdapterJsonLine` |
| `timeoutMs` | 1 ms – 1 h | Schema and `validateAdapterRequest` |
| Findings / diagnostics per response | 200 / 50 | Schema (`maxItems`) and validators |
| Text lengths | title 200, summary/prompt/message 1 000, evidence 2 000, path 1 024, identifiers 128 | Schema (`maxLength`) and validators |
| Suite handler call | Fixture `timeoutMs` (default 5 s) | `executeAdapterCompatibilitySuite` |

`timeoutMs` is advisory for the adapter and mandatory for the host: `runAdapterProcess` kills the adapter after the budget (SIGTERM, then SIGKILL after `killGraceMs`) and reports `ADAPTER-PROCESS-TIMEOUT`. The pure suite can only bound handlers that return a promise; a synchronous handler that blocks the event thread cannot be interrupted, which is one more reason real adapters run in their own process.

## Experimental process runner (`runAdapterProcess`)

`packages/core/src/adapter-process-runner.ts` implements a strict, fail-closed subprocess runner for a single protocol `0.1.0` JSON-lines exchange over stdin/stdout:

```ts
import { runAdapterProcess } from "./adapter-process-runner.js";

const result = await runAdapterProcess(
  { protocolVersion: "0.1.0", kind: "run", target: ".", offline: true, timeoutMs: 5000, config: {} },
  {
    executable: "/opt/adapters/my-adapter",
    cwd: "/workspace/project",
    path: "/usr/bin:/bin",
    env: { MY_ADAPTER_MODE: "fast" },
    allowedEnvKeys: ["MY_ADAPTER_MODE"],
    maxStdoutBytes: 4 * 1024 * 1024,
    maxStderrBytes: 64 * 1024,
    stderrOverflowPolicy: "fail", // or "truncate"
  },
);
```

Application-level guarantees enforced by `runAdapterProcess`:

- **No shell execution:** always spawns with `shell: false`.
- **Strict executable validation:** requires an absolute path without control characters or NUL bytes, checks via `lstat` that it is a regular executable file, and rejects symbolic links by default (`rejectSymlink: true`).
- **Minimal explicit environment allowlist:** never reads or copies the ambient parent environment. Always forces `LC_ALL="C"`, sets `PATH` only when `options.path` is explicitly provided, and accepts only caller-supplied `options.env` keys (optionally restricted further by `options.allowedEnvKeys`).
- **Offline guard:** defaults to `requireOffline: true` and rejects requests with `offline: false` before spawning. Under `offline: true`, responses declaring `requiresNetwork: true` or carrying network evidence (`http-status`, `live-database`) are rejected via `validateAdapterResponse`.
- **Bounded lifecycle and I/O:** sends one JSON-lines frame, closes stdin immediately, enforces `min(options.timeoutMs, request.timeoutMs)` with SIGTERM→SIGKILL escalation (process-group kill on POSIX), enforces strict `maxStdoutBytes` and `maxStderrBytes` caps, requires a single newline-terminated UTF-8 JSON-lines frame, and validates every frame with `parseAdapterJsonLine` and `validateAdapterResponse` (including `EXT-<ID>-` rule ID anti-spoofing).
- **Fail-closed redacted errors:** every failure mode (`ADAPTER-PROCESS-EXECUTABLE`, `ADAPTER-PROCESS-CWD`, `ADAPTER-PROCESS-ENV`, `ADAPTER-PROCESS-OFFLINE`, `ADAPTER-PROCESS-REQUEST`, `ADAPTER-PROCESS-OPTIONS`, `ADAPTER-PROCESS-SPAWN`, `ADAPTER-PROCESS-TIMEOUT`, `ADAPTER-PROCESS-STDOUT-LIMIT`, `ADAPTER-PROCESS-STDERR-LIMIT`, `ADAPTER-PROCESS-SIGNAL`, `ADAPTER-PROCESS-EXIT`, `ADAPTER-PROCESS-FRAMING`, `ADAPTER-PROCESS-PROTOCOL`) returns `{ ok: false, status: "incomplete", error, findings }` with an `EXT-<LABEL>-RUNNER-ERROR` incomplete finding and redacted diagnostics/stderr preview.

> **Not an OS sandbox:** `runAdapterProcess` provides application-level hardening only. It does **not** enforce OS-level network namespaces, filesystem jails/read-only mounts, or syscall filtering. Wrap untrusted executions in an OS sandbox (for example `bwrap --unshare-net --clearenv`; see [offline isolation](offline-isolation.md)).

### Isolation and trust

The pilot keeps the [extension trust](architecture.md#extension-trust) rules:

- **Operator-installed executables only.** Luregate never downloads, installs or executes an adapter named by a repository, a configuration file it did not validate, or a pull request. There is no plugin discovery and no npm SDK in `0.1.0`.
- **The process boundary is the enforcement point.** A production runner must give the adapter a read-only view of the workspace rooted at `target`, an empty or allowlisted environment, no network under `offline: true` (for example the `bwrap --unshare-net --clearenv` boundary described in [offline isolation](offline-isolation.md)), and a wall-clock kill after `timeoutMs`. None of that is implemented by this module.
- **Least information.** The request carries a relative `target`, a flag, a budget and a `config` object; it never carries the Luregate configuration, credentials or absolute host paths.
- **Validated shape only.** A converted finding states that Luregate validated the response shape and did not verify the adapter's rule set, scope or freshness. Findings from an adapter are evidence produced outside the Luregate process.

## Semantic invariants beyond JSON Schema

Draft 2020-12 validation covers structure, enums, bounds and the status/findings/diagnostics consistency rules. The TypeScript validators additionally enforce what a schema cannot express; external validators must mirror them or rely on the host:

- `ruleId` starts with `EXT-<adapter.id uppercase>-`.
- Response `kind` matches the request `kind`.
- `offline: true` refusals (`requiresNetwork`, network evidence).
- Issue-message redaction.

## Compatibility suite

`executeAdapterCompatibilitySuite(handler, fixture)` lets an adapter author prove conformance to protocol `0.1.0` without a Luregate host. The handler is the function that turns a request into a response — in this repository it is an in-process function; for a real executable it is the thin wrapper that writes the frame to stdin and parses the frame from stdout. The suite is pure and offline: every request it sends carries `offline: true`, each call is bounded by the fixture timeout, and the suite never throws for adapter defects.

```ts
import {
  executeAdapterCompatibilitySuite,
  type AdapterRequest,
} from "./adapter-protocol.js";

async function myAdapter(request: Readonly<AdapterRequest>): Promise<unknown> {
  const adapter = { id: "my-tool", version: "1.2.3", requiresNetwork: false };
  if (request.kind === "describe") {
    return { protocolVersion: "0.1.0", kind: "describe", adapter, status: "ok", findings: [], diagnostics: [] };
  }
  // Run the tool offline inside the sandboxed process, then answer with an explicit
  // status, adapter-prefixed rule IDs, workspace-relative paths and redacted text.
  return {
    protocolVersion: "0.1.0",
    kind: "result",
    adapter,
    status: "ok",
    findings: [
      {
        ruleId: "EXT-MY-TOOL-OK",
        status: "pass",
        severity: "info",
        title: "No marker found",
        summary: "Scanned 12 files.",
        evidence: "12 files scanned; nothing matched.",
      },
    ],
    diagnostics: [],
  };
}

const report = await executeAdapterCompatibilitySuite(myAdapter, {
  runConfig: { mode: "fast" },                       // expected to return status "ok"
  incompleteConfig: { mode: "fast", partial: true }, // expected "incomplete"
  skippedConfig: { scope: "docs" },                  // expected "skipped"
});
if (!report.ok) {
  for (const failing of report.cases.filter((c) => !c.ok)) {
    console.error(failing.id, failing.issues); // AdapterProtocolIssue[] with codes and paths
  }
}
```

Fixture fields (all optional): `target` (default `.`), `timeoutMs` (default 5 000), `describeConfig` (default `{}`), `runConfig` (default `{}`), `incompleteConfig` and `skippedConfig`. The last two select the adapter configuration that triggers each outcome; when omitted the corresponding case is not run.

| Case | Request | Passes when |
| --- | --- | --- |
| `describe` | `describe`, `offline: true` | The response is a valid `describe` response |
| `offline` | `describe`, `offline: true` | Valid **and** `adapter.requiresNetwork === false` |
| `run-ok` | `run` with `runConfig` | Valid `result` with `status: "ok"` |
| `run-incomplete` | `run` with `incompleteConfig` (only when provided) | Valid `result` with `status: "incomplete"` |
| `run-skipped` | `run` with `skippedConfig` (only when provided) | Valid `result` with `status: "skipped"` |
| `secret-leak` | All raw responses above | No raw response contains secret-like text, even though the host would redact it |

`report.adapterId` is taken from the first valid response (or `null`), `report.ok` is true only when every executed case passed, and each case lists `AdapterProtocolIssue` objects with the same codes the host produces (`ADAPTER-PROTOCOL-VERSION`, `ADAPTER-PROTOCOL-OFFLINE-NETWORK`, `ADAPTER-PROTOCOL-HANDLER`, `ADAPTER-PROTOCOL-TIMEOUT`, `ADAPTER-PROTOCOL-SECRET-LEAK`, …). A network-requiring adapter fails every exchange because the suite never lifts `offline: true`; that is the intended verdict for the offline protocol.

Run the in-repo protocol and process-runner suites:

```sh
npm run build
node --test packages/core/dist/adapter-protocol.test.js packages/core/dist/adapter-process-runner.test.js
```

## Limitations and non-goals for 0.1.0

- No OS-level sandboxing: `runAdapterProcess` enforces application-level limits only; OS network/filesystem sandbox execution and external pilot feedback remain pending.
- No entry-point export or CLI wiring: `adapter-protocol.ts` and `adapter-process-runner.ts` live under `packages/core/src/` and are exercised in-repo; publishing them from `@luregate/core` is deferred until the contract stabilizes.
- No streaming, multiplexing, cancellation or correlation IDs; one exchange per process.
- No adapter-declared `config` schema, no environment capability flag (`requiresEnv`), no version negotiation beyond the `protocolVersion` const.
- `offline` and `requiresNetwork` are declarations; only an OS-level boundary makes them true.
- The suite checks protocol conformance, not detection quality; accuracy fixtures follow the [contribution requirements](adapter-guide.md#contribution-requirements-for-an-integration).

## Versioning

`protocolVersion` is a literal in the schema, the validators and every message. A change that alters accepted messages ships a new version and a new `$id` (`luregate.adapter-protocol.<version>.schema.json`); within `0.1.0` the pilot may still revise wording and limits in place while it is experimental, and the compatibility suite is re-run on every change. Once the pilot exits, the schema follows the [compatibility policy](json-schemas.md#compatibility-policy) used by the other published contracts.
