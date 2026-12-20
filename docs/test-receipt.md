# Offline Test Notification Receipt Verification

**Milestone 5 · Verify each release** · [Roadmap](../ROADMAP.md) · [Release Verification](release-verification.md) · [Decoy Observability](decoy-observability.md)

`scripts/verify-test-receipt.mjs` is a small, zero-dependency offline verifier that compares a successful `POST /decoy/self-test` JSON response against a **separate** generic JSON webhook payload captured on the test notification destination.

Creating an alert event inside Decoy does not prove that the test notification reached its destination. This script checks that both files exist as distinct JSON artifacts, belong strictly to the `test` (`self_test`) channel, correlate on `journeyId`, `releaseVersion`, `environment`, and `scenario`, and satisfy freshness and timestamp ordering checks.

## Usage

```bash
node scripts/verify-test-receipt.mjs \
  --self-test self-test-response.json \
  --receipt test-webhook-payload.json \
  --expect-version 1.4.2 \
  --expect-environment staging \
  --expect-scenario archived-export \
  --max-age-seconds 300
```

### Options

| Flag | Required | Default | Description |
| --- | --- | --- | --- |
| `--self-test <file>` | Yes | — | Regular JSON file (max 64 KiB) containing the `POST /decoy/self-test` response body. |
| `--receipt <file>` | Yes | — | Regular JSON file (max 64 KiB) containing the generic JSON webhook payload received on the test destination (or a `{ receivedAt, payload }` envelope). |
| `--expect-version <version>` | No | — | Require `releaseVersion` in both inputs to equal this exact value. |
| `--expect-environment <env>` | No | — | Require `environment` in both inputs to equal this exact value. |
| `--expect-scenario <id>` | No | `archived-export` | Require `receipt.scenario` to equal this exact value (`POST /decoy/self-test` exercises `archived-export`). |
| `--max-age-seconds <n>` | No | `300` | Maximum allowed age (`1..86400`) for delivery, timeline, and envelope timestamps. |
| `--max-skew-seconds <n>` | No | `0` | Maximum allowed future clock skew (`0..300`) relative to `--now` and between sender/receiver timestamps. |
| `--max-delivery-delay-seconds <n>` | No | `60` | Maximum allowed delay (`1..86400`, capped at `--max-age-seconds`) between event creation and delivery/receipt. |
| `--now <rfc3339>` | No | Current UTC time | Explicit RFC 3339 evaluation time with timezone designator for deterministic offline checks. |
| `--help` | No | — | Print usage text and exit `0`. |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Verification passed (`"verified": true`, `"verdict": "verified"`). |
| `1` | Verification failed (missing, stale, inconsistent, operational, or status-only evidence). |
| `2` | CLI usage error or unreadable, non-regular, oversized, or invalid JSON input file. |

Output is structured JSON on `stdout` (for exit `0` and `1`) or `stderr` (for exit `2`). The verifier never prints file paths, raw file contents, `note` text, `actionChecklist` items, webhook URLs, or secrets.

## Accepted Input Formats

### 1. `POST /decoy/self-test` Response (`--self-test`)

Produced by `@luregate/decoy` (`packages/decoy/src/server.ts`):

- `ok: true`
- `testChannelAlertEmitted: true`
- `releaseVersion`, `environment`, `journeyId` (safe non-empty identifiers; `EX-` exercise IDs are rejected)
- `operationalAlertsEmitted` (non-negative integer; cumulative server counter)
- `activeScenarioCount` (non-negative integer)
- `delivery`:
  - `target: "test"` (`"operational"` is rejected)
  - `attempted: true`, `delivered: true`
  - `attempts >= 1`
  - `statusCode` integer in `200..299`
  - `timestamp` valid RFC 3339 date-time with timezone designator

### 2. Generic Test Webhook Receipt (`--receipt`)

Two shapes are accepted:

1. **Raw generic JSON payload** (`DecoyAlertPayload` `0.1.0`, matching [`schemas/luregate.decoy-alert.0.1.0.schema.json`](../schemas/luregate.decoy-alert.0.1.0.schema.json)):
   - `schemaVersion: "0.1.0"`
   - `environment`, `scenario`, `releaseVersion`, `journeyId`
   - `status: "self_test"` (`"to_qualify"` and `"exercise"` are rejected)
   - `timeline`: non-empty array with monotonically non-decreasing RFC 3339 timestamps including a `receipt_presented` stage
   - `note`: non-empty string (validated, never echoed)
   - `actionChecklist`: array of non-empty strings (validated, never echoed)
   - Optional fields (`pack`, `engine`, `actorHint`, `intentSignal`, `artifactId`) are validated if present.
2. **Timestamped receiver envelope** containing strictly `{ "receivedAt": "<rfc3339>", "payload": <DecoyAlertPayload> }`.

### Explicitly Rejected Inputs

- **Plain HTTP 2xx acknowledgements** (for example `{ "ok": true }`, `{ "status": 200 }`, `{ "statusCode": 200 }`, `{ "delivered": true }`, `200`, `"OK"`, or empty bodies).
- **Reused self-test response** passed as `--receipt`.
- **Slack or Discord formatted webhook payloads** (`text`/`blocks` or `content`/`embeds`), because those formats drop structured `DecoyAlertPayload` fields such as `schemaVersion`.
- **Operational or drill alerts** (`delivery.target: "operational"`, `status: "to_qualify"`, `status: "exercise"`, or any `journeyId` starting with `EX-`).
- **Stale, future, or out-of-order timestamps**, calendar-invalid dates (such as `2026-02-30`), and timestamps missing a timezone designator.

## Output Example

```json
{
  "ok": true,
  "verified": true,
  "verdict": "verified",
  "checks": {
    "selfTestValid": true,
    "receiptValid": true,
    "testChannelOnly": true,
    "journeyMatched": true,
    "versionMatched": true,
    "environmentMatched": true,
    "scenarioMatched": true,
    "fresh": true,
    "causallyOrdered": true
  },
  "errors": [],
  "limits": [
    "Does not prove human receipt or alert triage.",
    "Does not prove operational channel routing or delivery.",
    "The verifier relies on separately trusted input files.",
    "Legacy short journey IDs may collide within the freshness window."
  ],
  "summary": {
    "channel": "test",
    "status": "self_test",
    "receiptFormat": "generic-json-envelope",
    "environment": "staging",
    "releaseVersion": "1.4.2",
    "scenario": "archived-export",
    "journeyId": "7f2ab14cad19c0a3fe7b4d9eb351602e",
    "eventTimestamp": "2026-12-20T20:00:00.080Z",
    "deliveryTimestamp": "2026-12-20T20:00:00.120Z",
    "receiptTimestamp": "2026-12-20T20:00:00.095Z",
    "deliveryAgeMs": 80,
    "receiptAgeMs": 105,
    "maxAgeMs": 300000,
    "evaluatedAt": "2026-12-20T20:00:00.200Z"
  }
}
```

## Verification Checks

1. **Strict correlation**: `journeyId`, `releaseVersion`, and `environment` must match exactly between both files (and against `--expect-version` / `--expect-environment` when supplied). `receipt.scenario` must match `--expect-scenario` (default `archived-export`).
2. **Test-channel isolation**: `selfTest.delivery.target` must be `"test"`, `receipt.status` must be `"self_test"`, and neither `journeyId` may carry the `EX-` exercise prefix.
3. **Freshness**: `selfTest.delivery.timestamp`, every `receipt.timeline[*].timestamp`, and `receipt.receivedAt` (when using an envelope) must fall within `[evaluatedAt - maxAgeSeconds, evaluatedAt + maxSkewSeconds]`.
4. **Monotonicity and causality**: `timeline` timestamps must be non-decreasing. Within `--max-skew-seconds`, `receivedAt` cannot precede the latest timeline event, and `delivery.timestamp` cannot precede either the latest timeline event or `receivedAt`.
5. **Bounded delivery delay**: The gap between the latest timeline event and `delivery.timestamp` (and `receivedAt` when present) cannot exceed `min(--max-delivery-delay-seconds, --max-age-seconds)`.
6. **Output hygiene**: Identifiers must match a strict safe pattern (`[A-Za-z0-9][A-Za-z0-9._:+-]*`, max 128 characters, no `..`, no common token prefixes). Diagnostics never echo file paths or untrusted input values.

## Trust Boundary and Non-Claims

> [!IMPORTANT]
> This verifier provides an **offline correlation check only**. It is **not** a cryptographic attestation, **not** proof of human receipt, and **not** proof that the operational alert channel works.

- **No human receipt claim**: Confirming that a generic HTTP webhook receiver captured a JSON payload shows only that an automated endpoint accepted and persisted the request. It does not prove that a human operator saw, read, triaged, or acted on an alert.
- **No operational channel proof**: `POST /decoy/self-test` routes exclusively to `testWebhookUrl` with `status: "self_test"`. A passing check here never verifies `operationalWebhookUrl`, `to_qualify` alerts, `exercise` drills, on-call routing, escalation policies, or paging rules. In the Release Evidence Manifest (`schemas/luregate.release-evidence.0.1.0.schema.json`), operational verification still requires `notificationChannelType: "operational"`.
- **No cryptographic authentication**: Neither JSON file is signed or anchored in a transparency log. Any actor able to write or modify both files can construct a matching pair. Treat these files as trustworthy only when collected through separately controlled CI and receiver systems.
- Decoy generates a random 128-bit `journeyId` for the archived-export test channel. Older deployments used only three hexadecimal characters. Avoid correlating those older records across concurrent runs because the identifiers can collide.
- Only a timestamped receiver envelope supplies `receiptTimestamp` and `receiptAgeMs`. Both fields are `null` for a raw webhook payload. The last event time appears separately as `eventTimestamp`.
- **Clock trust**: Freshness and causality depend on the sender clock, the receiver clock (when using an envelope), and the verifier's `--now` clock. NTP drift or a spoofed `--now` weakens freshness checks.
- **No network, TLS, or proxy verification**: Running offline cannot confirm DNS, TLS certificates, firewall rules, reverse-proxy stripping, or live webhook availability.
- **Generic JSON only**: Slack and Discord webhook formats are intentionally rejected by this tool because they do not preserve the full `DecoyAlertPayload` schema.

## Running the Loopback Tests

```bash
npm run build
node --test scripts/verify-test-receipt.test.mjs
```

The test suite starts a real `@luregate/decoy` HTTP server and a real generic HTTP webhook receiver bound exclusively to `127.0.0.1:0` (loopback only, no external network).
