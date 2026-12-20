#!/usr/bin/env node
// Offline verifier that correlates a POST /decoy/self-test JSON response with a
// separate generic test webhook receipt payload (DecoyAlertPayload 0.1.0).
// Never prints file paths, raw file contents, URLs, or secrets.

import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_EXPECTED_SCENARIO = "archived-export";
const DEFAULT_MAX_AGE_SECONDS = 300;
const DEFAULT_MAX_SKEW_SECONDS = 0;
const DEFAULT_MAX_DELIVERY_DELAY_SECONDS = 60;
const MAX_ALLOWED_AGE_SECONDS = 86_400;
const MAX_ALLOWED_SKEW_SECONDS = 300;
const MAX_FILE_BYTES = 64 * 1024;
const MAX_IDENTIFIER_LENGTH = 128;

const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:+-]*$/;
const SECRET_PREFIX_RE = /^(?:lgt_|sb_secret_|sk-proj-|rk_test_|ghp_|npm_|pypi-|AKIA)/i;
const STRICT_RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

const VALID_PACKS = new Set(["web-api", "ai-mcp", "canary-secrets", "infra-light"]);
const VALID_ENGINES = new Set([
  "http-multi-step",
  "spec-bait",
  "rpc-mutation-trap",
  "mcp-jsonrpc-decoy",
  "llm-endpoint-decoy",
  "procedural-labyrinth",
  "canary-secret-verifier",
  "http-service-emulator",
  "state-machine-puzzle",
  "tcp-wire-decoy",
  "udp-dns-oob",
]);
const VALID_ACTOR_HINTS = new Set([
  "likely_autonomous_agent",
  "likely_script",
  "likely_human",
  "unknown",
]);
const ENVELOPE_KEYS = new Set(["payload", "receivedAt"]);
const STATUS_ONLY_KEYS = new Set(["ok", "status", "statusCode", "delivered", "message", "accepted"]);
const REQUIRED_LIMITS = Object.freeze([
  "Does not prove human receipt or alert triage.",
  "Does not prove operational channel routing or delivery.",
  "The verifier relies on separately trusted input files.",
  "Legacy short journey IDs may collide within the freshness window.",
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isSafeIdentifier(value) {
  if (typeof value !== "string") return false;
  if (value.length === 0 || value.length > MAX_IDENTIFIER_LENGTH) return false;
  if (value.includes("..")) return false;
  if (!SAFE_IDENTIFIER_RE.test(value)) return false;
  if (SECRET_PREFIX_RE.test(value)) return false;
  return true;
}

function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year, month) {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

/**
 * Strictly parses an RFC 3339 timestamp with explicit timezone designator.
 * Returns UTC epoch milliseconds or null if malformed or calendar-invalid.
 */
export function parseStrictTimestamp(value) {
  if (typeof value !== "string") return null;
  const match = STRICT_RFC3339_RE.exec(value);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const frac = match[7] ?? "";
  const tz = match[8];

  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour < 0 || hour > 23) return null;
  if (minute < 0 || minute > 59) return null;
  if (second < 0 || second > 59) return null;

  let offsetMs = 0;
  if (tz !== "Z") {
    const sign = tz[0] === "+" ? 1 : -1;
    const tzHour = Number(tz.slice(1, 3));
    const tzMinute = Number(tz.slice(4, 6));
    if (tzHour > 23 || tzMinute > 59) return null;
    offsetMs = sign * (tzHour * 60 + tzMinute) * 60_000;
  }

  const ms = frac ? Number(frac.slice(0, 3).padEnd(3, "0")) : 0;
  return Date.UTC(year, month - 1, day, hour, minute, second, ms) - offsetMs;
}

function addError(errors, code, field, message) {
  errors.push({ code, field, message });
}

function parseBoundedInteger(raw, min, max) {
  if (typeof raw !== "string" || !/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max) return null;
  return n;
}

function validateSelfTest(input, errors) {
  if (!isPlainObject(input)) {
    addError(errors, "SELF_TEST_INVALID_FORMAT", "selfTest", "Self-test input must be a JSON object.");
    return null;
  }

  if (input.ok !== true) {
    addError(errors, "SELF_TEST_NOT_OK", "selfTest.ok", "Self-test response must have ok: true.");
  }
  if (input.testChannelAlertEmitted !== true) {
    addError(
      errors,
      "SELF_TEST_ALERT_NOT_EMITTED",
      "selfTest.testChannelAlertEmitted",
      "Self-test response must have testChannelAlertEmitted: true.",
    );
  }

  if (!isSafeIdentifier(input.releaseVersion)) {
    addError(
      errors,
      "SELF_TEST_INVALID_VERSION",
      "selfTest.releaseVersion",
      "Self-test releaseVersion is missing or invalid.",
    );
  }
  if (!isSafeIdentifier(input.environment)) {
    addError(
      errors,
      "SELF_TEST_INVALID_ENVIRONMENT",
      "selfTest.environment",
      "Self-test environment is missing or invalid.",
    );
  }
  if (!isSafeIdentifier(input.journeyId)) {
    addError(
      errors,
      "SELF_TEST_INVALID_JOURNEY_ID",
      "selfTest.journeyId",
      "Self-test journeyId is missing or invalid.",
    );
  } else if (input.journeyId.startsWith("EX-")) {
    addError(
      errors,
      "OPERATIONAL_CHANNEL_FORBIDDEN",
      "selfTest.journeyId",
      "Exercise journey identifiers belong to the operational channel and are rejected.",
    );
  }

  if (
    typeof input.operationalAlertsEmitted !== "number" ||
    !Number.isInteger(input.operationalAlertsEmitted) ||
    input.operationalAlertsEmitted < 0
  ) {
    addError(
      errors,
      "SELF_TEST_MISSING_FIELD",
      "selfTest.operationalAlertsEmitted",
      "Self-test operationalAlertsEmitted must be a non-negative integer.",
    );
  }
  if (
    typeof input.activeScenarioCount !== "number" ||
    !Number.isInteger(input.activeScenarioCount) ||
    input.activeScenarioCount < 0
  ) {
    addError(
      errors,
      "SELF_TEST_MISSING_FIELD",
      "selfTest.activeScenarioCount",
      "Self-test activeScenarioCount must be a non-negative integer.",
    );
  }

  const delivery = input.delivery;
  if (!isPlainObject(delivery)) {
    addError(errors, "SELF_TEST_MISSING_DELIVERY", "selfTest.delivery", "Self-test delivery metadata is required.");
    return null;
  }

  if (delivery.target === "operational") {
    addError(
      errors,
      "OPERATIONAL_CHANNEL_FORBIDDEN",
      "selfTest.delivery.target",
      "Operational channel delivery is not accepted for test receipt verification.",
    );
  } else if (delivery.target !== "test") {
    addError(
      errors,
      "SELF_TEST_INVALID_CHANNEL",
      "selfTest.delivery.target",
      "Self-test delivery target must be \"test\".",
    );
  }

  if (delivery.attempted !== true) {
    addError(
      errors,
      "SELF_TEST_DELIVERY_NOT_ATTEMPTED",
      "selfTest.delivery.attempted",
      "Self-test delivery must report attempted: true.",
    );
  }
  if (delivery.delivered !== true) {
    addError(
      errors,
      "SELF_TEST_DELIVERY_FAILED",
      "selfTest.delivery.delivered",
      "Self-test delivery must report delivered: true.",
    );
  }
  if (typeof delivery.attempts !== "number" || !Number.isInteger(delivery.attempts) || delivery.attempts < 1) {
    addError(
      errors,
      "SELF_TEST_INVALID_DELIVERY",
      "selfTest.delivery.attempts",
      "Self-test delivery attempts must be a positive integer.",
    );
  }
  if (
    typeof delivery.statusCode !== "number" ||
    !Number.isInteger(delivery.statusCode) ||
    delivery.statusCode < 200 ||
    delivery.statusCode > 299
  ) {
    addError(
      errors,
      "SELF_TEST_INVALID_STATUS_CODE",
      "selfTest.delivery.statusCode",
      "Self-test delivery statusCode must be an HTTP 2xx integer.",
    );
  }

  const deliveryMs = parseStrictTimestamp(delivery.timestamp);
  if (deliveryMs === null) {
    addError(
      errors,
      "SELF_TEST_INVALID_TIMESTAMP",
      "selfTest.delivery.timestamp",
      "Self-test delivery timestamp must be a valid RFC 3339 date-time with timezone.",
    );
  }

  return {
    releaseVersion: isSafeIdentifier(input.releaseVersion) ? input.releaseVersion : null,
    environment: isSafeIdentifier(input.environment) ? input.environment : null,
    journeyId: isSafeIdentifier(input.journeyId) ? input.journeyId : null,
    deliveryTimestamp: typeof delivery.timestamp === "string" ? delivery.timestamp : null,
    deliveryMs,
  };
}

function classifyNonAlertReceipt(input, errors) {
  if (!isPlainObject(input)) {
    addError(
      errors,
      "RECEIPT_STATUS_ONLY",
      "receipt",
      "Receipt must be a real generic webhook JSON payload, not a bare status value.",
    );
    return;
  }

  const keys = Object.keys(input);
  const looksLikeSelfTest =
    Object.hasOwn(input, "testChannelAlertEmitted") ||
    (Object.hasOwn(input, "delivery") && !Object.hasOwn(input, "schemaVersion"));
  if (looksLikeSelfTest) {
    addError(
      errors,
      "RECEIPT_REUSES_SELF_TEST",
      "receipt",
      "Receipt must come from the webhook destination, not a copy of POST /decoy/self-test output.",
    );
    return;
  }

  const looksLikeSlack = Object.hasOwn(input, "text") && Object.hasOwn(input, "blocks");
  const looksLikeDiscord = Object.hasOwn(input, "content") && Object.hasOwn(input, "embeds");
  if (looksLikeSlack || looksLikeDiscord) {
    addError(
      errors,
      "RECEIPT_UNSUPPORTED_FORMAT",
      "receipt",
      "Formatted Slack or Discord payloads are not supported; supply the generic JSON DecoyAlertPayload.",
    );
    return;
  }

  const onlyStatusLikeKeys = keys.length === 0 || keys.every((k) => STATUS_ONLY_KEYS.has(k));
  if (onlyStatusLikeKeys) {
    addError(
      errors,
      "RECEIPT_STATUS_ONLY",
      "receipt",
      "A plain HTTP 2xx acknowledgement is not sufficient proof; the real webhook payload is required.",
    );
    return;
  }

  addError(
    errors,
    "RECEIPT_INVALID_PAYLOAD",
    "receipt",
    "Receipt is not a valid generic DecoyAlertPayload (0.1.0).",
  );
}

function validateReceipt(input, errors) {
  if (!isPlainObject(input)) {
    classifyNonAlertReceipt(input, errors);
    return null;
  }

  let receiptFormat = "generic-json";
  let alert = input;
  let receivedAt = null;
  let receivedAtMs = null;

  const keys = Object.keys(input);
  const isEnvelope = Object.hasOwn(input, "payload") && keys.every((k) => ENVELOPE_KEYS.has(k));
  if (isEnvelope) {
    receiptFormat = "generic-json-envelope";
    if (!Object.hasOwn(input, "receivedAt")) {
      addError(
        errors,
        "RECEIPT_MISSING_RECEIVED_AT",
        "receipt.receivedAt",
        "Envelope receipt must include a valid RFC 3339 receivedAt timestamp.",
      );
    } else {
      receivedAtMs = parseStrictTimestamp(input.receivedAt);
      if (receivedAtMs === null) {
        addError(
          errors,
          "RECEIPT_INVALID_TIMESTAMP",
          "receipt.receivedAt",
          "Envelope receivedAt must be a valid RFC 3339 date-time with timezone.",
        );
      } else {
        receivedAt = input.receivedAt;
      }
    }
    if (!isPlainObject(input.payload)) {
      classifyNonAlertReceipt(input.payload, errors);
      return null;
    }
    alert = input.payload;
  }

  const looksLikeSelfTest =
    Object.hasOwn(alert, "testChannelAlertEmitted") ||
    (Object.hasOwn(alert, "delivery") && !Object.hasOwn(alert, "schemaVersion"));
  if (looksLikeSelfTest) {
    addError(
      errors,
      "RECEIPT_REUSES_SELF_TEST",
      "receipt",
      "Receipt must come from the webhook destination, not a copy of POST /decoy/self-test output.",
    );
    return null;
  }

  const hasAnyAlertMarker =
    Object.hasOwn(alert, "schemaVersion") ||
    Object.hasOwn(alert, "journeyId") ||
    Object.hasOwn(alert, "scenario") ||
    Object.hasOwn(alert, "timeline");
  if (!hasAnyAlertMarker) {
    classifyNonAlertReceipt(alert, errors);
    return null;
  }

  if (alert.schemaVersion !== "0.1.0") {
    addError(
      errors,
      "RECEIPT_INVALID_SCHEMA_VERSION",
      "receipt.schemaVersion",
      "Receipt schemaVersion must be \"0.1.0\".",
    );
  }

  if (!isSafeIdentifier(alert.environment)) {
    addError(
      errors,
      "RECEIPT_INVALID_ENVIRONMENT",
      "receipt.environment",
      "Receipt environment is missing or invalid.",
    );
  }
  if (!isSafeIdentifier(alert.scenario)) {
    addError(
      errors,
      "RECEIPT_INVALID_SCENARIO",
      "receipt.scenario",
      "Receipt scenario is missing or invalid.",
    );
  }
  if (!isSafeIdentifier(alert.releaseVersion)) {
    addError(
      errors,
      "RECEIPT_INVALID_VERSION",
      "receipt.releaseVersion",
      "Receipt releaseVersion is missing or invalid.",
    );
  }
  if (!isSafeIdentifier(alert.journeyId)) {
    addError(
      errors,
      "RECEIPT_INVALID_JOURNEY_ID",
      "receipt.journeyId",
      "Receipt journeyId is missing or invalid.",
    );
  } else if (alert.journeyId.startsWith("EX-")) {
    addError(
      errors,
      "OPERATIONAL_CHANNEL_FORBIDDEN",
      "receipt.journeyId",
      "Exercise journey identifiers belong to the operational channel and are rejected.",
    );
  }

  if (alert.status === "to_qualify" || alert.status === "exercise") {
    addError(
      errors,
      "OPERATIONAL_CHANNEL_FORBIDDEN",
      "receipt.status",
      "Operational and exercise alert payloads cannot satisfy test-channel receipt verification.",
    );
  } else if (alert.status !== "self_test") {
    addError(
      errors,
      "RECEIPT_INVALID_STATUS",
      "receipt.status",
      "Receipt status must be \"self_test\".",
    );
  }

  if (Object.hasOwn(alert, "pack") && !VALID_PACKS.has(alert.pack)) {
    addError(errors, "RECEIPT_INVALID_FIELD", "receipt.pack", "Receipt pack is not recognized.");
  }
  if (Object.hasOwn(alert, "engine") && !VALID_ENGINES.has(alert.engine)) {
    addError(errors, "RECEIPT_INVALID_FIELD", "receipt.engine", "Receipt engine is not recognized.");
  }
  if (Object.hasOwn(alert, "actorHint") && !VALID_ACTOR_HINTS.has(alert.actorHint)) {
    addError(errors, "RECEIPT_INVALID_FIELD", "receipt.actorHint", "Receipt actorHint is not recognized.");
  }
  if (Object.hasOwn(alert, "intentSignal") && !isNonEmptyString(alert.intentSignal)) {
    addError(
      errors,
      "RECEIPT_INVALID_FIELD",
      "receipt.intentSignal",
      "Receipt intentSignal must be a non-empty string.",
    );
  }
  if (Object.hasOwn(alert, "artifactId") && !isNonEmptyString(alert.artifactId)) {
    addError(
      errors,
      "RECEIPT_INVALID_FIELD",
      "receipt.artifactId",
      "Receipt artifactId must be a non-empty string.",
    );
  }

  if (!isNonEmptyString(alert.note)) {
    addError(errors, "RECEIPT_MISSING_FIELD", "receipt.note", "Receipt note must be a non-empty string.");
  }
  if (!Array.isArray(alert.actionChecklist) || !alert.actionChecklist.every((item) => isNonEmptyString(item))) {
    addError(
      errors,
      "RECEIPT_MISSING_FIELD",
      "receipt.actionChecklist",
      "Receipt actionChecklist must be an array of non-empty strings.",
    );
  }

  let earliestTimelineMs = null;
  let latestTimelineMs = null;
  let latestTimelineTimestamp = null;
  let hasReceiptPresented = false;

  if (!Array.isArray(alert.timeline) || alert.timeline.length === 0) {
    addError(
      errors,
      "RECEIPT_MISSING_TIMELINE",
      "receipt.timeline",
      "Receipt timeline must be a non-empty array.",
    );
  } else {
    let prevMs = null;
    for (let i = 0; i < alert.timeline.length; i++) {
      const event = alert.timeline[i];
      if (!isPlainObject(event)) {
        addError(
          errors,
          "RECEIPT_INVALID_TIMELINE",
          `receipt.timeline[${i}]`,
          "Timeline entries must be objects.",
        );
        continue;
      }
      if (!isNonEmptyString(event.stage)) {
        addError(
          errors,
          "RECEIPT_INVALID_TIMELINE",
          `receipt.timeline[${i}].stage`,
          "Timeline entry stage must be a non-empty string.",
        );
      } else if (event.stage === "receipt_presented") {
        hasReceiptPresented = true;
      }
      const eventMs = parseStrictTimestamp(event.timestamp);
      if (eventMs === null) {
        addError(
          errors,
          "RECEIPT_INVALID_TIMESTAMP",
          `receipt.timeline[${i}].timestamp`,
          "Timeline timestamp must be a valid RFC 3339 date-time with timezone.",
        );
        continue;
      }
      if (prevMs !== null && eventMs < prevMs) {
        addError(
          errors,
          "RECEIPT_TIMELINE_ORDER",
          `receipt.timeline[${i}].timestamp`,
          "Timeline timestamps must be monotonically non-decreasing.",
        );
      }
      prevMs = eventMs;
      if (earliestTimelineMs === null || eventMs < earliestTimelineMs) earliestTimelineMs = eventMs;
      if (latestTimelineMs === null || eventMs >= latestTimelineMs) {
        latestTimelineMs = eventMs;
        latestTimelineTimestamp = event.timestamp;
      }
    }
    if (!hasReceiptPresented) {
      addError(
        errors,
        "RECEIPT_MISSING_PRESENTED_STAGE",
        "receipt.timeline",
        "Self-test receipt timeline must include a receipt_presented stage.",
      );
    }
  }

  return {
    receiptFormat,
    environment: isSafeIdentifier(alert.environment) ? alert.environment : null,
    scenario: isSafeIdentifier(alert.scenario) ? alert.scenario : null,
    releaseVersion: isSafeIdentifier(alert.releaseVersion) ? alert.releaseVersion : null,
    journeyId: isSafeIdentifier(alert.journeyId) ? alert.journeyId : null,
    status: typeof alert.status === "string" ? alert.status : null,
    receivedAt,
    receivedAtMs,
    earliestTimelineMs,
    latestTimelineMs,
    latestTimelineTimestamp,
  };
}

function checkFreshness(errors, codeBase, field, timestampMs, evaluatedAtMs, maxAgeMs, maxSkewMs) {
  if (timestampMs === null) return false;
  if (timestampMs > evaluatedAtMs + maxSkewMs) {
    addError(errors, `${codeBase}_IN_FUTURE`, field, `${field} is in the future beyond allowed clock skew.`);
    return false;
  }
  if (evaluatedAtMs - timestampMs > maxAgeMs) {
    addError(errors, `${codeBase}_STALE`, field, `${field} exceeds the maximum allowed age.`);
    return false;
  }
  return true;
}

/**
 * Verifies that a POST /decoy/self-test JSON response correlates strictly with a
 * separate generic test webhook receipt payload and satisfies freshness constraints.
 */
export function verifyTestReceipt(selfTestInput, receiptInput, options = {}) {
  const errors = [];
  const expectedScenario = options.expectScenario ?? DEFAULT_EXPECTED_SCENARIO;
  const maxAgeSeconds = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  const maxSkewSeconds = options.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS;
  const maxDeliveryDelaySeconds = options.maxDeliveryDelaySeconds ?? DEFAULT_MAX_DELIVERY_DELAY_SECONDS;
  const rawTime =
    options.nowMs !== undefined
      ? options.nowMs
      : options.now !== undefined
        ? parseStrictTimestamp(options.now)
        : Date.now();

  const evaluatedAtMs = Number.isFinite(rawTime) && Math.abs(rawTime) <= 8.64e15 ? rawTime : null;
  if (evaluatedAtMs === null) {
    addError(errors, "INVALID_EVALUATION_TIME", "now", "Evaluation timestamp is invalid.");
  }
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds < 1 || maxAgeSeconds > MAX_ALLOWED_AGE_SECONDS) {
    addError(errors, "INVALID_MAX_AGE", "maxAgeSeconds", "maxAgeSeconds must be an integer between 1 and 86400.");
  }
  if (!Number.isInteger(maxSkewSeconds) || maxSkewSeconds < 0 || maxSkewSeconds > MAX_ALLOWED_SKEW_SECONDS) {
    addError(errors, "INVALID_MAX_SKEW", "maxSkewSeconds", "maxSkewSeconds must be an integer between 0 and 300.");
  }
  if (
    !Number.isInteger(maxDeliveryDelaySeconds) ||
    maxDeliveryDelaySeconds < 1 ||
    maxDeliveryDelaySeconds > MAX_ALLOWED_AGE_SECONDS
  ) {
    addError(
      errors,
      "INVALID_MAX_DELIVERY_DELAY",
      "maxDeliveryDelaySeconds",
      "maxDeliveryDelaySeconds must be an integer between 1 and 86400.",
    );
  }
  if (!isSafeIdentifier(expectedScenario)) {
    addError(errors, "INVALID_EXPECTED_SCENARIO", "expectScenario", "Expected scenario identifier is invalid.");
  }
  if (options.expectVersion !== undefined && !isSafeIdentifier(options.expectVersion)) {
    addError(errors, "INVALID_EXPECTED_VERSION", "expectVersion", "Expected version identifier is invalid.");
  }
  if (options.expectEnvironment !== undefined && !isSafeIdentifier(options.expectEnvironment)) {
    addError(
      errors,
      "INVALID_EXPECTED_ENVIRONMENT",
      "expectEnvironment",
      "Expected environment identifier is invalid.",
    );
  }

  const selfTest = validateSelfTest(selfTestInput, errors);
  const receipt = validateReceipt(receiptInput, errors);

  const checks = {
    selfTestValid: false,
    receiptValid: false,
    testChannelOnly: false,
    journeyMatched: false,
    versionMatched: false,
    environmentMatched: false,
    scenarioMatched: false,
    fresh: false,
    causallyOrdered: false,
  };

  if (selfTest && receipt) {
    if (selfTest.journeyId && receipt.journeyId) {
      if (selfTest.journeyId === receipt.journeyId) {
        checks.journeyMatched = true;
      } else {
        addError(
          errors,
          "JOURNEY_ID_MISMATCH",
          "journeyId",
          "journeyId does not match between self-test response and webhook receipt.",
        );
      }
    }

    if (selfTest.releaseVersion && receipt.releaseVersion) {
      const pairMatches = selfTest.releaseVersion === receipt.releaseVersion;
      const expectedMatches =
        options.expectVersion === undefined || selfTest.releaseVersion === options.expectVersion;
      if (!pairMatches) {
        addError(
          errors,
          "RELEASE_VERSION_MISMATCH",
          "releaseVersion",
          "releaseVersion does not match between self-test response and webhook receipt.",
        );
      } else if (!expectedMatches) {
        addError(
          errors,
          "EXPECTED_VERSION_MISMATCH",
          "releaseVersion",
          "releaseVersion does not match the expected release version.",
        );
      } else {
        checks.versionMatched = true;
      }
    }

    if (selfTest.environment && receipt.environment) {
      const pairMatches = selfTest.environment === receipt.environment;
      const expectedMatches =
        options.expectEnvironment === undefined || selfTest.environment === options.expectEnvironment;
      if (!pairMatches) {
        addError(
          errors,
          "ENVIRONMENT_MISMATCH",
          "environment",
          "environment does not match between self-test response and webhook receipt.",
        );
      } else if (!expectedMatches) {
        addError(
          errors,
          "EXPECTED_ENVIRONMENT_MISMATCH",
          "environment",
          "environment does not match the expected environment.",
        );
      } else {
        checks.environmentMatched = true;
      }
    }

    if (receipt.scenario && isSafeIdentifier(expectedScenario)) {
      if (receipt.scenario === expectedScenario) {
        checks.scenarioMatched = true;
      } else {
        addError(
          errors,
          "SCENARIO_MISMATCH",
          "scenario",
          "Webhook receipt scenario does not match the expected self-test scenario.",
        );
      }
    }
  }

  if (evaluatedAtMs !== null && Number.isFinite(evaluatedAtMs) && Number.isInteger(maxAgeSeconds) && Number.isInteger(maxSkewSeconds)) {
    const maxAgeMs = maxAgeSeconds * 1000;
    const maxSkewMs = maxSkewSeconds * 1000;
    const maxDeliveryDelayMs = Math.min(maxDeliveryDelaySeconds * 1000, maxAgeMs);

    const deliveryFresh = selfTest
      ? checkFreshness(
          errors,
          "SELF_TEST_TIMESTAMP",
          "selfTest.delivery.timestamp",
          selfTest.deliveryMs,
          evaluatedAtMs,
          maxAgeMs,
          maxSkewMs,
        )
      : false;
    const earliestFresh = receipt
      ? checkFreshness(
          errors,
          "RECEIPT_TIMESTAMP",
          "receipt.timeline",
          receipt.earliestTimelineMs,
          evaluatedAtMs,
          maxAgeMs,
          maxSkewMs,
        )
      : false;
    const latestFresh = receipt
      ? checkFreshness(
          errors,
          "RECEIPT_TIMESTAMP",
          "receipt.timeline",
          receipt.latestTimelineMs,
          evaluatedAtMs,
          maxAgeMs,
          maxSkewMs,
        )
      : false;
    const envelopeFresh =
      receipt && receipt.receivedAtMs !== null
        ? checkFreshness(
            errors,
            "RECEIPT_RECEIVED_AT",
            "receipt.receivedAt",
            receipt.receivedAtMs,
            evaluatedAtMs,
            maxAgeMs,
            maxSkewMs,
          )
        : true;

    checks.fresh = Boolean(deliveryFresh && earliestFresh && latestFresh && envelopeFresh);

    if (selfTest && receipt && selfTest.deliveryMs !== null && receipt.latestTimelineMs !== null) {
      let ordered = true;
      if (selfTest.deliveryMs + maxSkewMs < receipt.latestTimelineMs) {
        addError(
          errors,
          "TIMELINE_AFTER_DELIVERY",
          "selfTest.delivery.timestamp",
          "Delivery completion timestamp cannot precede the webhook event timestamp beyond allowed clock skew.",
        );
        ordered = false;
      }
      if (receipt.receivedAtMs !== null) {
        if (receipt.receivedAtMs + maxSkewMs < receipt.latestTimelineMs) {
          addError(
            errors,
            "RECEIPT_BEFORE_EVENT",
            "receipt.receivedAt",
            "Webhook receipt timestamp cannot precede the event timestamp beyond allowed clock skew.",
          );
          ordered = false;
        }
        if (selfTest.deliveryMs + maxSkewMs < receipt.receivedAtMs) {
          addError(
            errors,
            "DELIVERY_BEFORE_RECEIPT",
            "selfTest.delivery.timestamp",
            "Delivery completion timestamp cannot precede webhook receipt beyond allowed clock skew.",
          );
          ordered = false;
        }
        if (receipt.receivedAtMs - receipt.latestTimelineMs > maxDeliveryDelayMs) {
          addError(
            errors,
            "RECEIPT_DELAY_EXCEEDED",
            "receipt.receivedAt",
            "Delay between event creation and webhook receipt exceeds the allowed bound.",
          );
          ordered = false;
        }
      }
      if (selfTest.deliveryMs - receipt.latestTimelineMs > maxDeliveryDelayMs) {
        addError(
          errors,
          "DELIVERY_DELAY_EXCEEDED",
          "selfTest.delivery.timestamp",
          "Delay between event creation and delivery completion exceeds the allowed bound.",
        );
        ordered = false;
      }
      checks.causallyOrdered = ordered;
    }
  }

  checks.selfTestValid = !errors.some((e) => e.field.startsWith("selfTest"));
  checks.receiptValid = !errors.some((e) => e.field === "receipt" || e.field.startsWith("receipt."));
  checks.testChannelOnly = Boolean(selfTest && receipt?.status === "self_test") && !errors.some(
    (e) =>
      e.code === "OPERATIONAL_CHANNEL_FORBIDDEN" ||
      e.code === "SELF_TEST_INVALID_CHANNEL" ||
      e.code === "RECEIPT_INVALID_STATUS",
  );

  const verified = errors.length === 0;
  const evaluatedAtIso =
    evaluatedAtMs !== null && Number.isFinite(evaluatedAtMs) ? new Date(evaluatedAtMs).toISOString() : null;

  const result = {
    ok: verified,
    verified,
    verdict: verified ? "verified" : "failed",
    checks,
    errors,
    limits: REQUIRED_LIMITS,
  };

  if (verified && selfTest && receipt && evaluatedAtMs !== null) {
    result.summary = {
      channel: "test",
      status: "self_test",
      receiptFormat: receipt.receiptFormat,
      environment: selfTest.environment,
      releaseVersion: selfTest.releaseVersion,
      scenario: receipt.scenario,
      journeyId: selfTest.journeyId,
      deliveryTimestamp: selfTest.deliveryTimestamp,
      eventTimestamp: receipt.latestTimelineTimestamp,
      receiptTimestamp: receipt.receivedAt ?? null,
      deliveryAgeMs: Math.max(0, evaluatedAtMs - selfTest.deliveryMs),
      receiptAgeMs: receipt.receivedAtMs === null ? null : Math.max(0, evaluatedAtMs - receipt.receivedAtMs),
      maxAgeMs: maxAgeSeconds * 1000,
      evaluatedAt: evaluatedAtIso,
    };
  }

  return result;
}

const VALUE_FLAGS = new Set([
  "--self-test",
  "--receipt",
  "--expect-version",
  "--expect-environment",
  "--expect-scenario",
  "--max-age-seconds",
  "--max-skew-seconds",
  "--max-delivery-delay-seconds",
  "--now",
]);

/**
 * Parses CLI arguments strictly. Rejects unknown flags, duplicates, and positionals.
 */
export function parseArgs(argv) {
  const parsed = {};
  const seen = new Set();

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i];
    if (raw === "--help" || raw === "-h") {
      return { ok: true, help: true };
    }
    if (!raw.startsWith("--")) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Unexpected positional argument." };
    }

    const eqIdx = raw.indexOf("=");
    const flag = eqIdx === -1 ? raw : raw.slice(0, eqIdx);
    if (!VALUE_FLAGS.has(flag)) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Unknown option supplied." };
    }
    if (seen.has(flag)) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Duplicate option supplied." };
    }
    seen.add(flag);

    let value;
    if (eqIdx === -1) {
      if (i + 1 >= argv.length) {
        return { ok: false, code: "CLI_USAGE_ERROR", message: "Missing value for option." };
      }
      value = argv[++i];
    } else {
      value = raw.slice(eqIdx + 1);
    }

    if (typeof value !== "string" || value.length === 0) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Empty value for option." };
    }

    parsed[flag] = value;
  }

  if (!parsed["--self-test"] || !parsed["--receipt"]) {
    return {
      ok: false,
      code: "CLI_USAGE_ERROR",
      message: "Both --self-test and --receipt are required.",
    };
  }

  const options = {};
  if (parsed["--expect-version"] !== undefined) options.expectVersion = parsed["--expect-version"];
  if (parsed["--expect-environment"] !== undefined) options.expectEnvironment = parsed["--expect-environment"];
  if (parsed["--expect-scenario"] !== undefined) options.expectScenario = parsed["--expect-scenario"];

  if (parsed["--max-age-seconds"] !== undefined) {
    const n = parseBoundedInteger(parsed["--max-age-seconds"], 1, MAX_ALLOWED_AGE_SECONDS);
    if (n === null) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Invalid --max-age-seconds value." };
    }
    options.maxAgeSeconds = n;
  }
  if (parsed["--max-skew-seconds"] !== undefined) {
    const n = parseBoundedInteger(parsed["--max-skew-seconds"], 0, MAX_ALLOWED_SKEW_SECONDS);
    if (n === null) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Invalid --max-skew-seconds value." };
    }
    options.maxSkewSeconds = n;
  }
  if (parsed["--max-delivery-delay-seconds"] !== undefined) {
    const n = parseBoundedInteger(parsed["--max-delivery-delay-seconds"], 1, MAX_ALLOWED_AGE_SECONDS);
    if (n === null) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Invalid --max-delivery-delay-seconds value." };
    }
    options.maxDeliveryDelaySeconds = n;
  }
  if (parsed["--now"] !== undefined) {
    if (parseStrictTimestamp(parsed["--now"]) === null) {
      return { ok: false, code: "CLI_USAGE_ERROR", message: "Invalid --now RFC 3339 timestamp." };
    }
    options.now = parsed["--now"];
  }

  return {
    ok: true,
    help: false,
    selfTestPath: parsed["--self-test"],
    receiptPath: parsed["--receipt"],
    options,
  };
}

function readJsonInput(filePath, label) {
  let stats;
  try {
    stats = statSync(filePath);
  } catch {
    return {
      ok: false,
      code: "INPUT_READ_FAILED",
      field: label,
      message: `Unable to access the ${label} input file.`,
    };
  }
  if (!stats.isFile()) {
    return {
      ok: false,
      code: "INPUT_NOT_A_FILE",
      field: label,
      message: `The ${label} input must be a regular file.`,
    };
  }
  if (stats.size > MAX_FILE_BYTES) {
    return {
      ok: false,
      code: "INPUT_TOO_LARGE",
      field: label,
      message: `The ${label} input exceeds the maximum allowed size.`,
    };
  }

  let raw;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch {
    return {
      ok: false,
      code: "INPUT_READ_FAILED",
      field: label,
      message: `Unable to read the ${label} input file.`,
    };
  }

  if (raw.trim().length === 0) {
    return {
      ok: false,
      code: "INPUT_INVALID_JSON",
      field: label,
      message: `The ${label} input file is empty.`,
    };
  }

  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    return {
      ok: false,
      code: "INPUT_INVALID_JSON",
      field: label,
      message: `The ${label} input file does not contain valid JSON.`,
    };
  }
}

const USAGE_TEXT = [
  "Usage: node scripts/verify-test-receipt.mjs --self-test <file> --receipt <file> [options]",
  "",
  "Options:",
  "  --expect-version <version>           Require an exact releaseVersion match",
  "  --expect-environment <env>           Require an exact environment match",
  "  --expect-scenario <id>               Require an exact scenario match (default: archived-export)",
  "  --max-age-seconds <1..86400>         Maximum timestamp age in seconds (default: 300)",
  "  --max-skew-seconds <0..300>          Maximum future clock skew in seconds (default: 0)",
  "  --max-delivery-delay-seconds <n>     Maximum event-to-receipt/delivery delay (default: 60)",
  "  --now <rfc3339>                      Reference evaluation time with timezone",
  "  --help                               Show this help text",
].join("\n");

export function runCli(argv, io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) }) {
  const args = parseArgs(argv);
  if (!args.ok) {
    io.err(
      JSON.stringify(
        {
          ok: false,
          verified: false,
          verdict: "error",
          errors: [{ code: args.code, field: "cli", message: args.message }],
          limits: REQUIRED_LIMITS,
        },
        null,
        2,
      ) + "\n",
    );
    return 2;
  }

  if (args.help) {
    io.out(`${USAGE_TEXT}\n`);
    return 0;
  }

  const selfTestRead = readJsonInput(args.selfTestPath, "selfTest");
  if (!selfTestRead.ok) {
    io.err(
      JSON.stringify(
        {
          ok: false,
          verified: false,
          verdict: "error",
          errors: [{ code: selfTestRead.code, field: selfTestRead.field, message: selfTestRead.message }],
          limits: REQUIRED_LIMITS,
        },
        null,
        2,
      ) + "\n",
    );
    return 2;
  }

  const receiptRead = readJsonInput(args.receiptPath, "receipt");
  if (!receiptRead.ok) {
    io.err(
      JSON.stringify(
        {
          ok: false,
          verified: false,
          verdict: "error",
          errors: [{ code: receiptRead.code, field: receiptRead.field, message: receiptRead.message }],
          limits: REQUIRED_LIMITS,
        },
        null,
        2,
      ) + "\n",
    );
    return 2;
  }

  const result = verifyTestReceipt(selfTestRead.value, receiptRead.value, args.options);
  io.out(JSON.stringify(result, null, 2) + "\n");
  return result.verified ? 0 : 1;
}

const isMainModule = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMainModule) {
  process.exitCode = runCli(process.argv.slice(2));
}
