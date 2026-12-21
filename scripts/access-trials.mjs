#!/usr/bin/env node
// Offline aggregator for Milestone 1b read-access trial results.
// Joins strictly validated, anonymized run records against a separately pinned corpus.
// Performs zero network calls, zero subprocess execution, and emits no fabricated data.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sanitizeComparisonReport, summarizeNumeric } from "./benchmark-comparison.mjs";
import {
  TARGET_MAX_ELAPSED_SECONDS,
  TARGET_REQUIRED_MET,
  TARGET_REQUIRED_SAMPLE,
} from "./field-pilot-summary.mjs";
import { parseStrictTimestamp } from "./verify-test-receipt.mjs";

const SCRIPT_PATH = fileURLToPath(import.meta.url);

export const SCHEMA_VERSION = "1.0.0";
export const ARMS = Object.freeze(["luregate", "direct", "combined"]);

const VALID_OWNERSHIP_MODELS = new Set(["personal", "team", "mixed"]);
const VALID_CASE_KINDS = new Set(["clean", "seeded-regression"]);
const VALID_LAYERS = new Set(["db", "api", "both"]);
const VALID_VERDICTS = new Set(["pass", "fail"]);
const VALID_COHORTS = new Set(["scripted", "agent"]);
const VALID_APP_SETUP_STATUSES = new Set(["verified", "incomplete", "unsupported", "error"]);
const VALID_TRIAL_STATUSES = new Set(["observed", "incomplete", "unsupported", "error"]);
const VALID_ARMS = new Set(ARMS);

const ANON_LABEL_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

const CORPUS_ROOT_KEYS = new Set(["schemaVersion", "corpusId", "apps"]);
const CORPUS_APP_KEYS = new Set(["appLabel", "ownershipModel", "tasks"]);
const CORPUS_TASK_KEYS = new Set(["taskLabel", "caseKind", "layer", "expectedVerdict"]);

const RUNS_ROOT_KEYS = new Set([
  "schemaVersion",
  "corpusId",
  "corpusSha256",
  "recordedAt",
  "selfRunOnly",
  "cohort",
  "agentMeta",
  "environment",
  "toolArms",
  "appSetups",
  "trials",
]);
const AGENT_META_KEYS = new Set(["modelLabel", "promptHash"]);
const ENVIRONMENT_KEYS = new Set(["osLabel", "runtimeLabel", "isolationConfirmed"]);
const TOOL_ARM_META_KEYS = new Set(["toolLabel", "pinnedVersion"]);
const APP_SETUP_KEYS = new Set([
  "appLabel",
  "arm",
  "status",
  "prerequisiteSeconds",
  "installSeconds",
  "ruleReviewSeconds",
  "fixtureSetupSeconds",
  "executionSeconds",
  "verifiedAccessResult",
  "staticOnly",
]);
const TRIAL_KEYS = new Set([
  "trialLabel",
  "taskLabel",
  "arm",
  "status",
  "observedVerdict",
  "verifiedAccessLayer",
  "staticOnly",
  "expectationSeconds",
  "fixtureSeconds",
  "fixVerified",
  "timeToVerifiedFixSeconds",
  "commands",
  "retries",
]);

const SETUP_TIMING_FIELDS = [
  "installSeconds",
  "ruleReviewSeconds",
  "fixtureSetupSeconds",
  "executionSeconds",
];

const LIMIT_STATEMENTS = Object.freeze([
  "Self-run read-only feasibility aggregation only; does not measure external developer adoption or write-path security.",
  "Label validation checks syntax and known sensitive patterns; it cannot verify that anonymized labels conceal real repository identities.",
  "Accepts at most one trial record per (taskLabel, arm) pair; multi-replicate variance and confidence intervals are not modeled.",
  "Static-only or unverified access-layer observations are downgraded to incomplete and excluded from verified accuracy, fix-time, and setup metrics.",
  "No real repository trial data is bundled or implied; inputs must come from independent runs on disposable local environments.",
  "Corpus SHA-256 verification binds runs to one pinned file snapshot, not to the semantic correctness of its expected outcomes.",
]);

export const USAGE = `Usage: node scripts/access-trials.mjs --corpus <path> --runs <path>

Options:
  --corpus <path>  Path to the separately pinned expected-outcomes JSON corpus (required)
  --runs <path>    Path to the anonymized trial-results JSON file (required)
  --help, -h       Show this help text

Exit codes:
  0  Inputs valid and milestoneGate.status is "criteria-met"
  1  Inputs valid, but milestoneGate.status is "incomplete" or "not-met"
  2  Usage, file I/O, JSON parse, or schema validation error`;

function round(value, decimals = 2) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const factor = 10 ** decimals;
  return Number((Math.round(value * factor) / factor).toFixed(decimals));
}

function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkExactKeys(obj, requiredKeys, path, errors) {
  let ok = true;
  for (const key of Object.keys(obj)) {
    if (!requiredKeys.has(key)) {
      errors.push(`${path}: unexpected field.`);
      ok = false;
    }
  }
  for (const key of requiredKeys) {
    if (!Object.hasOwn(obj, key)) {
      errors.push(`${path}.${key}: required field is missing.`);
      ok = false;
    }
  }
  return ok;
}

function checkEnum(value, allowed, path, errors) {
  if (typeof value !== "string" || !allowed.has(value)) {
    errors.push(`${path}: must be one of ${[...allowed].join(", ")}.`);
    return false;
  }
  return true;
}

function checkBoolean(obj, key, path, errors) {
  if (typeof obj[key] !== "boolean") {
    errors.push(`${path}.${key}: must be a boolean.`);
    return false;
  }
  return true;
}

function checkAnonLabel(value, path, errors) {
  if (typeof value !== "string" || !ANON_LABEL_RE.test(value)) {
    errors.push(`${path}: must be an anonymized label matching ${ANON_LABEL_RE}.`);
    return false;
  }
  if (value.includes("..") || sanitizeComparisonReport(value) !== value) {
    errors.push(`${path}: label appears to contain path or sensitive data.`);
    return false;
  }
  return true;
}

function checkSha256(value, path, errors) {
  if (typeof value !== "string" || !SHA256_HEX_RE.test(value)) {
    errors.push(`${path}: must be a 64-character lowercase hex SHA-256 digest.`);
    return false;
  }
  return true;
}

function checkNonNegativeNumber(value, path, errors, { allowNull = false } = {}) {
  if (allowNull && value === null) return true;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    errors.push(`${path}: must be ${allowNull ? "null or " : ""}a finite non-negative number.`);
    return false;
  }
  return true;
}

function checkNonNegativeInt(value, path, errors) {
  if (!Number.isSafeInteger(value) || value < 0) {
    errors.push(`${path}: must be a non-negative safe integer.`);
    return false;
  }
  return true;
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

/**
 * Computes the canonical SHA-256 hex digest of a validated corpus object.
 */
export function computeCorpusSha256(corpus) {
  return createHash("sha256").update(canonicalJson(corpus), "utf8").digest("hex");
}

/**
 * Strictly validates the separately pinned expected-outcomes corpus.
 */
export function validateCorpus(input) {
  const errors = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ["corpus: must be a plain JSON object."] };
  }

  checkExactKeys(input, CORPUS_ROOT_KEYS, "corpus", errors);

  if (Object.hasOwn(input, "schemaVersion") && input.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`corpus.schemaVersion: must be "${SCHEMA_VERSION}".`);
  }
  if (Object.hasOwn(input, "corpusId")) {
    checkAnonLabel(input.corpusId, "corpus.corpusId", errors);
  }

  const appMap = new Map();
  const taskMap = new Map();

  if (Object.hasOwn(input, "apps")) {
    if (!Array.isArray(input.apps) || input.apps.length === 0) {
      errors.push("corpus.apps: must be a non-empty array.");
    } else {
      for (let i = 0; i < input.apps.length; i++) {
        const app = input.apps[i];
        const appPath = `corpus.apps[${i}]`;
        if (!isPlainObject(app)) {
          errors.push(`${appPath}: must be a plain JSON object.`);
          continue;
        }
        checkExactKeys(app, CORPUS_APP_KEYS, appPath, errors);

        const validAppLabel =
          Object.hasOwn(app, "appLabel") &&
          checkAnonLabel(app.appLabel, `${appPath}.appLabel`, errors);
        if (validAppLabel) {
          if (appMap.has(app.appLabel)) {
            errors.push(`${appPath}.appLabel: duplicate appLabel.`);
          } else {
            appMap.set(app.appLabel, app);
          }
        }

        if (Object.hasOwn(app, "ownershipModel")) {
          checkEnum(app.ownershipModel, VALID_OWNERSHIP_MODELS, `${appPath}.ownershipModel`, errors);
        }

        if (Object.hasOwn(app, "tasks")) {
          if (!Array.isArray(app.tasks) || app.tasks.length === 0) {
            errors.push(`${appPath}.tasks: must be a non-empty array.`);
          } else {
            for (let j = 0; j < app.tasks.length; j++) {
              const task = app.tasks[j];
              const taskPath = `${appPath}.tasks[${j}]`;
              if (!isPlainObject(task)) {
                errors.push(`${taskPath}: must be a plain JSON object.`);
                continue;
              }
              checkExactKeys(task, CORPUS_TASK_KEYS, taskPath, errors);

              const validTaskLabel =
                Object.hasOwn(task, "taskLabel") &&
                checkAnonLabel(task.taskLabel, `${taskPath}.taskLabel`, errors);
              if (validTaskLabel) {
                if (taskMap.has(task.taskLabel)) {
                  errors.push(`${taskPath}.taskLabel: duplicate taskLabel.`);
                } else {
                  taskMap.set(task.taskLabel, {
                    appLabel: validAppLabel ? app.appLabel : null,
                    taskLabel: task.taskLabel,
                    caseKind: task.caseKind,
                    layer: task.layer,
                    expectedVerdict: task.expectedVerdict,
                  });
                }
              }

              const validKind =
                Object.hasOwn(task, "caseKind") &&
                checkEnum(task.caseKind, VALID_CASE_KINDS, `${taskPath}.caseKind`, errors);
              if (Object.hasOwn(task, "layer")) {
                checkEnum(task.layer, VALID_LAYERS, `${taskPath}.layer`, errors);
              }
              const validVerdict =
                Object.hasOwn(task, "expectedVerdict") &&
                checkEnum(task.expectedVerdict, VALID_VERDICTS, `${taskPath}.expectedVerdict`, errors);

              if (validKind && validVerdict) {
                if (task.caseKind === "clean" && task.expectedVerdict !== "pass") {
                  errors.push(`${taskPath}.expectedVerdict: must be "pass" for caseKind "clean".`);
                }
                if (task.caseKind === "seeded-regression" && task.expectedVerdict !== "fail") {
                  errors.push(
                    `${taskPath}.expectedVerdict: must be "fail" for caseKind "seeded-regression".`,
                  );
                }
              }
            }
          }
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    corpus: input,
    sha256: computeCorpusSha256(input),
    apps: appMap,
    tasks: taskMap,
  };
}

/**
 * Strictly validates anonymized run records against a validated corpus.
 */
export function validateRuns(input, corpusValidation) {
  const errors = [];
  if (!corpusValidation?.ok) {
    return { ok: false, errors: ["runs: cannot validate runs without a valid corpus."] };
  }
  if (!isPlainObject(input)) {
    return { ok: false, errors: ["runs: must be a plain JSON object."] };
  }

  checkExactKeys(input, RUNS_ROOT_KEYS, "runs", errors);

  if (Object.hasOwn(input, "schemaVersion") && input.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`runs.schemaVersion: must be "${SCHEMA_VERSION}".`);
  }
  if (Object.hasOwn(input, "corpusId")) {
    if (checkAnonLabel(input.corpusId, "runs.corpusId", errors)) {
      if (input.corpusId !== corpusValidation.corpus.corpusId) {
        errors.push("runs.corpusId: does not match corpus.corpusId.");
      }
    }
  }
  if (Object.hasOwn(input, "corpusSha256")) {
    if (checkSha256(input.corpusSha256, "runs.corpusSha256", errors)) {
      if (input.corpusSha256 !== corpusValidation.sha256) {
        errors.push("runs.corpusSha256: does not match the pinned corpus SHA-256 digest.");
      }
    }
  }
  if (Object.hasOwn(input, "recordedAt")) {
    if (parseStrictTimestamp(input.recordedAt) === null) {
      errors.push("runs.recordedAt: must be a valid RFC 3339 timestamp with explicit timezone.");
    }
  }
  if (Object.hasOwn(input, "selfRunOnly")) {
    if (checkBoolean(input, "selfRunOnly", "runs", errors) && input.selfRunOnly !== true) {
      errors.push("runs.selfRunOnly: must be true for Milestone 1b self-run trials.");
    }
  }

  const validCohort =
    Object.hasOwn(input, "cohort") &&
    checkEnum(input.cohort, VALID_COHORTS, "runs.cohort", errors);

  if (Object.hasOwn(input, "agentMeta")) {
    if (validCohort && input.cohort === "scripted") {
      if (input.agentMeta !== null) {
        errors.push('runs.agentMeta: must be null when cohort is "scripted".');
      }
    } else if (validCohort && input.cohort === "agent") {
      if (!isPlainObject(input.agentMeta)) {
        errors.push('runs.agentMeta: must be a plain JSON object when cohort is "agent".');
      } else {
        checkExactKeys(input.agentMeta, AGENT_META_KEYS, "runs.agentMeta", errors);
        if (Object.hasOwn(input.agentMeta, "modelLabel")) {
          checkAnonLabel(input.agentMeta.modelLabel, "runs.agentMeta.modelLabel", errors);
        }
        if (Object.hasOwn(input.agentMeta, "promptHash")) {
          checkSha256(input.agentMeta.promptHash, "runs.agentMeta.promptHash", errors);
        }
      }
    }
  }

  if (Object.hasOwn(input, "environment")) {
    if (!isPlainObject(input.environment)) {
      errors.push("runs.environment: must be a plain JSON object.");
    } else {
      checkExactKeys(input.environment, ENVIRONMENT_KEYS, "runs.environment", errors);
      if (Object.hasOwn(input.environment, "osLabel")) {
        checkAnonLabel(input.environment.osLabel, "runs.environment.osLabel", errors);
      }
      if (Object.hasOwn(input.environment, "runtimeLabel")) {
        checkAnonLabel(input.environment.runtimeLabel, "runs.environment.runtimeLabel", errors);
      }
      if (Object.hasOwn(input.environment, "isolationConfirmed")) {
        checkBoolean(input.environment, "isolationConfirmed", "runs.environment", errors);
      }
    }
  }

  if (Object.hasOwn(input, "toolArms")) {
    if (!isPlainObject(input.toolArms)) {
      errors.push("runs.toolArms: must be a plain JSON object.");
    } else {
      checkExactKeys(input.toolArms, VALID_ARMS, "runs.toolArms", errors);
      for (const arm of ARMS) {
        if (!Object.hasOwn(input.toolArms, arm)) continue;
        const armMeta = input.toolArms[arm];
        const armPath = `runs.toolArms.${arm}`;
        if (!isPlainObject(armMeta)) {
          errors.push(`${armPath}: must be a plain JSON object.`);
          continue;
        }
        checkExactKeys(armMeta, TOOL_ARM_META_KEYS, armPath, errors);
        if (Object.hasOwn(armMeta, "toolLabel")) {
          checkAnonLabel(armMeta.toolLabel, `${armPath}.toolLabel`, errors);
        }
        if (Object.hasOwn(armMeta, "pinnedVersion")) {
          checkAnonLabel(armMeta.pinnedVersion, `${armPath}.pinnedVersion`, errors);
        }
      }
    }
  }

  const seenAppSetups = new Set();
  const appSetupStatusByKey = new Map();
  if (Object.hasOwn(input, "appSetups")) {
    if (!Array.isArray(input.appSetups)) {
      errors.push("runs.appSetups: must be an array.");
    } else {
      for (let i = 0; i < input.appSetups.length; i++) {
        const entry = input.appSetups[i];
        const path = `runs.appSetups[${i}]`;
        if (!isPlainObject(entry)) {
          errors.push(`${path}: must be a plain JSON object.`);
          continue;
        }
        checkExactKeys(entry, APP_SETUP_KEYS, path, errors);

        const validApp =
          Object.hasOwn(entry, "appLabel") &&
          checkAnonLabel(entry.appLabel, `${path}.appLabel`, errors);
        if (validApp && !corpusValidation.apps.has(entry.appLabel)) {
          errors.push(`${path}.appLabel: unknown appLabel not present in corpus.`);
        }
        const validArm =
          Object.hasOwn(entry, "arm") &&
          checkEnum(entry.arm, VALID_ARMS, `${path}.arm`, errors);
        if (validApp && validArm) {
          const key = `${entry.appLabel}::${entry.arm}`;
          if (seenAppSetups.has(key)) {
            errors.push(`${path}: duplicate appSetup entry for (appLabel, arm).`);
          }
          seenAppSetups.add(key);
        }

        const validStatus =
          Object.hasOwn(entry, "status") &&
          checkEnum(entry.status, VALID_APP_SETUP_STATUSES, `${path}.status`, errors);
        if (validApp && validArm && validStatus) {
          const key = `${entry.appLabel}::${entry.arm}`;
          if (!appSetupStatusByKey.has(key)) {
            appSetupStatusByKey.set(key, entry.status);
          }
        }

        if (Object.hasOwn(entry, "prerequisiteSeconds")) {
          checkNonNegativeNumber(entry.prerequisiteSeconds, `${path}.prerequisiteSeconds`, errors, {
            allowNull: true,
          });
        }
        let allSetupTimingsNumeric = true;
        for (const field of SETUP_TIMING_FIELDS) {
          if (Object.hasOwn(entry, field)) {
            const ok = checkNonNegativeNumber(entry[field], `${path}.${field}`, errors, {
              allowNull: validStatus ? entry.status !== "verified" : true,
            });
            if (!ok || typeof entry[field] !== "number") allSetupTimingsNumeric = false;
          } else {
            allSetupTimingsNumeric = false;
          }
        }
        if (allSetupTimingsNumeric) {
          const rawSum =
            entry.installSeconds +
            entry.ruleReviewSeconds +
            entry.fixtureSetupSeconds +
            entry.executionSeconds;
          if (!Number.isFinite(rawSum)) {
            errors.push(`${path}: setup timing total must be a finite number.`);
          }
        }
        const validVerified =
          Object.hasOwn(entry, "verifiedAccessResult") &&
          checkBoolean(entry, "verifiedAccessResult", path, errors);
        const validStaticOnly =
          Object.hasOwn(entry, "staticOnly") &&
          checkBoolean(entry, "staticOnly", path, errors);

        if (validStatus && entry.status === "verified") {
          if (validVerified && entry.verifiedAccessResult !== true) {
            errors.push(`${path}.verifiedAccessResult: must be true when status is "verified".`);
          }
          if (validStaticOnly && entry.staticOnly !== false) {
            errors.push(`${path}.staticOnly: must be false when status is "verified".`);
          }
        } else if (validStatus && validVerified && entry.verifiedAccessResult === true) {
          errors.push(`${path}.verifiedAccessResult: must be false unless status is "verified".`);
        }
      }
    }
  }

  const seenTrialLabels = new Set();
  const seenTaskArmPairs = new Set();
  if (Object.hasOwn(input, "trials")) {
    if (!Array.isArray(input.trials)) {
      errors.push("runs.trials: must be an array.");
    } else {
      for (let i = 0; i < input.trials.length; i++) {
        const trial = input.trials[i];
        const path = `runs.trials[${i}]`;
        if (!isPlainObject(trial)) {
          errors.push(`${path}: must be a plain JSON object.`);
          continue;
        }
        checkExactKeys(trial, TRIAL_KEYS, path, errors);

        const validTrialLabel =
          Object.hasOwn(trial, "trialLabel") &&
          checkAnonLabel(trial.trialLabel, `${path}.trialLabel`, errors);
        if (validTrialLabel) {
          if (seenTrialLabels.has(trial.trialLabel)) {
            errors.push(`${path}.trialLabel: duplicate trialLabel.`);
          }
          seenTrialLabels.add(trial.trialLabel);
        }

        const validTask =
          Object.hasOwn(trial, "taskLabel") &&
          checkAnonLabel(trial.taskLabel, `${path}.taskLabel`, errors);
        const corpusTask = validTask ? corpusValidation.tasks.get(trial.taskLabel) : null;
        if (validTask && !corpusTask) {
          errors.push(`${path}.taskLabel: unknown taskLabel not present in corpus.`);
        }

        const validArm =
          Object.hasOwn(trial, "arm") &&
          checkEnum(trial.arm, VALID_ARMS, `${path}.arm`, errors);
        if (validTask && validArm) {
          const pairKey = `${trial.taskLabel}::${trial.arm}`;
          if (seenTaskArmPairs.has(pairKey)) {
            errors.push(`${path}: duplicate trial entry for (taskLabel, arm).`);
          }
          seenTaskArmPairs.add(pairKey);
        }

        const validStatus =
          Object.hasOwn(trial, "status") &&
          checkEnum(trial.status, VALID_TRIAL_STATUSES, `${path}.status`, errors);

        const validVerdictField = Object.hasOwn(trial, "observedVerdict");
        if (validVerdictField) {
          if (validStatus && trial.status === "observed") {
            checkEnum(trial.observedVerdict, VALID_VERDICTS, `${path}.observedVerdict`, errors);
          } else if (trial.observedVerdict !== null) {
            errors.push(`${path}.observedVerdict: must be null unless status is "observed".`);
          }
        }

        const validAccessLayer =
          Object.hasOwn(trial, "verifiedAccessLayer") &&
          checkBoolean(trial, "verifiedAccessLayer", path, errors);
        const validStaticOnly =
          Object.hasOwn(trial, "staticOnly") &&
          checkBoolean(trial, "staticOnly", path, errors);

        if (
          validStatus &&
          trial.status === "observed" &&
          validStaticOnly &&
          trial.staticOnly === true &&
          validAccessLayer &&
          trial.verifiedAccessLayer === true
        ) {
          errors.push(`${path}.verifiedAccessLayer: cannot be true when staticOnly is true.`);
        }

        if (corpusTask && validArm && validStatus && trial.status === "observed") {
          const setupStatus = appSetupStatusByKey.get(`${corpusTask.appLabel}::${trial.arm}`);
          if (setupStatus !== undefined && setupStatus !== "verified") {
            errors.push(
              `${path}.status: cannot be "observed" when appSetup for (appLabel, arm) is not "verified".`,
            );
          }
        }

        const validExpectationSeconds =
          Object.hasOwn(trial, "expectationSeconds") &&
          checkNonNegativeNumber(trial.expectationSeconds, `${path}.expectationSeconds`, errors, {
            allowNull: true,
          });
        const validFixtureSeconds =
          Object.hasOwn(trial, "fixtureSeconds") &&
          checkNonNegativeNumber(trial.fixtureSeconds, `${path}.fixtureSeconds`, errors, {
            allowNull: true,
          });
        if (
          validExpectationSeconds &&
          validFixtureSeconds &&
          typeof trial.expectationSeconds === "number" &&
          typeof trial.fixtureSeconds === "number" &&
          !Number.isFinite(trial.expectationSeconds + trial.fixtureSeconds)
        ) {
          errors.push(`${path}: task setup timing total must be a finite number.`);
        }

        const validFixVerified =
          Object.hasOwn(trial, "fixVerified") &&
          checkBoolean(trial, "fixVerified", path, errors);
        if (Object.hasOwn(trial, "timeToVerifiedFixSeconds")) {
          if (validFixVerified && trial.fixVerified === true) {
            checkNonNegativeNumber(
              trial.timeToVerifiedFixSeconds,
              `${path}.timeToVerifiedFixSeconds`,
              errors,
              { allowNull: false },
            );
          } else if (trial.timeToVerifiedFixSeconds !== null) {
            errors.push(`${path}.timeToVerifiedFixSeconds: must be null when fixVerified is false.`);
          }
        }

        if (validFixVerified && trial.fixVerified === true) {
          if (validStatus && trial.status !== "observed") {
            errors.push(`${path}.fixVerified: cannot be true unless status is "observed".`);
          }
          if (validVerdictField && trial.observedVerdict !== "fail") {
            errors.push(`${path}.fixVerified: cannot be true unless observedVerdict is "fail".`);
          }
          if (validAccessLayer && trial.verifiedAccessLayer !== true) {
            errors.push(`${path}.fixVerified: cannot be true when verifiedAccessLayer is false.`);
          }
          if (validStaticOnly && trial.staticOnly !== false) {
            errors.push(`${path}.fixVerified: cannot be true when staticOnly is true.`);
          }
          if (corpusTask && corpusTask.caseKind !== "seeded-regression") {
            errors.push(`${path}.fixVerified: cannot be true for a clean control task.`);
          }
        }

        if (Object.hasOwn(trial, "commands")) {
          checkNonNegativeInt(trial.commands, `${path}.commands`, errors);
        }
        if (Object.hasOwn(trial, "retries")) {
          checkNonNegativeInt(trial.retries, `${path}.retries`, errors);
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return { ok: true, runs: input };
}

function computeAppSetupTotalSeconds(setup) {
  if (!setup) return null;
  for (const field of SETUP_TIMING_FIELDS) {
    if (typeof setup[field] !== "number") return null;
  }
  const total =
    setup.installSeconds +
    setup.ruleReviewSeconds +
    setup.fixtureSetupSeconds +
    setup.executionSeconds;
  return Number.isFinite(total) ? total : null;
}

function computeTaskSetupSeconds(trial) {
  if (!trial) return null;
  if (typeof trial.expectationSeconds !== "number" || typeof trial.fixtureSeconds !== "number") {
    return null;
  }
  const total = trial.expectationSeconds + trial.fixtureSeconds;
  return Number.isFinite(total) ? total : null;
}

function classifyTrial(corpusTask, trial) {
  if (!trial) {
    return {
      effectiveStatus: "missing",
      downgradeReason: null,
      score: null,
      taskSetupSeconds: null,
    };
  }
  const taskSetupSeconds = computeTaskSetupSeconds(trial);
  if (trial.status !== "observed") {
    return {
      effectiveStatus: trial.status,
      downgradeReason: null,
      score: null,
      taskSetupSeconds,
    };
  }
  if (trial.staticOnly === true) {
    return {
      effectiveStatus: "incomplete",
      downgradeReason: "static-only-not-counted",
      score: null,
      taskSetupSeconds,
    };
  }
  if (trial.verifiedAccessLayer !== true) {
    return {
      effectiveStatus: "incomplete",
      downgradeReason: "access-layer-unverified",
      score: null,
      taskSetupSeconds,
    };
  }
  if (corpusTask.caseKind === "clean") {
    return {
      effectiveStatus: "observed",
      downgradeReason: null,
      score: trial.observedVerdict === "pass" ? "clean-pass" : "false-positive",
      taskSetupSeconds,
    };
  }
  return {
    effectiveStatus: "observed",
    downgradeReason: null,
    score: trial.observedVerdict === "fail" ? "detected-regression" : "missed-regression",
    taskSetupSeconds,
  };
}

function summarizeArmSetup(appLabels, setupByKey, arm) {
  const counts = {
    expectedApps: appLabels.length,
    verified: 0,
    metWithinTarget: 0,
    incomplete: 0,
    unsupported: 0,
    missing: 0,
    error: 0,
  };
  const prerequisiteTimes = [];
  const installTimes = [];
  const ruleReviewTimes = [];
  const fixtureSetupTimes = [];
  const executionTimes = [];
  const totalInScopeTimes = [];
  const apps = [];

  for (const appLabel of appLabels) {
    const setup = setupByKey.get(`${appLabel}::${arm}`) ?? null;
    if (!setup) {
      counts.missing++;
      apps.push({
        appLabel,
        status: "missing",
        prerequisiteSeconds: null,
        totalSetupToFirstResultSeconds: null,
        withinTarget: false,
      });
      continue;
    }

    counts[setup.status]++;
    if (typeof setup.prerequisiteSeconds === "number") {
      prerequisiteTimes.push(setup.prerequisiteSeconds);
    }
    if (typeof setup.installSeconds === "number") installTimes.push(setup.installSeconds);
    if (typeof setup.ruleReviewSeconds === "number") ruleReviewTimes.push(setup.ruleReviewSeconds);
    if (typeof setup.fixtureSetupSeconds === "number") {
      fixtureSetupTimes.push(setup.fixtureSetupSeconds);
    }
    if (typeof setup.executionSeconds === "number") executionTimes.push(setup.executionSeconds);

    const rawTotal = computeAppSetupTotalSeconds(setup);
    const total = rawTotal === null ? null : round(rawTotal, 2);
    const withinTarget =
      setup.status === "verified" &&
      rawTotal !== null &&
      rawTotal < TARGET_MAX_ELAPSED_SECONDS;
    if (setup.status === "verified" && rawTotal !== null) {
      totalInScopeTimes.push(rawTotal);
    }
    if (withinTarget) counts.metWithinTarget++;

    apps.push({
      appLabel,
      status: setup.status,
      prerequisiteSeconds: setup.prerequisiteSeconds,
      totalSetupToFirstResultSeconds: total,
      withinTarget,
    });
  }

  let status = "incomplete-sample";
  if (
    appLabels.length >= TARGET_REQUIRED_SAMPLE &&
    counts.missing === 0 &&
    counts.incomplete === 0 &&
    counts.error === 0
  ) {
    status = counts.metWithinTarget >= TARGET_REQUIRED_MET ? "met" : "not-met";
  }

  return {
    target: {
      requiredSample: TARGET_REQUIRED_SAMPLE,
      requiredMet: TARGET_REQUIRED_MET,
      maxSeconds: TARGET_MAX_ELAPSED_SECONDS,
      status,
    },
    counts,
    prerequisiteSeconds: summarizeNumeric(prerequisiteTimes, 2),
    breakdownSeconds: {
      install: summarizeNumeric(installTimes, 2),
      ruleReview: summarizeNumeric(ruleReviewTimes, 2),
      fixtureSetup: summarizeNumeric(fixtureSetupTimes, 2),
      execution: summarizeNumeric(executionTimes, 2),
      totalInScopeVerified: summarizeNumeric(totalInScopeTimes, 2),
    },
    apps,
  };
}

function summarizeArmTasks(corpusTasks, classifiedByKey, trialByKey, arm) {
  const counts = {
    expectedTasks: corpusTasks.length,
    expectedClean: 0,
    expectedSeededRegressions: 0,
    observed: 0,
    incomplete: 0,
    unsupported: 0,
    missing: 0,
    error: 0,
    downgradedStaticOrUnverified: 0,
    cleanPassed: 0,
    falsePositives: 0,
    detectedRegressions: 0,
    missedRegressions: 0,
    verifiedFixes: 0,
    unverifiedSeededRegressions: 0,
  };

  const expectationTimes = [];
  const fixtureTimes = [];
  const taskSetupTimes = [];
  const verifiedFixTimes = [];
  const commandsList = [];
  const retriesList = [];

  for (const task of corpusTasks) {
    if (task.caseKind === "clean") counts.expectedClean++;
    else counts.expectedSeededRegressions++;

    const key = `${task.taskLabel}::${arm}`;
    const trial = trialByKey.get(key) ?? null;
    const classified = classifiedByKey.get(key);

    counts[classified.effectiveStatus]++;
    if (classified.downgradeReason !== null) counts.downgradedStaticOrUnverified++;

    if (classified.score === "clean-pass") counts.cleanPassed++;
    else if (classified.score === "false-positive") counts.falsePositives++;
    else if (classified.score === "detected-regression") counts.detectedRegressions++;
    else if (classified.score === "missed-regression") counts.missedRegressions++;

    if (task.caseKind === "seeded-regression") {
      if (trial && trial.fixVerified === true && classified.effectiveStatus === "observed") {
        counts.verifiedFixes++;
        verifiedFixTimes.push(trial.timeToVerifiedFixSeconds);
      } else {
        counts.unverifiedSeededRegressions++;
      }
    }

    if (trial) {
      if (classified.downgradeReason === null) {
        if (typeof trial.expectationSeconds === "number") expectationTimes.push(trial.expectationSeconds);
        if (typeof trial.fixtureSeconds === "number") fixtureTimes.push(trial.fixtureSeconds);
        if (typeof classified.taskSetupSeconds === "number") {
          taskSetupTimes.push(classified.taskSetupSeconds);
        }
      }
      commandsList.push(trial.commands);
      retriesList.push(trial.retries);
    }
  }

  return {
    counts,
    setupSeconds: {
      expectation: summarizeNumeric(expectationTimes, 2),
      fixture: summarizeNumeric(fixtureTimes, 2),
      total: summarizeNumeric(taskSetupTimes, 2),
    },
    timeToVerifiedFixSeconds: summarizeNumeric(verifiedFixTimes, 2),
    commands: summarizeNumeric(commandsList, 1),
    retries: summarizeNumeric(retriesList, 1),
  };
}

function compareArmPair(corpusTasks, classifiedByKey, trialByKey, leftArm, rightArm) {
  const counts = {
    expectedTasks: corpusTasks.length,
    bothObserved: 0,
    missingPair: 0,
    incompletePair: 0,
    errorPair: 0,
    unsupportedLeftOnly: 0,
    unsupportedRightOnly: 0,
    bothUnsupported: 0,
    cleanBothPassed: 0,
    cleanLeftOnlyFalsePositive: 0,
    cleanRightOnlyFalsePositive: 0,
    cleanBothFalsePositive: 0,
    regressionBothDetected: 0,
    regressionLeftOnlyDetected: 0,
    regressionRightOnlyDetected: 0,
    regressionBothMissed: 0,
    regressionLeftDetectedRightUnsupported: 0,
    regressionRightDetectedLeftUnsupported: 0,
    seededRegressionsExpected: 0,
    pairedVerifiedFixes: 0,
  };

  const leftSetupPaired = [];
  const rightSetupPaired = [];
  const leftFixPaired = [];
  const rightFixPaired = [];
  const pairs = [];

  for (const task of corpusTasks) {
    if (task.caseKind === "seeded-regression") counts.seededRegressionsExpected++;

    const leftKey = `${task.taskLabel}::${leftArm}`;
    const rightKey = `${task.taskLabel}::${rightArm}`;
    const left = classifiedByKey.get(leftKey);
    const right = classifiedByKey.get(rightKey);
    const leftTrial = trialByKey.get(leftKey) ?? null;
    const rightTrial = trialByKey.get(rightKey) ?? null;

    let pairStatus;
    if (left.effectiveStatus === "missing" || right.effectiveStatus === "missing") {
      pairStatus = "missing-pair";
      counts.missingPair++;
    } else if (left.effectiveStatus === "incomplete" || right.effectiveStatus === "incomplete") {
      pairStatus = "incomplete-pair";
      counts.incompletePair++;
    } else if (left.effectiveStatus === "error" || right.effectiveStatus === "error") {
      pairStatus = "error-pair";
      counts.errorPair++;
    } else if (left.effectiveStatus === "unsupported" && right.effectiveStatus === "unsupported") {
      pairStatus = "both-unsupported";
      counts.bothUnsupported++;
    } else if (left.effectiveStatus === "unsupported") {
      pairStatus = "unsupported-left-only";
      counts.unsupportedLeftOnly++;
      if (right.score === "detected-regression") counts.regressionRightDetectedLeftUnsupported++;
    } else if (right.effectiveStatus === "unsupported") {
      pairStatus = "unsupported-right-only";
      counts.unsupportedRightOnly++;
      if (left.score === "detected-regression") counts.regressionLeftDetectedRightUnsupported++;
    } else {
      pairStatus = "both-observed";
      counts.bothObserved++;

      if (task.caseKind === "clean") {
        if (left.score === "clean-pass" && right.score === "clean-pass") counts.cleanBothPassed++;
        else if (left.score === "false-positive" && right.score === "clean-pass") {
          counts.cleanLeftOnlyFalsePositive++;
        } else if (left.score === "clean-pass" && right.score === "false-positive") {
          counts.cleanRightOnlyFalsePositive++;
        } else counts.cleanBothFalsePositive++;
      } else {
        if (left.score === "detected-regression" && right.score === "detected-regression") {
          counts.regressionBothDetected++;
        } else if (left.score === "detected-regression" && right.score === "missed-regression") {
          counts.regressionLeftOnlyDetected++;
        } else if (left.score === "missed-regression" && right.score === "detected-regression") {
          counts.regressionRightOnlyDetected++;
        } else counts.regressionBothMissed++;
      }

      if (
        typeof left.taskSetupSeconds === "number" &&
        typeof right.taskSetupSeconds === "number"
      ) {
        leftSetupPaired.push(left.taskSetupSeconds);
        rightSetupPaired.push(right.taskSetupSeconds);
      }

      if (
        task.caseKind === "seeded-regression" &&
        leftTrial?.fixVerified === true &&
        rightTrial?.fixVerified === true
      ) {
        counts.pairedVerifiedFixes++;
        leftFixPaired.push(leftTrial.timeToVerifiedFixSeconds);
        rightFixPaired.push(rightTrial.timeToVerifiedFixSeconds);
      }
    }

    pairs.push({
      taskLabel: task.taskLabel,
      caseKind: task.caseKind,
      pairStatus,
      [leftArm]: {
        status: left.effectiveStatus,
        score: left.score,
        downgradeReason: left.downgradeReason,
      },
      [rightArm]: {
        status: right.effectiveStatus,
        score: right.score,
        downgradeReason: right.downgradeReason,
      },
    });
  }

  const hasGap = counts.missingPair > 0 || counts.incompletePair > 0 || counts.errorPair > 0;
  const hasUnsupported =
    counts.unsupportedLeftOnly > 0 || counts.unsupportedRightOnly > 0 || counts.bothUnsupported > 0;

  let status = "complete";
  if (hasGap) status = "incomplete";
  else if (hasUnsupported) status = "partial-unsupported";

  const leftSetupStats = summarizeNumeric(leftSetupPaired, 2);
  const rightSetupStats = summarizeNumeric(rightSetupPaired, 2);
  const leftFixStats = summarizeNumeric(leftFixPaired, 2);
  const rightFixStats = summarizeNumeric(rightFixPaired, 2);

  const setupCoverageEquivalent =
    !hasGap && !hasUnsupported && leftSetupPaired.length === corpusTasks.length && corpusTasks.length > 0;
  const fixTimeCoverageEquivalent =
    !hasGap &&
    !hasUnsupported &&
    counts.seededRegressionsExpected > 0 &&
    counts.pairedVerifiedFixes === counts.seededRegressionsExpected;

  return {
    leftArm,
    rightArm,
    status,
    counts,
    leftCaughtWhereRightMissedOrUnsupported:
      counts.regressionLeftOnlyDetected + counts.regressionLeftDetectedRightUnsupported,
    setupCoverageEquivalent,
    fixTimeCoverageEquivalent,
    // Negative delta favors leftArm.
    deltaMedianTaskSetupSeconds: setupCoverageEquivalent
      ? round(leftSetupStats.median - rightSetupStats.median, 2)
      : null,
    deltaMedianVerifiedFixSeconds: fixTimeCoverageEquivalent
      ? round(leftFixStats.median - rightFixStats.median, 2)
      : null,
    pairs,
  };
}

function evaluateMilestoneGate({ corpusApps, corpusTasks, runs, arms, paired }) {
  const incompleteReasons = [];
  const failureReasons = [];

  if (corpusApps.length < TARGET_REQUIRED_SAMPLE) {
    incompleteReasons.push(
      `Only ${corpusApps.length} of ${TARGET_REQUIRED_SAMPLE} required apps in corpus.`,
    );
  }
  let appsMissingCleanOrRegression = 0;
  for (const appLabel of corpusApps) {
    const appTasks = corpusTasks.filter((t) => t.appLabel === appLabel);
    const hasClean = appTasks.some((t) => t.caseKind === "clean");
    const hasSeeded = appTasks.some((t) => t.caseKind === "seeded-regression");
    if (!hasClean || !hasSeeded) {
      appsMissingCleanOrRegression++;
    }
  }
  if (appsMissingCleanOrRegression > 0) {
    incompleteReasons.push(
      `${appsMissingCleanOrRegression} corpus app(s) lack both a clean control and a seeded-regression task.`,
    );
  }
  if (runs.environment.isolationConfirmed !== true) {
    incompleteReasons.push("Environment isolation is not confirmed.");
  }

  for (const arm of ARMS) {
    const armSetupCounts = arms[arm].setup.counts;
    if (armSetupCounts.missing > 0) {
      incompleteReasons.push(`${arm} has ${armSetupCounts.missing} missing app setup record(s).`);
    }
    if (armSetupCounts.incomplete > 0) {
      incompleteReasons.push(
        `${arm} has ${armSetupCounts.incomplete} incomplete app setup record(s).`,
      );
    }
    if (armSetupCounts.error > 0) {
      incompleteReasons.push(`${arm} has ${armSetupCounts.error} errored app setup record(s).`);
    }
  }

  const lgSetup = arms.luregate.setup;
  const lgTasks = arms.luregate.tasks;
  if (lgTasks.counts.missing > 0) {
    incompleteReasons.push(`Luregate has ${lgTasks.counts.missing} missing task result(s).`);
  }
  if (lgTasks.counts.incomplete > 0) {
    incompleteReasons.push(`Luregate has ${lgTasks.counts.incomplete} incomplete task result(s).`);
  }
  if (lgTasks.counts.error > 0) {
    incompleteReasons.push(`Luregate has ${lgTasks.counts.error} errored task result(s).`);
  }

  const vsDirect = paired.luregateVsDirect;
  if (vsDirect.status === "incomplete") {
    incompleteReasons.push(
      "Paired comparison luregate vs direct is incomplete (missing, incomplete, or error pairs).",
    );
  }
  const vsCombined = paired.luregateVsCombined;
  if (vsCombined.status === "incomplete") {
    incompleteReasons.push(
      "Paired comparison luregate vs combined is incomplete (missing, incomplete, or error pairs).",
    );
  }

  if (lgSetup.target.status === "not-met") {
    failureReasons.push(
      `Luregate setup target not met (${lgSetup.counts.metWithinTarget}/${lgSetup.counts.expectedApps} within ${TARGET_MAX_ELAPSED_SECONDS}s).`,
    );
  }
  if (lgTasks.counts.unsupported > 0) {
    failureReasons.push(`Luregate has ${lgTasks.counts.unsupported} unsupported task(s).`);
  }
  if (lgTasks.counts.missedRegressions > 0) {
    failureReasons.push(
      `Luregate missed ${lgTasks.counts.missedRegressions} seeded regression(s).`,
    );
  }
  if (lgTasks.counts.falsePositives > 0) {
    failureReasons.push(
      `Luregate reported ${lgTasks.counts.falsePositives} false positive(s) on clean controls.`,
    );
  }

  const caughtExtra = vsCombined.counts.regressionLeftOnlyDetected > 0;
  const fasterVerifiedFix =
    vsCombined.fixTimeCoverageEquivalent &&
    typeof vsCombined.deltaMedianVerifiedFixSeconds === "number" &&
    vsCombined.deltaMedianVerifiedFixSeconds < 0;

  if (vsCombined.status !== "incomplete" && !caughtExtra && !fasterVerifiedFix) {
    failureReasons.push(
      "Luregate did not catch a regression missed by combined nor show a shorter median verified fix time at equivalent coverage.",
    );
  }

  let status = "criteria-met";
  if (incompleteReasons.length > 0) status = "incomplete";
  else if (failureReasons.length > 0) status = "not-met";

  return {
    status,
    adoptionClaim: false,
    selfRunOnly: true,
    scope: "read-only-milestone-1b",
    demonstratedAdvantageVsCombined: {
      caughtExtraRegression: caughtExtra,
      shorterMedianVerifiedFixAtEquivalentCoverage: fasterVerifiedFix,
    },
    incompleteReasons,
    failureReasons,
  };
}

/**
 * Validates and aggregates Milestone 1b read-access trial results against a pinned corpus.
 */
export function aggregateAccessTrials(corpusInput, runsInput) {
  const corpusCheck = validateCorpus(corpusInput);
  if (!corpusCheck.ok) {
    throw new Error(`Invalid corpus input:\n- ${corpusCheck.errors.join("\n- ")}`);
  }
  const runsCheck = validateRuns(runsInput, corpusCheck);
  if (!runsCheck.ok) {
    throw new Error(`Invalid runs input:\n- ${runsCheck.errors.join("\n- ")}`);
  }

  const { corpus, sha256, apps: appMap, tasks: taskMap } = corpusCheck;
  const { runs } = runsCheck;

  const appLabels = [...appMap.keys()].sort();
  const corpusTasks = [...taskMap.values()].sort((a, b) =>
    a.taskLabel < b.taskLabel ? -1 : a.taskLabel > b.taskLabel ? 1 : 0,
  );

  const setupByKey = new Map();
  for (const setup of runs.appSetups) {
    setupByKey.set(`${setup.appLabel}::${setup.arm}`, setup);
  }

  const trialByKey = new Map();
  const classifiedByKey = new Map();
  for (const trial of runs.trials) {
    const key = `${trial.taskLabel}::${trial.arm}`;
    trialByKey.set(key, trial);
  }
  for (const task of corpusTasks) {
    for (const arm of ARMS) {
      const key = `${task.taskLabel}::${arm}`;
      classifiedByKey.set(key, classifyTrial(task, trialByKey.get(key) ?? null));
    }
  }

  const arms = {};
  for (const arm of ARMS) {
    arms[arm] = {
      meta: runs.toolArms[arm],
      setup: summarizeArmSetup(appLabels, setupByKey, arm),
      tasks: summarizeArmTasks(corpusTasks, classifiedByKey, trialByKey, arm),
    };
  }

  const paired = {
    luregateVsDirect: compareArmPair(corpusTasks, classifiedByKey, trialByKey, "luregate", "direct"),
    luregateVsCombined: compareArmPair(
      corpusTasks,
      classifiedByKey,
      trialByKey,
      "luregate",
      "combined",
    ),
    directVsCombined: compareArmPair(corpusTasks, classifiedByKey, trialByKey, "direct", "combined"),
  };

  const milestoneGate = evaluateMilestoneGate({
    corpusApps: appLabels,
    corpusTasks,
    runs,
    arms,
    paired,
  });

  return sanitizeComparisonReport({
    schemaVersion: SCHEMA_VERSION,
    scope: "read-only-milestone-1b",
    adoptionClaim: false,
    selfRunOnly: true,
    cohort: runs.cohort,
    recordedAt: runs.recordedAt,
    corpus: {
      corpusId: corpus.corpusId,
      sha256,
      appCount: appLabels.length,
      taskCount: corpusTasks.length,
      cleanTaskCount: corpusTasks.filter((t) => t.caseKind === "clean").length,
      seededRegressionCount: corpusTasks.filter((t) => t.caseKind === "seeded-regression").length,
    },
    environment: runs.environment,
    agentMeta: runs.agentMeta,
    milestoneGate,
    arms,
    paired,
    limits: [...LIMIT_STATEMENTS],
  });
}

export function parseCliArgs(argv) {
  let help = false;
  let corpusPath = null;
  let runsPath = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--corpus") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) throw new Error("--corpus requires a file path.");
      if (corpusPath !== null) throw new Error("--corpus may only be specified once.");
      corpusPath = value;
    } else if (arg === "--runs") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) throw new Error("--runs requires a file path.");
      if (runsPath !== null) throw new Error("--runs may only be specified once.");
      runsPath = value;
    } else {
      throw new Error("Unknown or unexpected argument.");
    }
  }

  if (!help && (corpusPath === null || runsPath === null)) {
    throw new Error("Both --corpus <path> and --runs <path> are required.");
  }

  return { help, corpusPath, runsPath };
}

export function runCli(
  argv,
  io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) },
) {
  let args;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    io.err(`${err.message}\n${USAGE}\n`);
    return 2;
  }

  if (args.help) {
    io.out(`${USAGE}\n`);
    return 0;
  }

  let corpusRaw;
  let runsRaw;
  try {
    corpusRaw = readFileSync(args.corpusPath, "utf8");
    runsRaw = readFileSync(args.runsPath, "utf8");
  } catch {
    io.err("Failed to read input file(s).\n");
    return 2;
  }

  let corpusJson;
  let runsJson;
  try {
    corpusJson = JSON.parse(corpusRaw);
    runsJson = JSON.parse(runsRaw);
  } catch {
    io.err("Input file is not valid JSON.\n");
    return 2;
  }

  let summary;
  try {
    summary = aggregateAccessTrials(corpusJson, runsJson);
  } catch (err) {
    io.err(`${err.message}\n`);
    return 2;
  }

  io.out(`${JSON.stringify(summary, null, 2)}\n`);
  return summary.milestoneGate.status === "criteria-met" ? 0 : 1;
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  process.exitCode = runCli(process.argv.slice(2));
}
