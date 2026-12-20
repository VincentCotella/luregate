#!/usr/bin/env node
// Local offline aggregator for minimal, consent-gated Gate field pilot observations.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_PATH = fileURLToPath(import.meta.url);

export const SCHEMA_VERSION = "1.0.0";
export const TARGET_REQUIRED_MET = 4;
export const TARGET_REQUIRED_SAMPLE = 5;
export const TARGET_MAX_ELAPSED_SECONDS = 300;
const SMALL_SUBGROUP_THRESHOLD = 3;

const VALID_MODES = new Set(["public", "internal"]);
const VALID_COHORTS = new Set(["first-five", "additional"]);
const VALID_WORKFLOW_MODES = new Set(["solo", "agent-assisted"]);
const VALID_OUTCOMES = new Set(["completed", "abandoned"]);
const VALID_ABANDONMENT_STAGES = new Set(["setup", "execution", "interpretation", "other"]);
const VALID_FOLLOW_UP_STATUSES = new Set(["replied", "no-response", "declined", "pending"]);
const VALID_FOLLOW_UP_OUTCOMES = new Set(["ran-again", "active-in-ci", "left-unused", "removed"]);
const CONTINUED_REASON_KEYS = new Map([
  ["found-real-issue", "foundRealIssue"],
  ["clear-output", "clearOutput"],
  ["low-friction", "lowFriction"],
  ["fits-workflow", "fitsWorkflow"],
  ["confidence-check", "confidenceCheck"],
  ["other", "other"],
]);
const DISCONTINUED_REASON_KEYS = new Map([
  ["too-noisy", "tooNoisy"],
  ["limited-coverage", "limitedCoverage"],
  ["setup-friction", "setupFriction"],
  ["unclear-output", "unclearOutput"],
  ["not-needed", "notNeeded"],
  ["other", "other"],
]);
const VALID_FOLLOW_UP_CONTINUED_REASONS = new Set(CONTINUED_REASON_KEYS.keys());
const VALID_FOLLOW_UP_DISCONTINUED_REASONS = new Set(DISCONTINUED_REASON_KEYS.keys());
const CONTINUED_OUTCOMES = new Set(["ran-again", "active-in-ci"]);
const DISCONTINUED_OUTCOMES = new Set(["left-unused", "removed"]);
const VALID_REVIEW_STATUSES = new Set(["not-reviewed", "no-findings", "incomplete", "reviewed"]);
const VALID_REVIEW_PASSES = new Set(["first", "second"]);
const VALID_FINDING_CLASSIFICATIONS = new Set([
  "new-confirmed",
  "known-confirmed",
  "false-alarm",
  "accepted-risk",
  "unresolved",
]);
const VALID_WOULD_BLOCK = new Set(["yes", "no", "unsure"]);

const ROOT_KEYS = new Set(["schemaVersion", "sessions"]);
const SESSION_KEYS = new Set([
  "cohort",
  "consent",
  "workflowMode",
  "outcome",
  "abandonmentStage",
  "elapsedSeconds",
  "observerHelp",
  "firstInterpretation",
  "correctInterpretationReached",
  "followUp",
]);
const OPTIONAL_SESSION_KEYS = new Set(["maintainerReview"]);
const CONSENT_KEYS = new Set([
  "firstTimeUser",
  "participation",
  "maintainerPermission",
  "publication",
  "followUp",
]);
const INTERPRETATION_KEYS = new Set([
  "verdictCorrect",
  "whatRanCorrect",
  "unverifiedCorrect",
  "nextActionCorrect",
]);
const FOLLOW_UP_KEYS = new Set(["status", "outcomes"]);
const OPTIONAL_FOLLOW_UP_KEYS = new Set(["reasons"]);
const FOLLOW_UP_REASONS_KEYS = new Set(["continued", "discontinued"]);
const MAINTAINER_REVIEW_KEYS = new Set(["status", "findings"]);
const FINDING_KEYS = new Set(["pass", "classification", "wouldBlock"]);

export const USAGE = `Usage: node scripts/field-pilot-summary.mjs --input <path> [--internal]

Options:
  --input <path>  Path to a minimal field pilot JSON file (required)
  --internal      Allow sessions with consent.publication set to false (local only; marks output non-publishable)
  --help, -h      Show this help text`;

function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkExactKeys(obj, requiredKeys, path, errors, optionalKeys = null) {
  let ok = true;
  for (const key of Object.keys(obj)) {
    if (!requiredKeys.has(key) && !optionalKeys?.has(key)) {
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

function checkBoolean(obj, key, path, errors) {
  if (typeof obj[key] !== "boolean") {
    errors.push(`${path}.${key}: must be a boolean.`);
    return false;
  }
  return true;
}

function checkEnum(value, allowed, path, errors) {
  if (typeof value !== "string" || !allowed.has(value)) {
    errors.push(`${path}: must be one of ${[...allowed].join(", ")}.`);
    return false;
  }
  return true;
}

function validateReasonList(list, allowed, path, errors) {
  if (!Array.isArray(list)) {
    errors.push(`${path}: must be an array.`);
    return null;
  }
  const seen = new Set();
  for (let j = 0; j < list.length; j++) {
    if (checkEnum(list[j], allowed, `${path}[${j}]`, errors)) {
      if (seen.has(list[j])) {
        errors.push(`${path}[${j}]: duplicate reason.`);
      }
      seen.add(list[j]);
    }
  }
  return list.length;
}

function validateFollowUpReasons(reasons, path, validStatus, status, outcomes, errors) {
  if (!isPlainObject(reasons)) {
    errors.push(`${path}: must be a plain JSON object.`);
    return;
  }

  checkExactKeys(reasons, FOLLOW_UP_REASONS_KEYS, path, errors);

  const continuedCount = Object.hasOwn(reasons, "continued")
    ? validateReasonList(
        reasons.continued,
        VALID_FOLLOW_UP_CONTINUED_REASONS,
        `${path}.continued`,
        errors,
      )
    : null;
  const discontinuedCount = Object.hasOwn(reasons, "discontinued")
    ? validateReasonList(
        reasons.discontinued,
        VALID_FOLLOW_UP_DISCONTINUED_REASONS,
        `${path}.discontinued`,
        errors,
      )
    : null;

  if (validStatus && status !== "replied") {
    if (continuedCount !== null && continuedCount > 0) {
      errors.push(`${path}.continued: must be empty unless status is "replied".`);
    }
    if (discontinuedCount !== null && discontinuedCount > 0) {
      errors.push(`${path}.discontinued: must be empty unless status is "replied".`);
    }
    return;
  }

  if (validStatus && status === "replied" && Array.isArray(outcomes)) {
    const hasContinuedOutcome = outcomes.some((item) => CONTINUED_OUTCOMES.has(item));
    const hasDiscontinuedOutcome = outcomes.some((item) => DISCONTINUED_OUTCOMES.has(item));
    if (continuedCount !== null && continuedCount > 0 && !hasContinuedOutcome) {
      errors.push(
        `${path}.continued: must be empty unless outcomes include "ran-again" or "active-in-ci".`,
      );
    }
    if (discontinuedCount !== null && discontinuedCount > 0 && !hasDiscontinuedOutcome) {
      errors.push(
        `${path}.discontinued: must be empty unless outcomes include "left-unused" or "removed".`,
      );
    }
  }
}

function validateMaintainerReview(review, path, errors) {
  if (!isPlainObject(review)) {
    errors.push(`${path}: must be a plain JSON object.`);
    return;
  }

  checkExactKeys(review, MAINTAINER_REVIEW_KEYS, path, errors);

  const validStatus =
    Object.hasOwn(review, "status") &&
    checkEnum(review.status, VALID_REVIEW_STATUSES, `${path}.status`, errors);

  if (!Object.hasOwn(review, "findings")) {
    return;
  }

  if (!Array.isArray(review.findings)) {
    errors.push(`${path}.findings: must be an array.`);
    return;
  }

  for (let j = 0; j < review.findings.length; j++) {
    const finding = review.findings[j];
    const findingPath = `${path}.findings[${j}]`;
    if (!isPlainObject(finding)) {
      errors.push(`${findingPath}: must be a plain JSON object.`);
      continue;
    }
    checkExactKeys(finding, FINDING_KEYS, findingPath, errors);
    if (Object.hasOwn(finding, "pass")) {
      checkEnum(finding.pass, VALID_REVIEW_PASSES, `${findingPath}.pass`, errors);
    }
    if (Object.hasOwn(finding, "classification")) {
      checkEnum(
        finding.classification,
        VALID_FINDING_CLASSIFICATIONS,
        `${findingPath}.classification`,
        errors,
      );
    }
    if (Object.hasOwn(finding, "wouldBlock")) {
      checkEnum(finding.wouldBlock, VALID_WOULD_BLOCK, `${findingPath}.wouldBlock`, errors);
    }
  }

  if (validStatus) {
    if (
      (review.status === "not-reviewed" || review.status === "no-findings") &&
      review.findings.length > 0
    ) {
      errors.push(`${path}.findings: must be empty when status is "${review.status}".`);
    }
    if (review.status === "reviewed" && review.findings.length === 0) {
      errors.push(`${path}.findings: must contain at least one item when status is "reviewed".`);
    }
  }
}

function validateSession(session, index, mode, errors) {
  const path = `sessions[${index}]`;
  if (!isPlainObject(session)) {
    errors.push(`${path}: must be a plain JSON object.`);
    return;
  }

  checkExactKeys(session, SESSION_KEYS, path, errors, OPTIONAL_SESSION_KEYS);

  if (Object.hasOwn(session, "cohort")) {
    checkEnum(session.cohort, VALID_COHORTS, `${path}.cohort`, errors);
  }

  let followUpConsent = null;
  if (Object.hasOwn(session, "consent")) {
    if (!isPlainObject(session.consent)) {
      errors.push(`${path}.consent: must be a plain JSON object.`);
    } else {
      checkExactKeys(session.consent, CONSENT_KEYS, `${path}.consent`, errors);
      for (const field of CONSENT_KEYS) {
        if (!Object.hasOwn(session.consent, field)) continue;
        checkBoolean(session.consent, field, `${path}.consent`, errors);
      }
      if (session.consent.firstTimeUser === false) {
        errors.push(`${path}.consent.firstTimeUser: must be true.`);
      }
      if (session.consent.participation === false) {
        errors.push(`${path}.consent.participation: must be true.`);
      }
      if (session.consent.maintainerPermission === false) {
        errors.push(`${path}.consent.maintainerPermission: must be true.`);
      }
      if (mode === "public" && session.consent.publication === false) {
        errors.push(`${path}.consent.publication: must be true in public mode.`);
      }
      if (typeof session.consent.followUp === "boolean") {
        followUpConsent = session.consent.followUp;
      }
    }
  }

  if (Object.hasOwn(session, "workflowMode")) {
    checkEnum(session.workflowMode, VALID_WORKFLOW_MODES, `${path}.workflowMode`, errors);
  }

  const hasValidOutcome =
    Object.hasOwn(session, "outcome") &&
    checkEnum(session.outcome, VALID_OUTCOMES, `${path}.outcome`, errors);

  if (Object.hasOwn(session, "abandonmentStage")) {
    if (hasValidOutcome && session.outcome === "completed") {
      if (session.abandonmentStage !== null) {
        errors.push(`${path}.abandonmentStage: must be null when outcome is "completed".`);
      }
    } else if (hasValidOutcome && session.outcome === "abandoned") {
      checkEnum(session.abandonmentStage, VALID_ABANDONMENT_STAGES, `${path}.abandonmentStage`, errors);
    } else if (session.abandonmentStage !== null) {
      checkEnum(session.abandonmentStage, VALID_ABANDONMENT_STAGES, `${path}.abandonmentStage`, errors);
    }
  }

  if (Object.hasOwn(session, "elapsedSeconds")) {
    if (!Number.isSafeInteger(session.elapsedSeconds) || session.elapsedSeconds < 0) {
      errors.push(`${path}.elapsedSeconds: must be a non-negative safe integer.`);
    }
  }

  if (Object.hasOwn(session, "observerHelp")) {
    checkBoolean(session, "observerHelp", path, errors);
  }

  let hasCorrectFlag = false;
  if (Object.hasOwn(session, "correctInterpretationReached")) {
    hasCorrectFlag = checkBoolean(session, "correctInterpretationReached", path, errors);
    if (hasCorrectFlag && hasValidOutcome && session.outcome === "abandoned" && session.correctInterpretationReached) {
      errors.push(`${path}.correctInterpretationReached: must be false when outcome is "abandoned".`);
    }
  }

  if (Object.hasOwn(session, "firstInterpretation")) {
    const interp = session.firstInterpretation;
    if (interp === null) {
      if (hasValidOutcome && session.outcome === "completed") {
        errors.push(`${path}.firstInterpretation: cannot be null when outcome is "completed".`);
      }
    } else if (!isPlainObject(interp)) {
      errors.push(`${path}.firstInterpretation: must be a plain JSON object or null.`);
    } else {
      checkExactKeys(interp, INTERPRETATION_KEYS, `${path}.firstInterpretation`, errors);
      let allBool = true;
      let allTrue = true;
      for (const field of INTERPRETATION_KEYS) {
        if (!Object.hasOwn(interp, field)) {
          allBool = false;
          allTrue = false;
          continue;
        }
        if (!checkBoolean(interp, field, `${path}.firstInterpretation`, errors)) {
          allBool = false;
          allTrue = false;
        } else if (interp[field] !== true) {
          allTrue = false;
        }
      }
      if (allBool && allTrue && hasCorrectFlag && session.correctInterpretationReached !== true) {
        errors.push(`${path}.correctInterpretationReached: must be true when all firstInterpretation answers are true.`);
      }
    }
  }

  if (Object.hasOwn(session, "followUp")) {
    const followUp = session.followUp;
    if (!isPlainObject(followUp)) {
      errors.push(`${path}.followUp: must be a plain JSON object.`);
    } else {
      checkExactKeys(followUp, FOLLOW_UP_KEYS, `${path}.followUp`, errors, OPTIONAL_FOLLOW_UP_KEYS);
      const validStatus =
        Object.hasOwn(followUp, "status") &&
        checkEnum(followUp.status, VALID_FOLLOW_UP_STATUSES, `${path}.followUp.status`, errors);

      if (validStatus && followUpConsent !== null) {
        if (!followUpConsent && followUp.status !== "declined") {
          errors.push(`${path}.followUp.status: must be "declined" when consent.followUp is false.`);
        }
        if (followUpConsent && followUp.status === "declined") {
          errors.push(`${path}.followUp.status: cannot be "declined" when consent.followUp is true.`);
        }
      }

      if (Object.hasOwn(followUp, "outcomes")) {
        if (!Array.isArray(followUp.outcomes)) {
          errors.push(`${path}.followUp.outcomes: must be an array.`);
        } else {
          const seen = new Set();
          for (let j = 0; j < followUp.outcomes.length; j++) {
            const item = followUp.outcomes[j];
            if (checkEnum(item, VALID_FOLLOW_UP_OUTCOMES, `${path}.followUp.outcomes[${j}]`, errors)) {
              if (seen.has(item)) {
                errors.push(`${path}.followUp.outcomes[${j}]: duplicate outcome.`);
              }
              seen.add(item);
            }
          }
          if (validStatus) {
            if (followUp.status === "replied" && followUp.outcomes.length === 0) {
              errors.push(`${path}.followUp.outcomes: must contain at least one item when status is "replied".`);
            }
            if (followUp.status !== "replied" && followUp.outcomes.length > 0) {
              errors.push(`${path}.followUp.outcomes: must be empty unless status is "replied".`);
            }
          }
        }
      }

      if (Object.hasOwn(followUp, "reasons")) {
        validateFollowUpReasons(
          followUp.reasons,
          `${path}.followUp.reasons`,
          validStatus,
          followUp.status,
          followUp.outcomes,
          errors,
        );
      }
    }
  }

  if (Object.hasOwn(session, "maintainerReview")) {
    validateMaintainerReview(session.maintainerReview, `${path}.maintainerReview`, errors);
  }
}

export function validateFieldPilotInput(input, options = {}) {
  const mode = options.mode ?? "public";
  const errors = [];

  if (!VALID_MODES.has(mode)) {
    return {
      ok: false,
      mode: null,
      errors: [`options.mode: must be one of ${[...VALID_MODES].join(", ")}.`],
    };
  }

  if (!isPlainObject(input)) {
    return {
      ok: false,
      mode,
      errors: ["root: input must be a plain JSON object."],
    };
  }

  checkExactKeys(input, ROOT_KEYS, "root", errors);

  if (Object.hasOwn(input, "schemaVersion") && input.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`root.schemaVersion: must be "${SCHEMA_VERSION}".`);
  }

  if (Object.hasOwn(input, "sessions")) {
    if (!Array.isArray(input.sessions)) {
      errors.push("root.sessions: must be an array.");
    } else {
      let firstFiveCount = 0;
      for (let i = 0; i < input.sessions.length; i++) {
        validateSession(input.sessions[i], i, mode, errors);
        if (isPlainObject(input.sessions[i]) && input.sessions[i].cohort === "first-five") {
          firstFiveCount++;
        }
      }
      if (firstFiveCount > TARGET_REQUIRED_SAMPLE) {
        errors.push(`root.sessions: at most ${TARGET_REQUIRED_SAMPLE} sessions may have cohort "first-five".`);
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, mode, errors };
  }

  return { ok: true, mode, sessions: input.sessions };
}

function summarizeElapsedSeconds(values) {
  if (values.length === 0) {
    return { min: null, median: null, max: null };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return {
    min: sorted[0],
    median,
    max: sorted[sorted.length - 1],
  };
}

function meetsTarget(session) {
  return (
    session.outcome === "completed" &&
    session.correctInterpretationReached === true &&
    session.observerHelp === false &&
    session.elapsedSeconds <= TARGET_MAX_ELAPSED_SECONDS
  );
}

function summarizeCohort(sessions) {
  const abandonmentStages = {
    setup: 0,
    execution: 0,
    interpretation: 0,
    other: 0,
  };
  const workflowModes = {
    solo: 0,
    agentAssisted: 0,
  };
  const incorrectByQuestion = {
    verdict: 0,
    whatRan: 0,
    unverified: 0,
    nextAction: 0,
  };
  const followUpOutcomes = {
    ranAgain: 0,
    activeInCi: 0,
    leftUnused: 0,
    removed: 0,
  };
  const followUpReasonSessions = {
    replied: 0,
    withReasons: 0,
    withoutReasons: 0,
    withContinuedReasons: 0,
    withDiscontinuedReasons: 0,
    repliedWithContinuedOutcome: 0,
    repliedWithDiscontinuedOutcome: 0,
  };
  const followUpContinuedReasons = {
    foundRealIssue: 0,
    clearOutput: 0,
    lowFriction: 0,
    fitsWorkflow: 0,
    confidenceCheck: 0,
    other: 0,
  };
  const followUpDiscontinuedReasons = {
    tooNoisy: 0,
    limitedCoverage: 0,
    setupFriction: 0,
    unclearOutput: 0,
    notNeeded: 0,
    other: 0,
  };
  const reviewSessions = {
    total: sessions.length,
    notReviewed: 0,
    noFindings: 0,
    incomplete: 0,
    reviewed: 0,
    withFindings: 0,
  };
  const reviewFindings = {
    total: 0,
    fromReviewedSessions: 0,
    fromIncompleteSessions: 0,
    byPass: {
      first: 0,
      second: 0,
    },
    classifications: {
      newConfirmed: 0,
      knownConfirmed: 0,
      falseAlarm: 0,
      acceptedRisk: 0,
      unresolved: 0,
    },
    wouldBlock: {
      yes: 0,
      no: 0,
      unsure: 0,
    },
  };

  let completed = 0;
  let abandoned = 0;
  let observerHelp = 0;
  let correctInterpretationReached = 0;
  let withinFiveMinutesUnassisted = 0;
  let evaluated = 0;
  let unreached = 0;
  let allFourCorrect = 0;
  let replied = 0;
  let noResponse = 0;
  let declined = 0;
  let pending = 0;

  const allElapsed = [];
  const completedElapsed = [];

  for (const session of sessions) {
    allElapsed.push(session.elapsedSeconds);
    if (session.outcome === "completed") {
      completed++;
      completedElapsed.push(session.elapsedSeconds);
    } else {
      abandoned++;
      abandonmentStages[session.abandonmentStage]++;
    }

    if (session.workflowMode === "solo") workflowModes.solo++;
    else workflowModes.agentAssisted++;

    if (session.observerHelp) observerHelp++;
    if (session.correctInterpretationReached) correctInterpretationReached++;
    if (meetsTarget(session)) withinFiveMinutesUnassisted++;

    if (session.firstInterpretation === null) {
      unreached++;
    } else {
      evaluated++;
      const interp = session.firstInterpretation;
      if (!interp.verdictCorrect) incorrectByQuestion.verdict++;
      if (!interp.whatRanCorrect) incorrectByQuestion.whatRan++;
      if (!interp.unverifiedCorrect) incorrectByQuestion.unverified++;
      if (!interp.nextActionCorrect) incorrectByQuestion.nextAction++;
      if (
        interp.verdictCorrect &&
        interp.whatRanCorrect &&
        interp.unverifiedCorrect &&
        interp.nextActionCorrect
      ) {
        allFourCorrect++;
      }
    }

    if (session.followUp.status === "replied") replied++;
    else if (session.followUp.status === "no-response") noResponse++;
    else if (session.followUp.status === "declined") declined++;
    else pending++;

    for (const item of session.followUp.outcomes) {
      if (item === "ran-again") followUpOutcomes.ranAgain++;
      else if (item === "active-in-ci") followUpOutcomes.activeInCi++;
      else if (item === "left-unused") followUpOutcomes.leftUnused++;
      else if (item === "removed") followUpOutcomes.removed++;
    }

    if (session.followUp.status === "replied") {
      followUpReasonSessions.replied++;
      if (session.followUp.outcomes.some((item) => CONTINUED_OUTCOMES.has(item))) {
        followUpReasonSessions.repliedWithContinuedOutcome++;
      }
      if (session.followUp.outcomes.some((item) => DISCONTINUED_OUTCOMES.has(item))) {
        followUpReasonSessions.repliedWithDiscontinuedOutcome++;
      }

      const reasons = session.followUp.reasons;
      const continued = reasons?.continued ?? [];
      const discontinued = reasons?.discontinued ?? [];
      if (continued.length > 0 || discontinued.length > 0) {
        followUpReasonSessions.withReasons++;
      } else {
        followUpReasonSessions.withoutReasons++;
      }
      if (continued.length > 0) {
        followUpReasonSessions.withContinuedReasons++;
        for (const reason of continued) {
          followUpContinuedReasons[CONTINUED_REASON_KEYS.get(reason)]++;
        }
      }
      if (discontinued.length > 0) {
        followUpReasonSessions.withDiscontinuedReasons++;
        for (const reason of discontinued) {
          followUpDiscontinuedReasons[DISCONTINUED_REASON_KEYS.get(reason)]++;
        }
      }
    }

    const review = session.maintainerReview;
    if (!review || review.status === "not-reviewed") {
      reviewSessions.notReviewed++;
    } else if (review.status === "no-findings") {
      reviewSessions.noFindings++;
    } else if (review.status === "incomplete") {
      reviewSessions.incomplete++;
    } else {
      reviewSessions.reviewed++;
    }

    if (review && review.findings.length > 0) {
      reviewSessions.withFindings++;
      for (const finding of review.findings) {
        reviewFindings.total++;
        if (review.status === "reviewed") reviewFindings.fromReviewedSessions++;
        else reviewFindings.fromIncompleteSessions++;

        if (finding.pass === "first") reviewFindings.byPass.first++;
        else reviewFindings.byPass.second++;

        if (finding.classification === "new-confirmed") {
          reviewFindings.classifications.newConfirmed++;
        } else if (finding.classification === "known-confirmed") {
          reviewFindings.classifications.knownConfirmed++;
        } else if (finding.classification === "false-alarm") {
          reviewFindings.classifications.falseAlarm++;
        } else if (finding.classification === "accepted-risk") {
          reviewFindings.classifications.acceptedRisk++;
        } else {
          reviewFindings.classifications.unresolved++;
        }

        if (finding.wouldBlock === "yes") reviewFindings.wouldBlock.yes++;
        else if (finding.wouldBlock === "no") reviewFindings.wouldBlock.no++;
        else reviewFindings.wouldBlock.unsure++;
      }
    }
  }

  return {
    total: sessions.length,
    completed,
    abandoned,
    abandonmentStages,
    observerHelp,
    correctInterpretationReached,
    withinFiveMinutesUnassisted,
    workflowModes,
    elapsedSeconds: {
      all: summarizeElapsedSeconds(allElapsed),
      completed: summarizeElapsedSeconds(completedElapsed),
    },
    firstInterpretation: {
      evaluated,
      unreached,
      allFourCorrect,
      incorrectByQuestion,
    },
    followUp: {
      total: sessions.length,
      replied,
      noResponse,
      declined,
      pending,
      outcomes: followUpOutcomes,
      reasons: {
        sessions: followUpReasonSessions,
        continued: followUpContinuedReasons,
        discontinued: followUpDiscontinuedReasons,
      },
    },
    maintainerReview: {
      sessions: reviewSessions,
      findings: reviewFindings,
    },
  };
}

export function summarizeFieldPilot(input, options = {}) {
  const validation = validateFieldPilotInput(input, options);
  if (!validation.ok) {
    throw new Error(`Invalid field pilot input:\n- ${validation.errors.join("\n- ")}`);
  }

  const { mode, sessions } = validation;
  const firstFiveSessions = sessions.filter((s) => s.cohort === "first-five");
  const additionalSessions = sessions.filter((s) => s.cohort === "additional");

  const firstFive = summarizeCohort(firstFiveSessions);
  const additional = summarizeCohort(additionalSessions);

  const missingSessions = Math.max(0, TARGET_REQUIRED_SAMPLE - firstFive.total);
  let targetStatus = "unverified";
  if (firstFive.total === TARGET_REQUIRED_SAMPLE) {
    targetStatus =
      firstFive.withinFiveMinutesUnassisted >= TARGET_REQUIRED_MET ? "met" : "not-met";
  }

  const publicationConsented = sessions.filter((s) => s.consent.publication).length;
  const publicationDeclined = sessions.length - publicationConsented;
  const followUpConsented = sessions.filter((s) => s.consent.followUp).length;
  const followUpDeclined = sessions.length - followUpConsented;

  const warnings = [];
  if (mode === "internal") {
    warnings.push(
      publicationDeclined > 0
        ? "Internal summary only: contains sessions without publication consent; do not publish."
        : "Internal summary mode requested; output is marked non-publishable.",
    );
  }
  if (firstFive.total < TARGET_REQUIRED_SAMPLE) {
    warnings.push(
      `Only ${firstFive.total} of ${TARGET_REQUIRED_SAMPLE} first-five sessions are included; the 4/5 target remains unverified.`,
    );
  }
  if (mode === "public" && sessions.length > 0) {
    const smallSolo = firstFive.workflowModes.solo > 0 && firstFive.workflowModes.solo < SMALL_SUBGROUP_THRESHOLD;
    const smallAgent =
      firstFive.workflowModes.agentAssisted > 0 && firstFive.workflowModes.agentAssisted < SMALL_SUBGROUP_THRESHOLD;
    if (smallSolo || smallAgent) {
      warnings.push(
        "A non-zero workflow mode bucket in the first-five cohort has fewer than 3 sessions; avoid publishing identifying subgroup breakdowns.",
      );
    }
    const hasSmallReason =
      Object.values(firstFive.followUp.reasons.continued).some(
        (count) => count > 0 && count < SMALL_SUBGROUP_THRESHOLD,
      ) ||
      Object.values(firstFive.followUp.reasons.discontinued).some(
        (count) => count > 0 && count < SMALL_SUBGROUP_THRESHOLD,
      );
    if (hasSmallReason) {
      warnings.push(
        "A non-zero follow-up reason bucket in the first-five cohort has fewer than 3 sessions; avoid publishing identifying or fine cross-tabulated breakdowns.",
      );
    }
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    scope: mode,
    publishable: mode === "public",
    noFreeText: true,
    noIdentifiers: true,
    target: {
      cohort: "first-five",
      requiredMet: TARGET_REQUIRED_MET,
      requiredSample: TARGET_REQUIRED_SAMPLE,
      maxElapsedSeconds: TARGET_MAX_ELAPSED_SECONDS,
      requireNoObserverHelp: true,
      sampleSize: firstFive.total,
      missingSessions,
      met: firstFive.withinFiveMinutesUnassisted,
      status: targetStatus,
    },
    consentSummary: {
      total: sessions.length,
      firstFive: firstFive.total,
      additional: additional.total,
      publicationConsented,
      publicationDeclined,
      followUpConsented,
      followUpDeclined,
    },
    cohorts: {
      firstFive,
      additional,
    },
    warnings,
  };
}

export function parseCliArgs(argv) {
  let help = false;
  let inputPath = null;
  let mode = "public";

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--internal") {
      mode = "internal";
    } else if (arg === "--input") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("--input requires a file path.");
      }
      if (inputPath !== null) {
        throw new Error("--input may only be specified once.");
      }
      inputPath = value;
    } else {
      throw new Error(`Unknown or unexpected argument.`);
    }
  }

  if (!help && inputPath === null) {
    throw new Error("--input <path> is required.");
  }

  return { help, inputPath, mode };
}

function main() {
  let args;
  try {
    args = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }

  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }

  let raw;
  try {
    raw = readFileSync(args.inputPath, "utf8");
  } catch {
    process.stderr.write("Failed to read input file.\n");
    process.exitCode = 2;
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    process.stderr.write("Input file is not valid JSON.\n");
    process.exitCode = 2;
    return;
  }

  try {
    const summary = summarizeFieldPilot(parsed, { mode: args.mode });
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  main();
}
