import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  ARMS,
  aggregateAccessTrials,
  computeCorpusSha256,
  parseCliArgs,
  runCli,
  validateCorpus,
  validateRuns,
} from "./access-trials.mjs";

const SYNTHETIC_PROMPT_HASH = "a".repeat(64);

function makeSyntheticCorpus({ appCount = 5 } = {}) {
  const apps = [];
  for (let i = 1; i <= appCount; i++) {
    const appLabel = `app-0${i}`;
    apps.push({
      appLabel,
      ownershipModel: i <= 3 ? "personal" : "team",
      tasks: [
        {
          taskLabel: `${appLabel}-clean`,
          caseKind: "clean",
          layer: "both",
          expectedVerdict: "pass",
        },
        {
          taskLabel: `${appLabel}-reg`,
          caseKind: "seeded-regression",
          layer: i === 1 ? "api" : "both",
          expectedVerdict: "fail",
        },
      ],
    });
  }
  return {
    schemaVersion: "1.0.0",
    corpusId: "synth-m1b-read-v1",
    apps,
  };
}

function makePassingAppSetup(appLabel, arm, overrides = {}) {
  return {
    appLabel,
    arm,
    status: "verified",
    prerequisiteSeconds: 90,
    installSeconds: 40,
    ruleReviewSeconds: 50,
    fixtureSetupSeconds: 45,
    executionSeconds: 25,
    verifiedAccessResult: true,
    staticOnly: false,
    ...overrides,
  };
}

function makeObservedTrial(task, arm, overrides = {}) {
  const isRegression = task.caseKind === "seeded-regression";
  return {
    trialLabel: `tr-${task.taskLabel}-${arm}`,
    taskLabel: task.taskLabel,
    arm,
    status: "observed",
    observedVerdict: isRegression ? "fail" : "pass",
    verifiedAccessLayer: true,
    staticOnly: false,
    expectationSeconds: 20,
    fixtureSeconds: 15,
    fixVerified: isRegression,
    timeToVerifiedFixSeconds: isRegression ? 120 : null,
    commands: 3,
    retries: 0,
    ...overrides,
  };
}

function makeSyntheticRuns(corpus, overrides = {}) {
  const tasks = corpus.apps.flatMap((a) => a.tasks);
  return {
    schemaVersion: "1.0.0",
    corpusId: corpus.corpusId,
    corpusSha256: computeCorpusSha256(corpus),
    recordedAt: "2026-12-21T10:00:00Z",
    selfRunOnly: true,
    cohort: "scripted",
    agentMeta: null,
    environment: {
      osLabel: "linux-x64",
      runtimeLabel: "node-22",
      isolationConfirmed: true,
    },
    toolArms: {
      luregate: { toolLabel: "luregate", pinnedVersion: "0.1.0" },
      direct: { toolLabel: "direct-tool", pinnedVersion: "0.0.1" },
      combined: { toolLabel: "combined-db-api", pinnedVersion: "0.0.1" },
    },
    appSetups: corpus.apps.flatMap((app) =>
      ARMS.map((arm) => makePassingAppSetup(app.appLabel, arm)),
    ),
    trials: tasks.flatMap((task) =>
      ARMS.map((arm) => makeObservedTrial(task, arm)),
    ),
    ...overrides,
  };
}

test("strictly validates corpus and rejects contradictions, duplicates, extra fields, and bad labels", () => {
  const valid = makeSyntheticCorpus();
  assert.equal(validateCorpus(valid).ok, true);

  assert.equal(validateCorpus(null).ok, false);
  assert.equal(validateCorpus({ ...valid, extra: true }).ok, false);

  const contradicted = makeSyntheticCorpus({ appCount: 1 });
  contradicted.apps[0].tasks[0].expectedVerdict = "fail";
  assert.match(validateCorpus(contradicted).errors.join("\n"), /must be "pass"/);

  const dupTask = makeSyntheticCorpus({ appCount: 1 });
  dupTask.apps[0].tasks[1].taskLabel = dupTask.apps[0].tasks[0].taskLabel;
  assert.match(validateCorpus(dupTask).errors.join("\n"), /duplicate taskLabel/);

  const badLabel = makeSyntheticCorpus({ appCount: 1 });
  badLabel.apps[0].appLabel = "https://example.invalid/repo";
  assert.match(validateCorpus(badLabel).errors.join("\n"), /anonymized label/);
});

test("rejects runs with wrong corpus digest, ground-truth leakage, unanonymized fields, or bad timestamps", () => {
  const corpus = makeSyntheticCorpus();
  const corpusCheck = validateCorpus(corpus);
  const runs = makeSyntheticRuns(corpus);
  assert.equal(validateRuns(runs, corpusCheck).ok, true);

  assert.match(
    validateRuns({ ...runs, corpusSha256: "b".repeat(64) }, corpusCheck).errors.join("\n"),
    /SHA-256/,
  );
  assert.match(
    validateRuns({ ...runs, corpusId: "other-corpus" }, corpusCheck).errors.join("\n"),
    /corpusId/,
  );
  assert.match(
    validateRuns({ ...runs, recordedAt: "2026-02-30T10:00:00Z" }, corpusCheck).errors.join("\n"),
    /RFC 3339/,
  );
  assert.match(
    validateRuns({ ...runs, selfRunOnly: false }, corpusCheck).errors.join("\n"),
    /selfRunOnly/,
  );

  // Attempting to embed expected ground truth inside a trial record must fail.
  const leaked = makeSyntheticRuns(corpus);
  leaked.trials[0] = { ...leaked.trials[0], caseKind: "clean", expectedVerdict: "pass" };
  assert.match(validateRuns(leaked, corpusCheck).errors.join("\n"), /unexpected field/);

  // Agent cohort requires modelLabel and promptHash; scripted rejects agentMeta.
  assert.match(
    validateRuns({ ...runs, agentMeta: { modelLabel: "m1", promptHash: SYNTHETIC_PROMPT_HASH } }, corpusCheck).errors.join("\n"),
    /must be null/,
  );
  const validAgent = makeSyntheticRuns(corpus, {
    cohort: "agent",
    agentMeta: { modelLabel: "model-synth", promptHash: SYNTHETIC_PROMPT_HASH },
  });
  assert.equal(validateRuns(validAgent, corpusCheck).ok, true);
  assert.equal(
    validateRuns({ ...validAgent, agentMeta: null }, corpusCheck).ok,
    false,
  );
});

test("blocks criteria-met on missing samples or fewer than five corpus apps", () => {
  const smallCorpus = makeSyntheticCorpus({ appCount: 4 });
  const smallRuns = makeSyntheticRuns(smallCorpus);
  const smallSummary = aggregateAccessTrials(smallCorpus, smallRuns);
  assert.equal(smallSummary.arms.luregate.setup.target.status, "incomplete-sample");
  assert.equal(smallSummary.milestoneGate.status, "incomplete");

  const fullCorpus = makeSyntheticCorpus({ appCount: 5 });
  const missingOneSetup = makeSyntheticRuns(fullCorpus);
  missingOneSetup.appSetups = missingOneSetup.appSetups.filter(
    (s) => !(s.appLabel === "app-05" && s.arm === "luregate"),
  );
  const missingSetupSummary = aggregateAccessTrials(fullCorpus, missingOneSetup);
  assert.equal(missingSetupSummary.arms.luregate.setup.counts.missing, 1);
  assert.equal(missingSetupSummary.arms.luregate.setup.target.status, "incomplete-sample");
  assert.equal(missingSetupSummary.milestoneGate.status, "incomplete");

  const missingOneTrial = makeSyntheticRuns(fullCorpus);
  missingOneTrial.trials = missingOneTrial.trials.filter(
    (t) => !(t.taskLabel === "app-05-reg" && t.arm === "combined"),
  );
  const missingTrialSummary = aggregateAccessTrials(fullCorpus, missingOneTrial);
  assert.equal(missingTrialSummary.arms.combined.tasks.counts.missing, 1);
  assert.equal(missingTrialSummary.paired.luregateVsCombined.status, "incomplete");
  assert.equal(missingTrialSummary.paired.luregateVsCombined.deltaMedianVerifiedFixSeconds, null);
  assert.equal(missingTrialSummary.milestoneGate.status, "incomplete");
});

test("distinguishes incomplete, unsupported, missing, error, and static-only downgrades separately", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  const runs = makeSyntheticRuns(corpus);

  runs.trials = runs.trials.filter((t) => !(t.taskLabel === "app-05-clean" && t.arm === "direct"));
  for (const trial of runs.trials) {
    if (trial.taskLabel === "app-01-reg" && trial.arm === "direct") {
      Object.assign(trial, {
        status: "unsupported",
        observedVerdict: null,
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    } else if (trial.taskLabel === "app-02-reg" && trial.arm === "direct") {
      Object.assign(trial, {
        status: "incomplete",
        observedVerdict: null,
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    } else if (trial.taskLabel === "app-03-reg" && trial.arm === "direct") {
      Object.assign(trial, {
        status: "error",
        observedVerdict: null,
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    } else if (trial.taskLabel === "app-04-clean" && trial.arm === "direct") {
      Object.assign(trial, {
        staticOnly: true,
        verifiedAccessLayer: false,
      });
    }
  }

  const summary = aggregateAccessTrials(corpus, runs);
  const directCounts = summary.arms.direct.tasks.counts;
  assert.equal(directCounts.missing, 1);
  assert.equal(directCounts.unsupported, 1);
  assert.equal(directCounts.incomplete, 2); // 1 explicit + 1 static-only downgrade
  assert.equal(directCounts.downgradedStaticOrUnverified, 1);
  assert.equal(directCounts.error, 1);
  assert.equal(directCounts.observed, 5);
});

test("scores false positives, missed regressions, setup breakdown, prerequisite separation, and paired deltas", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  const runs = makeSyntheticRuns(corpus);

  // Set luregate prerequisite time high to verify it is excluded from the 300s target.
  for (const setup of runs.appSetups) {
    if (setup.arm === "luregate") {
      setup.prerequisiteSeconds = 3600;
    }
    if (setup.arm === "luregate" && setup.appLabel === "app-05") {
      setup.executionSeconds = 200; // total = 40+50+45+200 = 335s (>300s), still 4/5 met.
    }
  }

  for (const trial of runs.trials) {
    // Seeded regression missed by combined, caught by luregate.
    if (trial.taskLabel === "app-01-reg" && trial.arm === "combined") {
      Object.assign(trial, {
        observedVerdict: "pass",
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    }
    // False positive on clean control for direct.
    if (trial.taskLabel === "app-02-clean" && trial.arm === "direct") {
      trial.observedVerdict = "fail";
    }
    // Faster verified fix on luregate (90s) vs combined (150s) for other regressions.
    if (trial.taskLabel.endsWith("-reg") && trial.arm === "luregate") {
      trial.timeToVerifiedFixSeconds = 90;
    }
    if (trial.taskLabel.endsWith("-reg") && trial.arm === "combined" && trial.fixVerified) {
      trial.timeToVerifiedFixSeconds = 150;
    }
  }

  const summary = aggregateAccessTrials(corpus, runs);
  assert.equal(summary.arms.luregate.setup.target.status, "met");
  assert.equal(summary.arms.luregate.setup.counts.metWithinTarget, 4);
  assert.equal(summary.arms.luregate.setup.prerequisiteSeconds.median, 3600);
  assert.equal(summary.arms.luregate.setup.breakdownSeconds.totalInScopeVerified.max, 335);

  assert.equal(summary.arms.direct.tasks.counts.falsePositives, 1);
  assert.equal(summary.arms.combined.tasks.counts.missedRegressions, 1);
  assert.equal(summary.arms.luregate.tasks.counts.missedRegressions, 0);
  assert.equal(summary.arms.luregate.tasks.counts.falsePositives, 0);
  assert.equal(summary.arms.luregate.tasks.timeToVerifiedFixSeconds.median, 90);
  assert.equal(summary.arms.luregate.tasks.setupSeconds.total.median, 35);

  const vsCombined = summary.paired.luregateVsCombined;
  assert.equal(vsCombined.status, "complete");
  assert.equal(vsCombined.counts.regressionLeftOnlyDetected, 1);
  assert.equal(vsCombined.fixTimeCoverageEquivalent, false);
  assert.equal(vsCombined.deltaMedianVerifiedFixSeconds, null);
  assert.equal(summary.milestoneGate.status, "criteria-met");
  assert.equal(summary.milestoneGate.demonstratedAdvantageVsCombined.caughtExtraRegression, true);
  assert.equal(summary.adoptionClaim, false);
  assert.equal(summary.selfRunOnly, true);
  assert.ok(summary.limits.length >= 5);
});

test("reports criteria-met when combined has equal coverage and luregate has shorter median verified fix time, and not-met on ties", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });

  // Tie scenario -> not-met
  const tieSummary = aggregateAccessTrials(corpus, makeSyntheticRuns(corpus));
  assert.equal(tieSummary.paired.luregateVsCombined.fixTimeCoverageEquivalent, true);
  assert.equal(tieSummary.paired.luregateVsCombined.deltaMedianVerifiedFixSeconds, 0);
  assert.equal(tieSummary.milestoneGate.status, "not-met");

  // Shorter median fix time scenario at equivalent coverage -> criteria-met
  const fasterRuns = makeSyntheticRuns(corpus);
  for (const trial of fasterRuns.trials) {
    if (trial.taskLabel.endsWith("-reg") && trial.arm === "luregate") {
      trial.timeToVerifiedFixSeconds = 80;
    }
    if (trial.taskLabel.endsWith("-reg") && trial.arm === "combined") {
      trial.timeToVerifiedFixSeconds = 140;
    }
  }
  const fasterSummary = aggregateAccessTrials(corpus, fasterRuns);
  assert.equal(fasterSummary.paired.luregateVsCombined.deltaMedianVerifiedFixSeconds, -60);
  assert.equal(fasterSummary.milestoneGate.status, "criteria-met");
  assert.equal(
    fasterSummary.milestoneGate.demonstratedAdvantageVsCombined
      .shorterMedianVerifiedFixAtEquivalentCoverage,
    true,
  );
});

test("CLI enforces exit codes 0, 1, and 2 cleanly on synthetic temp files", () => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-access-trials-test-"));
  try {
    const corpus = makeSyntheticCorpus({ appCount: 5 });
    const corpusPath = join(dir, "corpus.json");
    const runsTiePath = join(dir, "runs-tie.json");
    const runsPassPath = join(dir, "runs-pass.json");
    const badPath = join(dir, "bad.json");

    writeFileSync(corpusPath, JSON.stringify(corpus));
    writeFileSync(runsTiePath, JSON.stringify(makeSyntheticRuns(corpus)));

    const passRuns = makeSyntheticRuns(corpus);
    for (const trial of passRuns.trials) {
      if (trial.taskLabel.endsWith("-reg") && trial.arm === "luregate") {
        trial.timeToVerifiedFixSeconds = 75;
      }
    }
    writeFileSync(runsPassPath, JSON.stringify(passRuns));
    writeFileSync(badPath, "{not-json");

    const capture = () => {
      let out = "";
      let err = "";
      return {
        io: { out: (s) => (out += s), err: (s) => (err += s) },
        get out() {
          return out;
        },
        get err() {
          return err;
        },
      };
    };

    const help = capture();
    assert.equal(runCli(["--help"], help.io), 0);
    assert.match(help.out, /Usage:/);

    assert.throws(() => parseCliArgs(["--corpus", corpusPath]));

    const bad = capture();
    assert.equal(runCli(["--corpus", corpusPath, "--runs", badPath], bad.io), 2);

    const tie = capture();
    assert.equal(runCli(["--corpus", corpusPath, "--runs", runsTiePath], tie.io), 1);
    assert.equal(JSON.parse(tie.out).milestoneGate.status, "not-met");

    const pass = capture();
    assert.equal(runCli(["--corpus", corpusPath, "--runs", runsPassPath], pass.io), 0);
    assert.equal(JSON.parse(pass.out).milestoneGate.status, "criteria-met");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("neither unsupported controls nor a setup at exactly five minutes count as wins", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  const runs = makeSyntheticRuns(corpus);
  for (const trial of runs.trials) {
    if (trial.arm === "combined" && trial.taskLabel === "app-01-reg") {
      Object.assign(trial, {
        status: "unsupported", observedVerdict: null, fixVerified: false, timeToVerifiedFixSeconds: null,
      });
    }
  }
  assert.equal(aggregateAccessTrials(corpus, runs).milestoneGate.status, "not-met");
  for (const setup of runs.appSetups) setup.executionSeconds = 165;
  assert.equal(aggregateAccessTrials(corpus, runs).arms.luregate.setup.counts.metWithinTarget, 0);
});

test("requires clean and seeded-regression tasks for every corpus app, not only globally", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  // Remove seeded-regression from app-05 while keeping regressions on apps 01-04.
  corpus.apps[4].tasks = corpus.apps[4].tasks.filter((t) => t.caseKind !== "seeded-regression");
  const runs = makeSyntheticRuns(corpus);
  for (const trial of runs.trials) {
    if (trial.taskLabel === "app-01-reg" && trial.arm === "combined") {
      Object.assign(trial, {
        observedVerdict: "pass",
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    }
  }
  const summary = aggregateAccessTrials(corpus, runs);
  assert.equal(summary.milestoneGate.status, "incomplete");
  assert.match(
    summary.milestoneGate.incompleteReasons.join("\n"),
    /1 corpus app\(s\) lack both a clean control and a seeded-regression task/,
  );

  const missingCleanCorpus = makeSyntheticCorpus({ appCount: 5 });
  missingCleanCorpus.apps[0].tasks = missingCleanCorpus.apps[0].tasks.filter(
    (t) => t.caseKind !== "clean",
  );
  const missingCleanRuns = makeSyntheticRuns(missingCleanCorpus);
  for (const trial of missingCleanRuns.trials) {
    if (trial.taskLabel === "app-01-reg" && trial.arm === "combined") {
      Object.assign(trial, {
        observedVerdict: "pass",
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    }
  }
  assert.equal(aggregateAccessTrials(missingCleanCorpus, missingCleanRuns).milestoneGate.status, "incomplete");
});

test("blocks criteria-met on missing or errored direct/combined setups and missing direct trials", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  const makeWinningRuns = () => {
    const r = makeSyntheticRuns(corpus);
    for (const trial of r.trials) {
      if (trial.taskLabel === "app-01-reg" && trial.arm === "combined") {
        Object.assign(trial, {
          observedVerdict: "pass",
          fixVerified: false,
          timeToVerifiedFixSeconds: null,
        });
      }
    }
    return r;
  };

  // Missing direct trials
  const missingDirectTrials = makeWinningRuns();
  missingDirectTrials.trials = missingDirectTrials.trials.filter((t) => t.arm !== "direct");
  const missingDirectTrialsSummary = aggregateAccessTrials(corpus, missingDirectTrials);
  assert.equal(missingDirectTrialsSummary.paired.luregateVsDirect.status, "incomplete");
  assert.equal(missingDirectTrialsSummary.milestoneGate.status, "incomplete");

  // Missing direct setups
  const missingDirectSetups = makeWinningRuns();
  missingDirectSetups.appSetups = missingDirectSetups.appSetups.filter((s) => s.arm !== "direct");
  assert.equal(aggregateAccessTrials(corpus, missingDirectSetups).milestoneGate.status, "incomplete");

  // Missing combined setup
  const missingCombinedSetup = makeWinningRuns();
  missingCombinedSetup.appSetups = missingCombinedSetup.appSetups.filter(
    (s) => !(s.appLabel === "app-05" && s.arm === "combined"),
  );
  assert.equal(aggregateAccessTrials(corpus, missingCombinedSetup).milestoneGate.status, "incomplete");

  // Setup error on luregate with 4/5 verified < 300s must yield incomplete-sample and incomplete gate.
  const luregateSetupError = makeWinningRuns();
  for (const setup of luregateSetupError.appSetups) {
    if (setup.appLabel === "app-05" && setup.arm === "luregate") {
      Object.assign(setup, {
        status: "error",
        verifiedAccessResult: false,
        installSeconds: null,
        ruleReviewSeconds: null,
        fixtureSetupSeconds: null,
        executionSeconds: null,
      });
    }
  }
  for (const trial of luregateSetupError.trials) {
    if (trial.taskLabel.startsWith("app-05-") && trial.arm === "luregate") {
      Object.assign(trial, {
        status: "error",
        observedVerdict: null,
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    }
  }
  const setupErrorSummary = aggregateAccessTrials(corpus, luregateSetupError);
  assert.equal(setupErrorSummary.arms.luregate.setup.counts.error, 1);
  assert.equal(setupErrorSummary.arms.luregate.setup.target.status, "incomplete-sample");
  assert.equal(setupErrorSummary.milestoneGate.status, "incomplete");

  // Setup error on direct arm also blocks criteria-met.
  const directSetupError = makeWinningRuns();
  for (const setup of directSetupError.appSetups) {
    if (setup.appLabel === "app-05" && setup.arm === "direct") {
      Object.assign(setup, {
        status: "error",
        verifiedAccessResult: false,
      });
    }
  }
  for (const trial of directSetupError.trials) {
    if (trial.taskLabel.startsWith("app-05-") && trial.arm === "direct") {
      Object.assign(trial, {
        status: "error",
        observedVerdict: null,
        fixVerified: false,
        timeToVerifiedFixSeconds: null,
      });
    }
  }
  const directErrorSummary = aggregateAccessTrials(corpus, directSetupError);
  assert.equal(directErrorSummary.arms.direct.setup.target.status, "incomplete-sample");
  assert.equal(directErrorSummary.milestoneGate.status, "incomplete");
});

test("evaluates strict <300s setup target on unrounded sums before display rounding", () => {
  const corpus = makeSyntheticCorpus({ appCount: 5 });
  const runs = makeSyntheticRuns(corpus);
  for (const setup of runs.appSetups) {
    if (setup.arm !== "luregate") continue;
    // install(40) + ruleReview(50) + fixtureSetup(45) = 135
    if (setup.appLabel === "app-01") setup.executionSeconds = 164.996; // raw 299.996 < 300 (rounds to 300)
    else if (setup.appLabel === "app-02") setup.executionSeconds = 165; // raw 300 (not < 300)
    else if (setup.appLabel === "app-03") setup.executionSeconds = 165.004; // raw 300.004 (rounds to 300, not < 300)
    else if (setup.appLabel === "app-04") setup.executionSeconds = 164.999; // raw 299.999 < 300 (rounds to 300)
    else setup.executionSeconds = 200; // raw 335
  }
  const summary = aggregateAccessTrials(corpus, runs);
  const byApp = Object.fromEntries(summary.arms.luregate.setup.apps.map((a) => [a.appLabel, a]));
  assert.equal(byApp["app-01"].withinTarget, true);
  assert.equal(byApp["app-02"].withinTarget, false);
  assert.equal(byApp["app-03"].withinTarget, false);
  assert.equal(byApp["app-04"].withinTarget, true);
  assert.equal(byApp["app-05"].withinTarget, false);
  assert.equal(summary.arms.luregate.setup.counts.metWithinTarget, 2);
  assert.equal(summary.arms.luregate.setup.target.status, "not-met");
});

test("rejects contradictory setup/trial combinations and non-finite timing sums", () => {
  const corpus = makeSyntheticCorpus({ appCount: 1 });
  const corpusCheck = validateCorpus(corpus);

  // observed trial with both staticOnly: true and verifiedAccessLayer: true
  const staticAndVerified = makeSyntheticRuns(corpus);
  Object.assign(staticAndVerified.trials[0], {
    status: "observed",
    staticOnly: true,
    verifiedAccessLayer: true,
  });
  assert.match(
    validateRuns(staticAndVerified, corpusCheck).errors.join("\n"),
    /cannot be true when staticOnly is true/,
  );

  // observed trial when appSetup for same (appLabel, arm) is not verified
  for (const badStatus of ["incomplete", "unsupported", "error"]) {
    const contradictory = makeSyntheticRuns(corpus);
    Object.assign(contradictory.appSetups[0], {
      status: badStatus,
      verifiedAccessResult: false,
    });
    assert.match(
      validateRuns(contradictory, corpusCheck).errors.join("\n"),
      /cannot be "observed" when appSetup/,
    );
  }

  // Non-finite setup timing total overflow
  const setupOverflow = makeSyntheticRuns(corpus);
  Object.assign(setupOverflow.appSetups[0], {
    installSeconds: 1e308,
    ruleReviewSeconds: 1e308,
  });
  assert.match(
    validateRuns(setupOverflow, corpusCheck).errors.join("\n"),
    /setup timing total must be a finite number/,
  );

  // Non-finite task setup timing total overflow
  const taskOverflow = makeSyntheticRuns(corpus);
  Object.assign(taskOverflow.trials[0], {
    expectationSeconds: 1e308,
    fixtureSeconds: 1e308,
  });
  assert.match(
    validateRuns(taskOverflow, corpusCheck).errors.join("\n"),
    /task setup timing total must be a finite number/,
  );
});

test("excludes downgraded static-only trials from task setupSeconds metrics", () => {
  const corpus = makeSyntheticCorpus({ appCount: 1 });
  const runs = makeSyntheticRuns(corpus);
  for (const trial of runs.trials) {
    if (trial.arm === "direct" && trial.taskLabel === "app-01-clean") {
      Object.assign(trial, {
        staticOnly: true,
        verifiedAccessLayer: false,
        expectationSeconds: 999,
        fixtureSeconds: 999,
      });
    }
  }
  const summary = aggregateAccessTrials(corpus, runs);
  assert.equal(summary.arms.direct.tasks.counts.downgradedStaticOrUnverified, 1);
  assert.equal(summary.arms.direct.tasks.setupSeconds.expectation.max, 20);
  assert.equal(summary.arms.direct.tasks.setupSeconds.fixture.max, 15);
  assert.equal(summary.arms.direct.tasks.setupSeconds.total.max, 35);
});

test("never leaks unvalidated unexpected field keys in validation errors or CLI stderr", () => {
  const sentinelKey = "sk_live_UNVALIDATED_LEAK_SENTINEL_98765";
  const corpus = makeSyntheticCorpus({ appCount: 1 });
  const corpusCheck = validateCorpus({ ...corpus, [sentinelKey]: true });
  assert.equal(corpusCheck.ok, false);
  assert.doesNotMatch(corpusCheck.errors.join("\n"), new RegExp(sentinelKey));

  const validCorpus = makeSyntheticCorpus({ appCount: 1 });
  const validCorpusCheck = validateCorpus(validCorpus);
  const runs = makeSyntheticRuns(validCorpus);
  runs.trials[0] = { ...runs.trials[0], [sentinelKey]: "secret" };
  const runsCheck = validateRuns(runs, validCorpusCheck);
  assert.equal(runsCheck.ok, false);
  assert.doesNotMatch(runsCheck.errors.join("\n"), new RegExp(sentinelKey));

  const dir = mkdtempSync(join(tmpdir(), "luregate-access-trials-leak-"));
  try {
    const corpusPath = join(dir, "corpus.json");
    const runsPath = join(dir, "runs.json");
    writeFileSync(corpusPath, JSON.stringify(validCorpus));
    writeFileSync(runsPath, JSON.stringify(runs));
    let out = "";
    let err = "";
    const code = runCli(
      ["--corpus", corpusPath, "--runs", runsPath],
      { out: (s) => (out += s), err: (s) => (err += s) },
    );
    assert.equal(code, 2);
    assert.equal(out, "");
    assert.doesNotMatch(err, new RegExp(sentinelKey));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
