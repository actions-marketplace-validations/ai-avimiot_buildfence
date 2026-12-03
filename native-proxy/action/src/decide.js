// Pure decision for whether an enforce-mode run should fail the job.
// Extracted so it can be unit-tested without running the post-step's teardown.
//
// A run fails only when the mode is enforce, at least one connection was
// blocked (or the run could not be verified: no report, unparsable log
// lines, or a firewall boundary found broken at teardown), and fail-on-block
// was not opted out. Monitor mode never fails.
function decideEnforceExit({ blockedCount, mode, failOnBlock, unverified = false, boundaryBroken = false }) {
  const blocked = Number(blockedCount) || 0;
  const failOn = String(failOnBlock == null ? "true" : failOnBlock).toLowerCase() !== "false";
  const blockedInEnforce = mode === "enforce" && blocked > 0;
  const unverifiedInEnforce = mode === "enforce" && Boolean(unverified);
  const boundaryBrokenInEnforce = mode === "enforce" && Boolean(boundaryBroken);
  const failing = blockedInEnforce || unverifiedInEnforce || boundaryBrokenInEnforce;
  return {
    blockedInEnforce,
    unverifiedInEnforce,
    boundaryBrokenInEnforce,
    status: failing ? "fail" : "pass",
    shouldFail: failing && failOn,
  };
}

// Baseline diff verdict. Any mode: a destination outside the baseline is news
// whether or not the policy blocked it. A diff that could not be computed
// counts as failing, so a broken baseline cannot pass for a clean one.
function decideBaselineExit({ enabled, failOnNew, report }) {
  if (String(enabled).toLowerCase() !== "true") {
    return { active: false, newCount: 0, error: false, shouldFail: false };
  }
  const section = report && report.baseline ? report.baseline : null;
  const error = !section || section.status === "error";
  const newCount = section ? Number(section.new_count) || 0 : 0;
  const failOn = String(failOnNew).toLowerCase() === "true";
  return {
    active: true,
    newCount,
    error,
    shouldFail: failOn && (error || newCount > 0),
  };
}

// setup.sh's settings.env: NFW_KEY=value lines, value taken verbatim.
function parseSettings(text) {
  const settings = {};
  for (const line of String(text).split("\n")) {
    const m = /^(NFW_[A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) settings[m[1]] = m[2];
  }
  return settings;
}

module.exports = { decideEnforceExit, decideBaselineExit, parseSettings };
