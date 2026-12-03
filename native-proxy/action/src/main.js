// main.js — Thin Node.js wrapper that runs setup.sh
// This enables the "post:" hook in action.yml for automatic teardown.
const { execFileSync } = require("child_process");
const path = require("path");
const fs = require("fs");

// The bundle sits at native-proxy/action/dist/<x>/ whichever action.yml
// (repo root or native-proxy/action) points at it, so GITHUB_ACTION_PATH
// would resolve to the wrong directory for the root action.
const nativeProxyDir = path.resolve(__dirname, "..", "..", "..");

// Keep the default in lockstep with setup.sh (MITMPROXY_VERSION) and
// proxy/Dockerfile.
const MITMPROXY_VERSION =
  process.env["INPUT_MITMPROXY-VERSION"] || process.env.INPUT_MITMPROXY_VERSION || "12.3.1";

// Pip wheel cache shared with setup.sh's `pip install mitmproxy` (setup.sh
// forwards it through sudo as PIP_CACHE_DIR). Caching wheels rather than
// installed site-packages keeps the cache valid across runner images.
const PIP_CACHE_DIR = "/tmp/buildfence-pip-cache";

function appendState(lines) {
  // Post-steps don't get INPUT_*; GITHUB_ENV is the state channel this action
  // already uses for NFW_* values.
  if (!process.env.GITHUB_ENV) return;
  fs.appendFileSync(process.env.GITHUB_ENV, lines.join("\n") + "\n");
}

// Restore the pip wheel cache. Strictly best-effort: any failure (cache
// service unavailable, bundling regression, network) degrades to a warning —
// setup.sh just downloads from PyPI as before.
async function restorePipCache() {
  const cacheSetting = process.env.INPUT_CACHE || "true";
  if (cacheSetting.toLowerCase() === "false") {
    console.log("BuildFence: pip cache disabled (cache: false)");
    return;
  }
  try {
    const cache = await import("@actions/cache");
    if (!cache.isFeatureAvailable()) {
      console.log("BuildFence: cache service unavailable, skipping pip cache");
      return;
    }
    const key = `buildfence-pip-${process.env.RUNNER_OS || process.platform}-${process.env.ImageOS || "img"}-mitmproxy-${MITMPROXY_VERSION}`;
    const hit = await cache.restoreCache([PIP_CACHE_DIR], key);
    if (hit) {
      console.log(`BuildFence: restored pip cache (${key})`);
    } else {
      console.log(`BuildFence: pip cache miss (${key}) — will save after setup`);
      // Tell the post-step to save the freshly populated cache.
      appendState([`NFW_PIP_CACHE_SAVE_KEY=${key}`, `NFW_PIP_CACHE_DIR=${PIP_CACHE_DIR}`]);
    }
  } catch (e) {
    console.log(`::warning::BuildFence pip cache restore failed (continuing without): ${e.message}`);
  }
}

const PREV_BASELINE_DIR = "/tmp/buildfence-prev-baseline";
const PREV_BASELINE_FILES = ["baseline.network-policy.yml", "network-policy.yml"];
const MAX_BASELINE_BYTES = 1024 * 1024;

function artifactNameInput() {
  return process.env["INPUT_ARTIFACT-NAME"] || `network-report-${process.env.GITHUB_JOB || "job"}`;
}

// Runs before setup.sh, i.e. before any interception, and talks only to the
// GitHub API and GitHub's artifact storage, which the upload already uses.
// Only non-PR runs on the base branch count: a PR run's artifact is produced
// by the code under review and must not define what is "known".
async function fetchPreviousBaseline(token) {
  const repo = process.env.GITHUB_REPOSITORY || "";
  const [owner, name] = repo.split("/");
  const wfMatch = /^[^/]+\/[^/]+\/\.github\/workflows\/([^@]+)@/.exec(process.env.GITHUB_WORKFLOW_REF || "");
  const branch = process.env.GITHUB_BASE_REF || process.env.GITHUB_REF_NAME || "";
  if (!owner || !name || !wfMatch || !branch) {
    return { file: "", reason: "cannot identify this workflow/branch" };
  }
  const api = process.env.GITHUB_API_URL || "https://api.github.com";
  const url = `${api}/repos/${owner}/${name}/actions/workflows/${encodeURIComponent(wfMatch[1])}` +
    `/runs?branch=${encodeURIComponent(branch)}&status=success&exclude_pull_requests=true&per_page=30`;
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!res.ok) {
    return { file: "", reason: `listing runs failed: HTTP ${res.status} (needs actions: read)` };
  }
  const body = await res.json();
  const currentRun = String(process.env.GITHUB_RUN_ID || "");
  const runs = (body.workflow_runs || []).filter((r) =>
    String(r.id) !== currentRun &&
    !String(r.event || "").startsWith("pull_request") &&
    r.head_repository && r.head_repository.full_name === repo &&
    r.head_branch === branch
  );
  if (runs.length === 0) {
    return { file: "", reason: `no earlier successful run on ${branch}` };
  }
  const { DefaultArtifactClient } = await import("@actions/artifact");
  const client = new DefaultArtifactClient();
  const artifactName = artifactNameInput();
  for (const run of runs.slice(0, 5)) {
    const findBy = { token, workflowRunId: run.id, repositoryOwner: owner, repositoryName: name };
    let artifact;
    try {
      ({ artifact } = await client.getArtifact(artifactName, { findBy }));
    } catch (e) {
      continue; // expired, or this run had no report for this job
    }
    const dir = path.join(PREV_BASELINE_DIR, String(run.id));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    await client.downloadArtifact(artifact.id, { path: dir, findBy });
    for (const f of PREV_BASELINE_FILES) {
      const p = path.join(dir, f);
      let st;
      try { st = fs.lstatSync(p); } catch (e) { continue; }
      if (!st.isFile() || st.size > MAX_BASELINE_BYTES) continue;
      return { file: p, label: `previous run #${run.run_number || run.id} (${f})` };
    }
  }
  return { file: "", reason: `no '${artifactName}' artifact with a baseline in recent successful runs on ${branch}` };
}

async function resolveBaseline() {
  const baselineFile = process.env["INPUT_BASELINE-FILE"] || "";
  const baselineFrom = process.env["INPUT_BASELINE-FROM"] || "";
  if (baselineFrom !== "previous-run") {
    return { INPUT_BASELINE_FILE: baselineFile, INPUT_BASELINE_FROM: baselineFrom };
  }
  if (baselineFile) {
    console.log("::error::BuildFence: set either baseline-file or baseline-from: previous-run, not both");
    return null;
  }
  const out = { INPUT_BASELINE_FILE: "", INPUT_BASELINE_FROM: "previous-run" };
  const token = process.env["INPUT_GITHUB-TOKEN"] || "";
  if (!token) {
    console.log("::warning title=BuildFence baseline::baseline-from: previous-run needs github-token (with actions: read); running without a baseline");
    return out;
  }
  try {
    const found = await fetchPreviousBaseline(token);
    if (found.file) {
      console.log(`BuildFence: baseline from ${found.label}`);
      return { ...out, INPUT_BASELINE_FILE: found.file, INPUT_BASELINE_LABEL: found.label };
    }
    console.log(`::notice title=BuildFence baseline::${found.reason}; this run seeds the baseline`);
  } catch (e) {
    console.log(`::warning title=BuildFence baseline::could not fetch the previous run's baseline (${e.message}); running without one`);
  }
  return out;
}

async function main() {
  await restorePipCache();

  const baselineEnv = await resolveBaseline();
  if (baselineEnv === null) {
    process.exitCode = 1;
    return;
  }

  const env = {
    ...process.env,
    INPUT_POLICY_FILE: process.env.INPUT_POLICY_FILE || "",
    INPUT_MODE: process.env.INPUT_MODE || "monitor",
    // Dashed input names arrive as dashed env keys (INPUT_FAIL-ON-BLOCK).
    INPUT_FAIL_ON_BLOCK: process.env["INPUT_FAIL-ON-BLOCK"] || "true",
    INPUT_PROXY_PORT: process.env["INPUT_PROXY-PORT"] || "8080",
    INPUT_DNS: process.env.INPUT_DNS || "true",
    INPUT_TRANSPARENT: process.env.INPUT_TRANSPARENT || "true",
    // Dashed input name arrives as a dashed env key (INPUT_TLS-INTERCEPT).
    INPUT_TLS_INTERCEPT: process.env["INPUT_TLS-INTERCEPT"] || "true",
    INPUT_CONTAINER_EGRESS: process.env["INPUT_CONTAINER-EGRESS"] || "false",
    INPUT_ATTRIBUTION: process.env.INPUT_ATTRIBUTION || "client",
    INPUT_ATTRIBUTION_CMDLINE: process.env["INPUT_ATTRIBUTION-CMDLINE"] || "false",
    INPUT_STEP_ATTRIBUTION: process.env["INPUT_STEP-ATTRIBUTION"] || "true",
    // Dashed input names map to dashed env keys (e.g. INPUT_FAIL-FAST).
    INPUT_FAIL_FAST: process.env["INPUT_FAIL-FAST"] || "false",
    INPUT_GITHUB_TOKEN: process.env["INPUT_GITHUB-TOKEN"] || "",
    INPUT_CANARY: process.env.INPUT_CANARY || "true",
    INPUT_IP_ENRICHMENT: process.env["INPUT_IP-ENRICHMENT"] || "false",
    INPUT_FAIL_ON_NEW_DESTINATION: process.env["INPUT_FAIL-ON-NEW-DESTINATION"] || "false",
    INPUT_BASELINE_LABEL: "",
    ...baselineEnv,
    INPUT_DISABLE_SUDO: process.env["INPUT_DISABLE-SUDO"] || "false",
    INPUT_DISABLE_DOCKER: process.env["INPUT_DISABLE-DOCKER"] || "false",
    INPUT_ACTION_PATH: nativeProxyDir,
    INPUT_MITMPROXY_VERSION: MITMPROXY_VERSION,
    PIP_CACHE_DIR,
  };

  try {
    execFileSync("bash", [path.join(nativeProxyDir, "setup.sh")], {
      env,
      stdio: "inherit",
    });
  } catch (err) {
    process.exitCode = 1;
  }

  // Persist artifact settings for the post-step. JS-action post-steps do NOT
  // receive INPUT_* env vars, but values written to GITHUB_ENV here are available
  // to the post-step (same mechanism setup.sh uses for NFW_* state).
  try {
    // Note: GitHub maps dashed input names to dashed env keys (e.g. artifact-name
    // -> INPUT_ARTIFACT-NAME), not underscores — same as INPUT_PROXY-PORT above.
    const uploadArtifact = process.env["INPUT_UPLOAD-ARTIFACT"] || "true";
    // Per-job default so two instrumented jobs in one workflow don't collide
    // on artifact upload (upload-artifact hard-fails on duplicate names).
    const artifactName =
      process.env["INPUT_ARTIFACT-NAME"] ||
      `network-report-${process.env.GITHUB_JOB || "job"}`;
    appendState([`NFW_UPLOAD_ARTIFACT=${uploadArtifact}`, `NFW_ARTIFACT_NAME=${artifactName}`]);
  } catch (e) {
    console.log(`::warning::BuildFence could not persist artifact settings: ${e.message}`);
  }
}

main();
