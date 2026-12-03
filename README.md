# Avimiot BuildFence

[![Tests](https://github.com/ai-avimiot/buildfence/actions/workflows/test.yml/badge.svg)](https://github.com/ai-avimiot/buildfence/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Avimiot BuildFence is an egress firewall for GitHub Actions.
Formerly PipeWarden. See [Migrating to v4](docs/migrating-to-v4.md).
It records every outbound connection a job makes and blocks the ones your policy doesn't allow.

A compromised dependency can send your secrets out during `npm install`.
Dependency scanners check what you install.
BuildFence checks what the build does on the network.

Because BuildFence decrypts HTTPS on the runner, it can also block a secret sent to a host you allow, such as `api.github.com`.

Part of [AI Avimiot](https://github.com/ai-avimiot).
Website: [ai-avimiot.github.io/buildfence](https://ai-avimiot.github.io/buildfence/).

## What it catches

| Threat | Caught? |
| --- | --- |
| Compromised package calls home during install | Blocked in enforce mode |
| Build step sends `GITHUB_TOKEN` to an attacker's server | Blocked in enforce mode |
| The same, to a server your policy allows | Blocked with exfiltration detection |
| Dependency downloads a second-stage payload | Blocked in enforce mode |
| Post-install script starts a cryptominer | Blocked in enforce mode |
| Secrets leaked through DNS queries | Blocked in enforce mode |
| Artifact changed after the build | No. Use provenance (Sigstore, SLSA) |

The Codecov uploader and `tj-actions/changed-files` compromises both showed up as build-time network traffic.
A backdoor that only activates in the shipped artifact, like xz-utils, leaves no build-time trace; pair BuildFence with dependency scanning and artifact provenance.

## Does it fit?

BuildFence works with:

- GitHub-hosted Linux runners, with no kernel access or privileged containers.
- Self-hosted Linux runners and ARC pods (**beta**). See [self-hosted runners](docs/self-hosted-runners.md).
- Rules on domains, ports, protocols, request paths and HTTP methods.
- DNS filtering, TLS certificate-chain checks, and logging of other TCP and UDP traffic (metadata only).
- Opt-in features: secret scanning of request bodies, query strings and headers; process attribution; a new-destination baseline; IP owner lookups; sudo lockdown; egress from containers that steps start.
- Reports that name the client and workflow step behind each connection.

BuildFence doesn't do:

- Windows or macOS runners.
- File-integrity or process monitoring.
- Per-step policy rules.
- Blocklists of known-bad domains. In enforce mode everything not on your list is already blocked, and a bundled list would go stale.

BuildFence decrypts TLS on the runner.
That makes path rules and secret scanning possible.
It also has costs:

- A per-job CA is installed on the runner.
- Pinned and mTLS clients need `tls: passthrough` on their rule, or `tls-intercept: false` for the whole job.
- A proxy bug can break a build.

BuildFence has no service, no accounts and no telemetry.
It makes no network calls of its own.
It is a young project.
See [the comparison](docs/github-native-egress-firewall.md) for tools that don't decrypt traffic, such as harden-runner and GitHub's native egress firewall.

## Quick start

**Without `mode:`, BuildFence enforces. Start with `mode: monitor`.**

<a id="60-second-install"></a><a id="1-discover--see-what-your-pipeline-talks-to"></a>

### 1. Discover

Add one step at the start of the job.
Teardown runs when the job ends, even if it fails.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor

      # your normal steps, unchanged
      - run: npm install
      - run: npm test
```

After the run you get:

- A connection report in the job summary and in `/tmp/report/`.
- A `network-report-<job>` artifact with `report.json`, `summary.md` and a generated `network-policy.yml`.
- A `buildfence-generated-network-policy-<job>` artifact with the policy alone.

You don't need your own `actions/upload-artifact` step.
The report is written after your steps finish, so an upload step inside the job would find nothing.
To read the report inside the job, use the two-step `action-setup` and `action-teardown` variant (see [reports](docs/reports.md)).

For production, pin an exact release or a commit SHA. See [VERSIONING.md](VERSIONING.md).

<a id="2-review--tune-the-generated-policy"></a>

### 2. Review

Download `network-policy.yml` from the artifact.
It allows everything the build contacted.
Delete anything you don't recognise.
Set `version: "2"` at the top, so it can merge with the common file in step 3.
Commit it as `.github/buildfence/<workflow>.network-policy.yml`, named after the workflow file (`ci.yml` becomes `ci.network-policy.yml`).

```yaml
version: "2"

rules:
  - name: "npm registry"
    allow:
      domains: ["registry.npmjs.org", "*.npmjs.org"]
      ports: [443]
      protocols: [https]

  - name: "GitHub"
    allow:
      domains: ["*.github.com", "*.githubusercontent.com"]
      ports: [443]
      protocols: [https]
```

You don't need a DNS rule.
A name resolves when any rule allows it.
Never add a wildcard DNS rule, because it lets data leave in query names.

The [policy reference](docs/policy.md) covers every rule field, internal addresses and how files are merged.

<a id="3-enforce--block-unauthorized-traffic"></a>

### 3. Enforce

Remove `mode: monitor`, or set `mode: enforce`.
BuildFence then blocks anything outside the policy and fails the job.

```yaml
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: enforce
```

Also commit `.github/buildfence/common.network-policy.yml`.
BuildFence merges it with every workflow's policy.
On GitHub-hosted runners it needs these two rules.
A discovery run may not see this traffic.
Without them, an enforce job longer than about 17 minutes hangs.
One longer than a couple of minutes fails at teardown, because `fail-on-block` is on by default.

```yaml
version: "2"

rules:
  # The runner's background agent uses pinned TLS.
  - name: "GitHub-hosted runner agent"
    appears: sometimes
    tls: passthrough
    allow:
      domains:
        - "hosted-compute-request-orchestrator-*.githubapp.com"
        - "hosted-compute-watchdog-*.githubapp.com"
      ports: [443]
      protocols: [https]

  # The Azure guest agent polls instance metadata. Token paths stay blocked.
  - name: "Azure guest agent health"
    appears: sometimes
    allow:
      domains: ["169.254.169.254"]
      ports: [80]
      protocols: [http]
      paths: ["/metadata/instance", "/metadata/instance[?]*"]
      methods: [GET]
      allowed_ips: ["169.254.169.254/32"]
```

Pick the behaviour you want on a violation:

| Goal | Setting |
| --- | --- |
| Block and fail the job (default) | `mode: enforce` |
| Block and let the job continue | `fail-on-block: false` |
| Observe only, never block | `mode: monitor` |

See [enforce mode](docs/enforce.md) for block messages, fail-fast and how to read a block.

## What it doesn't see

- Containers that build steps start, unless you set `container-egress: true`.
- Steps that use `sudo` to run as the proxy's user. Set `disable-sudo: true` and `disable-docker: true` on hosted runners.
- Connections opened before BuildFence started. Put the setup step first.
- ARC job containers in Kubernetes mode and `dind` sidecars.

Each gap and its fix is in [hardening](docs/hardening.md#known-blind-spots).

## Documentation

| Page | Read it when… |
| --- | --- |
| <a id="where-policies-live-auto-resolution"></a>[Policy reference](docs/policy.md) | You write or merge policy rules |
| <a id="org-boundary-check-scriptspolicy_boundarypy"></a>[Org boundary](docs/org-boundary.md) | You want to cap what repo policies allow |
| <a id="configuration-reference"></a><a id="inputs-setup"></a><a id="outputs-teardown"></a>[Configuration](docs/configuration.md) | You need an input or output |
| <a id="modes"></a><a id="monitor-default"></a><a id="enforce"></a>[Enforce mode](docs/enforce.md) | You switch to enforce or read a block |
| <a id="new-destination-baseline"></a>[Baseline](docs/baseline.md) | You want alerts on new destinations |
| <a id="report-output"></a><a id="github-security-tab-integration"></a>[Reports](docs/reports.md) | You read reports or upload SARIF |
| <a id="compliance"></a><a id="owasp-cicd-top-10-coverage"></a><a id="signed-report-evidence"></a>[Compliance](docs/compliance.md) | An auditor asks for evidence |
| <a id="exfiltration-detection"></a><a id="what-the-report-records"></a><a id="what-this-costs"></a>[Exfiltration detection](docs/exfiltration.md) | You want to catch secrets leaving |
| <a id="who-made-the-connection"></a><a id="which-step-made-the-connection"></a><a id="what-it-costs"></a>[Attribution](docs/attribution.md) | You need to know who made a connection |
| <a id="known-blind-spots"></a><a id="sudo-lockdown-disable-sudo"></a>[Hardening](docs/hardening.md) | You want to close the known gaps |
| <a id="certificate-pinning-and-mtls"></a><a id="deploy-and-credentialed-jobs"></a>[TLS](docs/tls.md) | A client pins certificates or the job deploys |
| <a id="container-mode"></a><a id="containers-started-by-build-steps"></a>[Containers](docs/containers.md) | Your steps run containers |
| <a id="how-it-works"></a>[How it works](docs/how-it-works.md) | You want the architecture |
| <a id="self-hosted-runners-and-arc"></a>[Self-hosted runners](docs/self-hosted-runners.md) | You run your own runners or ARC |
| [Multi-job workflows](docs/multi-job-workflows.md) | A workflow has several jobs or a matrix |
| [Comparison](docs/github-native-egress-firewall.md) | You compare with other egress tools |
| [Migrating to v4](docs/migrating-to-v4.md) | You upgrade from v3 (rename) |
| [Migrating to v3](docs/migrating-to-v3.md) | You upgrade from v2 |
| [Migrating to v2](docs/migrating-to-v2.md) | You upgrade from v1 |
| [Versioning](VERSIONING.md) | You choose a tag or pin a SHA |
| [Security model](SECURITY.md) | You need the threat model |

<a id="what-buildfence-catches-that-other-tools-dont"></a><a id="what-buildfence-is-and-isnt"></a><a id="what-buildfence-supports"></a>
<a id="where-buildfence-fits"></a><a id="key-benefits"></a><a id="development"></a>
<a id="contributing"></a><a id="license"></a><a id="table-of-contents"></a>

## Contributing, security and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) to build and test.
Report security issues through [GitHub Security Advisories](https://github.com/ai-avimiot/buildfence/security/advisories/new); see [SECURITY.md](SECURITY.md).
BuildFence is MIT-licensed.
