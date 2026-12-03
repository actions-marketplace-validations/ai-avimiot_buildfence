---
title: Configuration
description: >-
  Every input and output of the BuildFence actions, grouped by purpose, with
  defaults taken from the action files.
---

# Configuration

This page lists every input and output of the BuildFence actions.
Use it to look up a setting and its default.
To get started, follow the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Which action to use

| Action | `uses:` | Notes |
| --- | --- | --- |
| Single step | `ai-avimiot/buildfence@v4` | Teardown runs as a post step |
| Single step | `ai-avimiot/buildfence/native-proxy/action@v4` | Same action as above |
| Setup | `ai-avimiot/buildfence/native-proxy/action-setup@v4` | Pair with teardown |
| Teardown | `ai-avimiot/buildfence/native-proxy/action-teardown@v4` | Run with `if: always()` |

- The single-step action takes every input on this page except `mitmproxy-version`.
- The setup action takes every input except `cache`, `baseline-from`, `upload-artifact` and `artifact-name`. It also takes `mitmproxy-version`.
- The teardown action takes only `upload-artifact` and `artifact-name`.
- Container mode has its own action with fewer inputs. See [Container mode action](#container-mode-action).

## Inputs

### Basics

| Input | Default | Description |
| --- | --- | --- |
| `policy-file` | `""` | Policy path; empty finds it [automatically](policy.md#where-policies-live) |
| `mode` | `enforce` | `enforce` blocks traffic; `monitor` only records it |
| `fail-on-block` | `true` | Fail the job when anything was blocked |
| `fail-fast` | `false` | Cancel the run on the first block |
| `github-token` | `""` | Token for `fail-fast` and `baseline-from` |

- The `mode` input, or the `MODE` environment variable, overrides the policy file's `mode:`. The file's value is used only when neither is set. With no mode anywhere, BuildFence falls back to `monitor`.
- `fail-on-block` and `fail-fast` apply in enforce mode only. Monitor mode never blocks.
- With `fail-on-block: false`, traffic is still blocked but the job continues.
- `fail-fast` cancels the whole run instead of failing at teardown. It needs `github-token` with `actions: write`.
- Pass the job's `github.token`. Give it `actions: write` for `fail-fast` and `actions: read` for `baseline-from`. It is unused otherwise.
- See [Enforce mode](enforce.md) for how blocking and failing work.

### Interception

| Input | Default | Description |
| --- | --- | --- |
| `proxy-port` | `8080` | Port the proxy listens on |
| `dns` | `true` | Run BuildFence's DNS interceptor |
| `transparent` | `true` | Redirect traffic with iptables; `false` uses proxy env vars |
| `tls-intercept` | `true` | Decrypt TLS to inspect paths, queries and bodies |
| `container-egress` | `false` | Inspect traffic from containers that build steps start |
| `canary` | `true` | Check the intercept works before the job continues |
| `cache` | `true` | Cache the proxy's pip wheels between runs |
| `mitmproxy-version` | `""` | Setup action only: override the pinned mitmproxy version |

`dns`:

- Stops `systemd-resolved` and runs BuildFence's DNS server on `127.0.0.53:53`.
- In enforce mode it also rejects plain DNS (TCP and UDP port 53) sent anywhere else. This applies to every user except root.

`transparent: false` is env-var-only mode.
Only tools that honour `HTTP_PROXY` are then captured.
See [How it works](how-it-works.md) for what each mode covers.

`tls-intercept: false` runs with no proxy and no CA.
BuildFence then enforces at the DNS layer and logs connections through conntrack.
Use it when the workflow uses certificate pinning or mutual TLS.
See [certificate pinning and mTLS](tls.md#certificate-pinning-and-mtls).

`container-egress` covers containers on Docker bridge networks: `docker0` and `br-*`, including ones created later.

- `false`: container traffic is not inspected.
- `true`: container HTTP and DNS go through BuildFence. HTTPS is checked on its TLS SNI and destination, then relayed undecrypted. Containers need no CA.
- `intercept`: also decrypts container TLS. Containers must trust the per-job CA, for example by mounting `$SSL_CERT_FILE`.
- Needs `transparent: true` and `tls-intercept: true`.
- In enforce mode it also refuses container traffic that would skip the proxy: web traffic to private hosts off the bridges, other bridge types and IPv6.
- See [containers](containers.md).

`canary` makes one HTTPS request after setup and looks for it in the connection log:

- `true`: setup fails if the intercept recorded nothing. All DNS and iptables changes are rolled back, so the runner keeps working.
- `warn`: only adds an annotation.
- `false`: skips the check.

`cache` saves about 10 to 20 seconds of setup.
It is available on the single-step action only.

`mitmproxy-version`:

- Empty installs from `native-proxy/requirements-lock.txt` with hash checks.
- Any other version installs without hash checks and logs a warning.
- Keep it in step with the proxy container's base image.

### Reporting

| Input | Default | Description |
| --- | --- | --- |
| `upload-artifact` | `true` | Upload the report as a build artifact at teardown |
| `artifact-name` | `""` | Artifact name; empty means `network-report-<job id>` |
| `attribution` | `client` | Record which client or process made each connection |
| `attribution-cmdline` | `false` | Also record scrubbed command lines |
| `step-attribution` | `true` | Tag each connection with the step that made it |
| `ip-enrichment` | `false` | Add ASN owner, country and reverse DNS per IP |

- The uploaded report is the `/tmp/report/` directory. See [reports](reports.md).
- The default artifact name includes the job id, so two jobs in one workflow don't collide.

`attribution` takes three values:

- `client` reads the `User-Agent` from the decrypted request. It needs no privileges but needs `tls-intercept`.
- `process` also runs a small root helper. It names the real process behind each socket from the kernel socket table and audit `connect()` records.
- `off` records nothing.

`attribution-cmdline` works with `attribution: process` only.
Command lines are scrubbed against the job's watched secrets and built-in credential patterns.
It is off by default because command lines often carry tokens, and a scrubber can't recognise a custom internal credential format.

`step-attribution` uses local data only.
With `attribution: process` it reads the process's `GITHUB_ACTION`.
Otherwise it uses the step running at that second, from the runner's `_diag` Worker log.
It only changes the report.
See [attribution](attribution.md#which-step-made-the-connection).

`ip-enrichment` queries Team Cymru's public DNS service and the resolver's reverse zones.
This tells a third party every destination the build reached.
Container mode supports it too.

### Hardening

| Input | Default | Description |
| --- | --- | --- |
| `disable-sudo` | `false` | Remove the runner user's sudo after setup |
| `disable-docker` | `false` | Make the Docker socket root-only after setup |

`disable-sudo` works on GitHub-hosted runners only.

- Later steps can no longer flush the firewall, stop the interceptors or run as the proxy user.
- Teardown can't undo it. The firewall stays on until the VM is discarded.
- Steps after setup that need `sudo` fail.
- Cron is masked, and `/opt` is no longer writable by the runner user.

`disable-docker` closes Docker as a route to root.
Pair it with `disable-sudo` when the job doesn't use Docker after setup.
That means no `docker build` or `docker run`, no container actions and no service containers.

See [hardening](hardening.md#sudo-lockdown).

### Detection

| Input | Default | Description |
| --- | --- | --- |
| `baseline-file` | `""` | Policy file of known destinations; report anything new |
| `baseline-from` | `""` | `previous-run`: use the last good run's report |
| `fail-on-new-destination` | `false` | Fail the job when a new destination appears |

- New destinations are listed in the job summary, `report.json` and SARIF as `NFW-003`.
- The report artifact gets an updated `baseline.network-policy.yml` to accept them.
- The baseline works in monitor and enforce mode.
- `baseline-from: previous-run` uses the last successful non-PR run of this workflow. It uses the same branch, or the base branch for PRs.
- `baseline-from` works on the single-step action only and needs `github-token` with `actions: read`. Don't combine it with `baseline-file`.
- Without an earlier run, this run seeds the baseline.
- `fail-on-new-destination` also fails when the diff can't be computed. It needs `baseline-file` or `baseline-from`.
- See [new-destination baseline](baseline.md).

Payload scanning is set in the policy file, not with an input.
See [exfiltration detection](exfiltration.md).

## Outputs

The single-step action and the teardown action set these outputs:

| Output | Description |
| --- | --- |
| `report-path` | Path to the report directory |
| `blocked-count` | Number of blocked and would-block connections |
| `new-destination-count` | Destinations not in the baseline; `0` without one |
| `status` | `pass` or `fail` |

The teardown action also sets:

| Output | Description |
| --- | --- |
| `generated-policy-path` | Generated `network-policy.yml`, in discovery runs |
| `sarif-path` | SARIF file for the GitHub Security tab |

- `blocked-count` includes DNS-layer blocks.
- `status` is `fail` in enforce mode when anything was blocked. It is also `fail` when the [teardown boundary check](how-it-works.md) finds the firewall was changed.

## Container mode action

Container mode runs your workflow under `act` inside an isolated Docker network.
Its action is `container/action.yml`.
See [containers](containers.md) for when to use it.

| Input | Default | Description |
| --- | --- | --- |
| `workflow-file` | none | Workflow YAML to run with `act` |
| `pipeline-command` | none | Shell command to run instead of a workflow |
| `policy-file` | `network-policy.yml` | Policy file of allowed destinations |
| `mode` | `enforce` | `enforce` or `monitor` |
| `fail-on-block` | `true` | Fail the job when anything was blocked |
| `post-comment` | `false` | Post the report as a PR or issue comment |
| `github-token` | `github.token` | Token for `post-comment` |
| `ip-enrichment` | `false` | Add ASN owner, country and reverse DNS per IP |

Set either `workflow-file` or `pipeline-command`.

Its outputs are `report-path`, `blocked-count`, `status` and `generated-policy-path`.
They mean the same as in [Outputs](#outputs).
