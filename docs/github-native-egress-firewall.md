---
title: GitHub's native egress firewall vs BuildFence
description: >-
  How GitHub's technical-preview Actions egress firewall, observation-based
  tools and BuildFence differ, where each is stronger, and how to run them
  together.
---

# GitHub's native egress firewall vs BuildFence: run both

This page compares BuildFence with other ways to control egress from GitHub Actions.
Read it if you are choosing a tool or want to run BuildFence next to another one.

GitHub has a [native egress firewall for Actions](https://github.com/github-early-access/actions-native-egress-firewall) in technical preview.
This comparison is based on that preview as of November 2026.
Its rule format, file discovery and APIs may still change, so check its README for the current state.

**Short version:** GitHub's firewall decides *where* a job may connect, from a place the job can't reach.
BuildFence also decides where a job may connect, and adds *what left with it*.
That covers a secret sent to a host you allow, or a request to a path you didn't expect.
Running both is reasonable.

## What GitHub's firewall does

- It runs in a separate VM between the runner and the network. A workflow that gains root on the runner can't switch it off or edit its rules.
- The policy lives in `.github/egress-firewall.yaml`, read from the ref the workflow runs on. Modes are `log` and `enforce`.
- The policy lists allowed hosts on top of a GitHub-managed default list for GitHub's own endpoints. `no-default-urls: true` removes the defaults.
- The preview README mentions URL-level rules. It documents no path syntax and no user-defined wildcards.
- You opt in per job with `runs-on: ubuntu-24.04-firewall`, or a larger Linux runner built from GitHub's firewall image.
- The job needs `permissions: contents: read`. Without it, no file-based policy is applied and nothing warns you.
- It terminates TLS at the egress boundary with a per-run certificate. Certificate-pinned and mTLS clients need changes, as with BuildFence's default.
- It reports events in the run summary and as a run artifact. Each event has the binary name and the URL without query string or fragment.
- It supports GitHub-hosted Linux runners only. The preview README doesn't cover self-hosted runners.
- The preview cites roughly 15–20% more workflow runtime. Some requests can be rejected even in `log` mode.

<a id="what-buildfence-adds"></a>

## Side by side

| Feature | GitHub firewall (preview) | BuildFence |
| --- | --- | --- |
| Where enforcement runs | Outside the runner VM | On the runner |
| Host allowlist | Yes, `log` or `enforce` | Yes, `monitor` or `enforce` |
| Path and method rules | No path syntax documented | `paths` and `methods` per rule |
| Secrets sent to an allowed host | Not documented | Opt-in exfiltration detection |
| DNS tunnelling heuristics | Not documented | Yes, report only |
| Attribution | Binary name, more planned | Client, opt-in process and command |
| SARIF for the Security tab | No | `buildfence.sarif` |
| Policy generated from a discovery run | No | Yes, ready to commit |
| TLS exclusion for pinning or mTLS | No | Per rule or whole job |
| Container mode (isolated network) | No | Yes |
| Runner types | GitHub-hosted Linux | GitHub-hosted Linux, self-hosted (beta) |
| Where data goes | GitHub | Your job summary and artifacts |
| Maturity | Preview, maintained by GitHub | Open source, younger |

- BuildFence on the runner can be undone by a step with `sudo`. See [known blind spots](hardening.md#known-blind-spots).
- Exfiltration detection scans request bodies, query strings and headers. See [exfiltration detection](exfiltration.md).
- GitHub's firewall plans workflow, job, step and command attribution for general availability.
- Per-rule exclusion is `tls: passthrough`. For the whole job it is `tls-intercept: false`. See [TLS](tls.md#certificate-pinning-and-mtls).
- Self-hosted and ARC support in BuildFence is beta. See [self-hosted runners](self-hosted-runners.md).
- GitHub sends data to the run summary and artifacts, and to the Actions data stream at general availability.
- BuildFence has no service and no accounts. It makes no third-party lookups unless you turn on `ip-enrichment`.
- BuildFence runs an adversarial [bypass suite](https://github.com/ai-avimiot/buildfence/blob/main/.github/workflows/bypass-suite.yml) in CI.

<a id="where-githubs-is-stronger"></a>

## Where GitHub's firewall is stronger

A control outside the VM is the stronger boundary.
BuildFence runs on the same host as your build.
Any step with root can remove its iptables rules and DNS interceptor, and every GitHub-hosted runner gives steps passwordless `sudo`.

BuildFence detects some of that tampering at teardown, and the boundary check fails the job in enforce mode.
That detection comes after the fact.
GitHub's firewall can't be reached from the job at all.
If an attacker with root in your build is your main threat, GitHub's firewall is the control that holds.

GitHub's firewall also needs no setup step.
BuildFence only protects what runs after its step, so it doesn't see a connection opened earlier.

## Where BuildFence is stronger

A host allowlist can't see exfiltration to a host it allows.
The usual way out of a build is a host the build already needs: `api.github.com`, `registry.npmjs.org` or a cloud storage endpoint.
Examples are a token in a gist, a package published under an attacker's name, or a request body sent to a bucket.

BuildFence reads the decrypted request.
It can block the request when a watched secret is in the body, query string or headers.
It can also limit an allowed host to the paths the build uses.

## Running both

The two don't conflict in principle.
GitHub's firewall sits on the network path outside the VM, and BuildFence sits on the runner.

1. Use `runs-on: ubuntu-24.04-firewall` and `permissions: contents: read`. List the hosts the build needs in `.github/egress-firewall.yaml`.
2. Add BuildFence as the first step. Its policy allows the same hosts, plus path rules and `exfiltration` settings for the hosts that matter.
3. Start both in `log` or `monitor` mode. Compare the two reports, then switch both to enforce.

BuildFence hasn't been tested on the firewall runner image yet.

- Both terminate TLS, so each request is intercepted twice.
- BuildFence verifies the upstream certificate. Whether it accepts GitHub's per-run certificate depends on how that image installs it. If verification fails, run BuildFence in `monitor` first and check the report's certificate warnings.
- For pinned or mTLS clients, `tls: passthrough` on a BuildFence rule isn't enough. GitHub's firewall intercepts that host too.

Please report results in [an issue](https://github.com/ai-avimiot/buildfence/issues).

## Other tools

CI egress tools follow one of two designs.

**Observation-based** tools watch DNS and connections without touching TLS.
Nothing in your build can break because of them, and pinned or mTLS clients work as before.
They can't read the request contents.

**BuildFence decrypts TLS** on the runner.
That makes path rules and secret scanning possible, and it is why a secret sent to an allowed host can be caught.
It also has costs:

- A per-job CA is installed on the runner.
- Certificate-pinned clients refuse it, and mTLS connections can't be intercepted. They need `tls: passthrough` on their rule.
- A proxy bug can break a build that an observation-based tool would leave alone.

`tls-intercept: false` turns off decryption for the whole job and keeps the host allowlist.
See [TLS](tls.md).

BuildFence is a young project, and fewer people have reviewed it than established tools.
Its [bypass suite](hardening.md#known-blind-spots) runs in CI and lists what it doesn't catch.

BuildFence doesn't do file-integrity monitoring, process monitoring, or Windows and macOS runners.
[StepSecurity's harden-runner](https://github.com/step-security/harden-runner) is a well-established tool that does.
You can run BuildFence next to harden-runner or GitHub's firewall.

[Back to the BuildFence home page](index.md)
