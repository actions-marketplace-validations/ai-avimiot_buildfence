---
title: Avimiot BuildFence, an egress firewall for GitHub Actions
description: >-
  Open-source egress firewall for GitHub Actions. Allowlist the outbound
  connections your CI jobs make, block the rest, and catch secrets sent out
  during the build, even to hosts you allow.
---

# Egress firewall for GitHub Actions

BuildFence is an egress firewall for GitHub Actions.
It records every outbound connection a job makes and blocks the ones your policy doesn't allow.

A compromised dependency can send your secrets out during `npm install`.
Dependency scanners check what you install.
BuildFence checks what the build does on the network.

Because BuildFence decrypts HTTPS on the runner, it can also block a secret sent to a host you allow, such as `api.github.com`.

- **Allowlist egress.** A YAML policy names the hosts and paths your build may reach. Everything else is blocked.
- **Catch secrets leaving.** BuildFence reads the decrypted request. A token sent to a host your policy allows is still caught.
- **One step, no service.** It runs on a stock `ubuntu-latest` runner and makes no network calls of its own. The report goes to the job summary, a build artifact and, if you want, the GitHub Security tab (SARIF).

[View on GitHub](https://github.com/ai-avimiot/buildfence) · [README](https://github.com/ai-avimiot/buildfence#readme) · [Security model](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md)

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

## Where it fits

A host allowlist decides *where* the build may connect.
Exfiltration often goes to a host the build already needs: `api.github.com`, a package registry, a cloud bucket.
BuildFence reads the decrypted request, so it can also see *what left with it*.

GitHub's [native egress firewall](https://github.com/github-early-access/actions-native-egress-firewall) (technical preview) enforces a host allowlist from outside the runner VM.
A job with root can't switch it off.
BuildFence runs on the runner and adds path rules, secret scanning, attribution, SARIF and container mode.
You can run both. See [the comparison](github-native-egress-firewall.md).

## Quick start

**Without `mode:`, BuildFence enforces. Start with `mode: monitor`.**

Add one step to a job.
Teardown and the report upload run when the job ends, even if it fails.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor

      - run: npm install
      - run: npm test
```

1. **Discover.** Run in `monitor` mode. BuildFence records every connection and writes a policy you can commit.
2. **Review.** Trim the generated `network-policy.yml` to what the build needs. See [policy reference](policy.md).
3. **Enforce.** Switch to `mode: enforce`. Unlisted destinations are blocked and the job fails. See [enforce mode](enforce.md).

The [README](https://github.com/ai-avimiot/buildfence#quick-start) has the full quick start.

## How it works

BuildFence runs mitmproxy as a transparent proxy on the runner.
iptables sends all outbound HTTP and HTTPS through it, so tools that ignore `HTTP_PROXY` are covered too.
A local DNS server logs and filters lookups before anything connects, and iptables logs other TCP traffic.
At the end of the job the connection log becomes a report in the job summary.

An adversarial bypass suite runs in CI.
The gaps it finds are listed under [known blind spots](hardening.md#known-blind-spots).
More detail is in [how it works](how-it-works.md).

## Documentation

| Page | Read it when… |
| --- | --- |
| [Policy reference](policy.md) | You write or merge policy rules |
| [Org boundary](org-boundary.md) | You want to cap what repo policies allow |
| [Configuration](configuration.md) | You need an input or output |
| [Enforce mode](enforce.md) | You switch to enforce or read a block |
| [Baseline](baseline.md) | You want alerts on new destinations |
| [Reports](reports.md) | You read reports or upload SARIF |
| [Compliance](compliance.md) | An auditor asks for evidence |
| [Exfiltration detection](exfiltration.md) | You want to catch secrets leaving |
| [Attribution](attribution.md) | You need to know who made a connection |
| [Hardening](hardening.md) | You want to close the known gaps |
| [TLS](tls.md) | A client pins certificates or the job deploys |
| [Containers](containers.md) | Your steps run containers |
| [How it works](how-it-works.md) | You want the architecture |
| [Self-hosted runners](self-hosted-runners.md) | You run your own runners or ARC |
| [Multi-job workflows](multi-job-workflows.md) | A workflow has several jobs or a matrix |
| [Comparison](github-native-egress-firewall.md) | You compare with other egress tools |
| [Migrating to v4](migrating-to-v4.md) | You upgrade from v3 (rename) |
| [Migrating to v3](migrating-to-v3.md) | You upgrade from v2 |
| [Migrating to v2](migrating-to-v2.md) | You upgrade from v1 |
| [Versioning](https://github.com/ai-avimiot/buildfence/blob/main/VERSIONING.md) | You choose a tag or pin a SHA |
| [Security model](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md) | You need the threat model |

## Guides

- [GitHub's native egress firewall vs BuildFence](github-native-egress-firewall.md)
- [Self-hosted runners and ARC (beta)](self-hosted-runners.md)
- [Multi-job workflows](multi-job-workflows.md)
- [Migrating to v4](migrating-to-v4.md)
- [Migrating to v3](migrating-to-v3.md)
- [Migrating to v2](migrating-to-v2.md)

BuildFence is MIT-licensed and maintained by [AI Avimiot](https://github.com/ai-avimiot).
