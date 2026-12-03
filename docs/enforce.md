---
title: Enforce mode
description: >-
  BuildFence's two modes, what happens to a blocked connection, how to read a
  block in the job log, and when the job fails.
---

# Enforce mode

This page covers BuildFence's two modes and what happens when a connection is blocked.
Read it before you switch a job from `mode: monitor` to enforce.
To set up a first policy, start with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Modes

| Mode | What it does |
| --- | --- |
| `enforce` (**default**) | Blocks traffic the policy doesn't allow |
| `monitor` | Logs everything and blocks nothing |

Without `mode:`, BuildFence enforces.
Start with `mode: monitor` to discover what your pipeline connects to before you write a strict policy.

In monitor mode, traffic outside the policy is still allowed.
The report flags it as `would_block`.

In enforce mode, BuildFence blocks connections outside the policy:

- HTTP and HTTPS requests get a `403`.
- DNS queries for blocked domains get `NXDOMAIN`.

For what enforce mode does and doesn't block, see the [enforcement boundary](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#enforcement-boundary-what-enforce-actually-covers) in SECURITY.md.

## Choosing what a block does

| Goal | Setting |
| --- | --- |
| Block and fail the job (default) | `mode: enforce` |
| Block and let the job continue | `mode: enforce` and `fail-on-block: false` |
| Observe only | `mode: monitor` |

### Block and fail the job

By **default** a blocked connection fails the job, so the pipeline stops.

This holds even when the step that made the connection ignored the error and kept going.
BuildFence finds the block at teardown and fails the job there, with `::error::` in the log and exit code 1.

The same applies to all three entry points:

- the single-step action
- the two-step `action-setup` and `action-teardown` actions
- container mode

### Block and continue

Set `fail-on-block: false` to block the traffic but let the job keep running.
A deploy where you'd rather ship than stop is one example.
The connection is still blocked and recorded in the report.
The job logs a `::warning::` and continues.

```yaml
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: enforce
          fail-on-block: false   # block the traffic, but don't fail the job
```

`fail-on-block` is ignored in monitor mode, which never blocks.

### Observe only

To neither block nor fail, use `mode: monitor`.
Nothing is blocked.
Traffic outside the policy is flagged `would_block` in the report.

## Fail fast

A blocked request usually breaks the command that made it.
Some tools ignore the error and keep going.

Set `fail-fast: true` to cancel the whole run on the first blocked connection, instead of waiting for teardown.
It works in enforce mode only.
It needs a token with `actions: write`:

```yaml
    permissions:
      actions: write
    steps:
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: enforce
          fail-fast: true
          github-token: ${{ github.token }}
```

Without a token, BuildFence logs a warning and fails at teardown instead.

## Reading a block

A blocked request gets a `403` with a short plain-text body.
The body names the host, port, protocol, method, path and the reason.
The query string in the path is redacted.
Request headers and bodies are never echoed back.

The `X-BuildFence-Block-Reason` header carries a machine-readable reason:

| Reason | Meaning | Suggests a rule? |
| --- | --- | --- |
| `policy-miss` | No rule allows this destination | Yes |
| `private-ip` | An allowed name reached a private address | No |
| `domain-fronting` | The `Host` header names a host not allowed | No |
| `cert-identity` | The upstream certificate is invalid for the host | No |
| `method` | The rule allows the host but not this method | No |
| `exfil` | The request carries secret material | No |

- `private-ip` covers private, loopback and cloud metadata addresses.
- For `policy-miss`, the body has a ready-to-paste rule for this host, port, protocol and path.
- For `method`, the body says to add the method to that rule's `methods`, or to drop `access: read-only`.
- Security blocks never suggest widening the policy.

A failing `curl` or `npm` call shows what to add in the job log:

```text
reason:   policy-miss: no rule in the network policy allows this destination

If this destination is expected, add this rule under the policy's
`rules:` (review it first; widen or drop `paths` only as needed):

  - name: "allow evil.example.com"
    allow:
      domains: ["evil.example.com"]
      ports: [443]
      protocols: [https]
      paths: ["/steal"]
```

Review a suggested rule before you add it.
Rule fields are described in the [policy reference](policy.md).

## A broken boundary at teardown

Native-mode teardown checks that the firewall rules setup installed are still in place.
A rule deleted mid-job means part of the job ran unenforced.

- In enforce mode, a broken boundary fails the job.
- With `fail-on-block: false`, it is a warning.
- In monitor mode, it is a warning.

Setup fails in enforce mode if it can't install the IPv6 rejects, for example on a kernel without `ip6t_REJECT`.
The problem then shows up at setup, not at teardown.

What teardown checks is listed in [how it works](how-it-works.md).
The result is in the report's [intercept health](reports.md#intercept-health) section.

## Related

- [New-destination baseline](baseline.md) flags drift without blocking anything.
- [GitHub-hosted runner rules](policy.md#github-hosted-runner-rules) are needed for long enforce jobs on hosted runners.
- [Configuration](configuration.md) lists every input.
