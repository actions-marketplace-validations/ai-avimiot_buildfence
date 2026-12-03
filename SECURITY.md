# Security policy

This page covers supported versions, how to verify released images, what enforce mode covers, and how to report a vulnerability.

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
| ------- | --------- |
| Latest  | Yes       |
| Older   | No        |

## Verifying released images

BuildFence publishes three images to GHCR:

- `ghcr.io/ai-avimiot/buildfence`
- `ghcr.io/ai-avimiot/buildfence-proxy`
- `ghcr.io/ai-avimiot/buildfence-runner`

Each image is signed with [cosign](https://github.com/sigstore/cosign), keyless through GitHub OIDC.
Each also carries GitHub build-provenance and SBOM attestations.

### Requires cosign v3 or newer

> **Breaking:** since the `sigstore/cosign-installer` v4 upgrade, signatures are stored as OCI 1.1 referring artifacts.
> They are no longer stored under the legacy `sha256-<digest>.sig` tag.
> cosign v2 can't verify these images and fails with `no signatures found`.
> Install cosign v3 or newer (`brew install cosign`, or the [official releases](https://github.com/sigstore/cosign/releases)).
>
> Images published before that change still carry legacy `.sig` tags, and cosign v2 can verify them.

### Verify the signature

```bash
ISSUER=https://token.actions.githubusercontent.com
WORKFLOW='^https://github.com/ai-avimiot/buildfence/\.github/workflows/build-image\.yml'
IDENTITY="${WORKFLOW}@refs/(heads/main|tags/v.*)\$"

cosign verify \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity-regexp="$IDENTITY" \
  ghcr.io/ai-avimiot/buildfence:latest
```

The identity check confirms the image was built by this repository's `build-image.yml` workflow, from `main` or a release tag.
A manually dispatched run on another branch doesn't match.

To pin an exact release, use `--certificate-identity` with the full ref instead, for example:
`https://github.com/ai-avimiot/buildfence/.github/workflows/build-image.yml@refs/tags/v1.0.8`.

A tag can be moved to another image.
When you need a fixed image, verify by digest:

```bash
cosign verify ... ghcr.io/ai-avimiot/buildfence@sha256:<digest>
```

### Verify build provenance

Each image also carries a GitHub attestation, which you can verify without cosign:

```bash
gh attestation verify oci://ghcr.io/ai-avimiot/buildfence:latest \
  --repo ai-avimiot/buildfence
```

### Inspect the SBOM

Each image has an SPDX SBOM attestation.
With `ISSUER` and `IDENTITY` set as above:

```bash
cosign verify-attestation --type https://spdx.dev/Document/v2.3 \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity-regexp="$IDENTITY" \
  ghcr.io/ai-avimiot/buildfence:latest \
  | jq -r '.payload | @base64d | fromjson | .predicate'
```

## Enforcement boundary

<a id="enforcement-boundary-what-enforce-actually-covers"></a>

In enforce mode, mitmproxy inspects and blocks traffic at the application layer.
Traffic reaches it through an iptables redirect of TCP ports 80 and 443, IPv4, in the host network namespace.
This section lists what that covers in native mode.

What a block does to the job (fail, continue or observe) is described in [enforce mode](docs/enforce.md).
How to close the gaps is in [hardening](docs/hardening.md).

| Traffic | Default (enforce) | With hardening |
| --- | --- | --- |
| HTTP and HTTPS, TCP 80/443, IPv4 | Inspected, blocked if not allowed | Same |
| QUIC (UDP 443), DoT and DoQ (853) | Rejected | Same |
| Plain DNS to other resolvers | Rejected, except for root | Same |
| IPv6 web and DoT | Rejected | Same |
| Other TCP ports | Logged, not blocked | Same |
| Containers started by build steps | Logged as IP metadata | Judged by SNI with `container-egress` |
| Steps that use sudo | Can bypass | Closed by `disable-sudo` and `disable-docker` |
| Connections open before setup | Not seen | Run BuildFence first |
| Traffic after teardown | Not monitored | No gap with `disable-sudo` |
| `transparent: false` | Not a boundary | Use `transparent: true` |

Each gap that is logged but not blocked raises a `::warning::` and a `health.json` flag.

### With TLS interception off

With `tls-intercept: false` no proxy runs and no CA is installed.
None of the TLS inspection below applies.

- Enforcement is DNS-layer only. A name that isn't allowed gets `NXDOMAIN`.
- Direct DNS to other resolvers and DoT on 853 are rejected for every user except root.
- Connections are logged as IP and port metadata through conntrack. A hard-coded IP or `curl --resolve` still connects, because it never asks for a name.

Use it when the workflow pins certificates or uses mutual TLS.
See [certificate pinning and mTLS](docs/tls.md#certificate-pinning-and-mtls).

### HTTP and HTTPS on ports 80 and 443

This path carries nearly all CI egress.
TLS is terminated, each request is matched against the policy, and disallowed requests are blocked.

- Raw TCP: a connection on port 80 or 443 that speaks neither TLS nor HTTP is checked when it starts. If the destination isn't allowed, it is killed before any byte is relayed.
- Upstream identity: an allowed connection is blocked if the upstream certificate isn't issued for the requested name. This includes IP-only certificates and certificates without the `serverAuth` usage.
- Domain fronting: if the `Host` header names a different host than the SNI, the policy must allow both names.

### Rejected protocols

In enforce mode these are rejected, so clients fall back to the TCP path the proxy inspects.
They are not inspected themselves.

- QUIC and HTTP/3 on UDP 443.
- DNS-over-TLS and DNS-over-QUIC on 853.
- IPv6 HTTP, HTTPS and DoT. The proxy is IPv4-only, so uninspected IPv6 is refused. Setup fails in enforce mode if it can't install these `ip6tables` rejects. `AAAA` queries for allowed names get an empty answer, so clients don't try the IPv6 path.

### Direct DNS

With `dns: true`, plain DNS (TCP and UDP 53) to anything other than the local interceptor is rejected in enforce mode, for every user except root.

- `resolv.conf` points at the interceptor, but a step can ignore it. A step that queried `8.8.8.8` directly resolved names that never appeared in the DNS log.
- Root is exempt because the interceptor itself forwards queries upstream as root.
- This closes a visibility gap, not a bypass. Resolving a name elsewhere never granted egress, because enforcement checks the SNI at connection time.

### Internal destinations

Under policy `version: "2"`, BuildFence refuses an allowed name whose address is internal, unless the rule lists it in `allowed_ips`.
This applies to the upstream address and to DNS answers (`A` and `AAAA`).

- Internal means loopback, link-local, private, CGNAT, unique-local, reserved or a cloud metadata endpoint.
- `version: "1"` policies are not checked.

### Other ports and IPv6

- TCP on other ports (8443, git over SSH on 22, `git://` on 9418) is logged with IP and port, but the policy isn't applied.
- IPv6 egress, on a runner that has it, is logged through `ip6tables`. It is not inspected in either mode, and web and DoT traffic is rejected in enforce mode.
- Full IPv6 support is on the roadmap. It is not a current guarantee.

### Containers started by build steps

Container traffic goes through the `FORWARD` chain, not `OUTPUT`.

- Default: logged as IP metadata, not TLS-inspected.
- With `container-egress: true`, bridge HTTP, HTTPS and DNS go to BuildFence and are judged like host traffic. Container TLS is judged by SNI and destination and relayed without decryption.
- In enforce mode, QUIC, DoT and TCP DNS from containers are rejected.
- In enforce mode, new TCP 80/443 to a private host that isn't on a Docker bridge is reset, because it skipped the proxy.
- In enforce mode, new forwarded traffic from other interfaces (podman, LXD, libvirt, custom-named bridges) is rejected, and so is container IPv6.

See [containers](docs/containers.md#containers-started-by-build-steps) for the limits.

### Steps that use sudo

On GitHub-hosted runners the job user has passwordless `sudo`.
Root can flush the iptables rules, stop the proxy, or run as `buildfenceuser`, whose traffic isn't redirected.
BuildFence protects against code that runs without root.

- Fix: [`disable-sudo: true`](docs/hardening.md#sudo-lockdown) with `disable-docker: true`. The Docker socket is root by another name.
- `disable-sudo` without `disable-docker` leaves the socket open, and teardown flags that in `health.json`.
- `disable-sudo` also masks cron and takes `/opt` back from the runner user. Setup fails if either is still exposed.
- Every path to the root helper must be owned by root. A directory the runner user owns fails even at mode `0555`, since the owner can change the mode back.
- Root paths outside sudo and Docker are not audited. Examples are a root process started before setup, or privileges a custom image grants.

At teardown BuildFence checks that every rule and process setup installed is still there, and fails an enforce job if not.
See the [boundary check](docs/how-it-works.md#teardown-boundary-check).

### Proxy listeners

`mitmdump` binds every address.
Setup limits the proxy port to loopback before the proxy starts, so another host on the LAN or VPC can't use it.
With `container-egress`, the Docker bridges are also allowed, and the container DNS port (UDP 15353) gets the same limit.

### The verdict and report run as the job user

The action's files under `_actions/` belong to the runner user.
A malicious step can edit the teardown or post-step, and make the job pass or the report look clean.

- The step can't undo the blocking without root. The proxy runs as `buildfenceuser` from a root-owned copy in `/opt/buildfence`, so the addon and policy can't be swapped mid-job.
- Teardown reads its mode, `fail-on-block` and baseline settings from a root-owned file. Rewriting `GITHUB_ENV` doesn't change them.
- Inline Python in setup and teardown runs with `python3 -I`, so modules planted in the workspace aren't loaded.
- Read enforce mode as "disallowed egress doesn't leave the runner". The report is not a tamper-proof audit log.

### After teardown

Teardown removes the rules before the report is uploaded.
A background process the build started can send traffic in that window, unmonitored.

- Stop long-lived background processes in your own steps if this matters.
- With `disable-sudo: true` the rules are never removed, so the window doesn't exist.

### Explicit proxy mode

With `transparent: false` the proxy runs as the job user and relies on `HTTP_PROXY`.
Any process can ignore the variables or stop the proxy.
Use it for convenience, not as an enforcement boundary.

### Connections open before setup

The redirect is a `nat` rule, which the kernel checks once per connection.
Connection logging matches `--ctstate NEW`.
A socket opened by an earlier step keeps its original path, and isn't redirected, inspected or logged.

- When BuildFence is the first step, nothing is open yet.
- Put it first.

### What the report contains

The report holds connection metadata only.
URL query strings are redacted, and headers and bodies are never written.
In a job with live credentials, treat that report content and this boundary as the contract.
See [reports](docs/reports.md).

### Container mode

The monitored Docker network is created with `--internal`.
It has no route off the host except through the proxy container, which is attached as the gateway.

In `pipeline-command` mode:

- A separate namespace-holder container sets the route, and the pipeline joins its namespace.
- The pipeline and the holder run with `NET_ADMIN` and `NET_RAW` dropped and `no-new-privileges` set. The pipeline can't change its route or craft raw frames to the gateway.
- Other default capabilities stay, so `apt-get` as root still works.

In `workflow-file` (act) mode:

- The orchestrator routes each job container through the proxy from outside, as act starts it.
- Job containers get no `NET_ADMIN`, and `NET_RAW` is dropped. The injected first step waits for the route and fails the job if it never appears.
- act runs with `--container-daemon-socket -`, so the Docker socket isn't mounted into job containers. A workflow that runs `docker` itself won't work there.

Ports other than 80, 443 and 53 are forwarded and logged, as in native mode.
Releases up to v2.1.2 sent `pipeline-command` HTTP and HTTPS around the proxy. Upgrade if you use one.

## Payload scanning

Policy `version: "2"` adds opt-in [exfiltration detection](docs/exfiltration.md).
It scans request bodies and query strings for secrets.
It scans headers only with `scan_headers: true`.
Headers are skipped by default because they carry legitimate authentication, such as an `Authorization:` header sent to its own host.

It is **off by default**.
If you turn it on, the proxy holds your secret values in memory.
To recognise `GITHUB_TOKEN` leaving the runner, the proxy has to know its value.
Values named in `watch_env` are read at setup and kept by the proxy for the life of the job.

That makes the proxy a more valuable target.
The mitigations, most important first:

- Values are never written to an artifact. A finding records the variable name or pattern class, a count, and a fingerprint keyed with a random per-run salt. The salt is never saved, so nobody reading `report.json` can reverse the fingerprint.
  - A property test over arbitrary secret shapes checks that no watched value reaches a finding.
  - An end-to-end test checks that `connections.jsonl` contains the variable's name but never its value.
- The values aren't passed on the command line. `argv` is world-readable through `/proc/<pid>/cmdline`. The values go through a file owned by `buildfenceuser`, created with mode `0600` before anything is written to it.
- The file doesn't outlive the job. The setup rollback trap removes it on failure, and teardown removes it on success, so later steps on the runner can't read it.
- Bodies are read, never kept. Scanning happens in memory during the request. No request or response content is stored.

Limits:

- Only the first `max_scan_bytes` (default 1 MiB) of each request is scanned. A secret placed after that point in a larger body isn't seen.
- Rules with `allow_request_body: true` are not scanned.
- `env-secrets` and `patterns` can block. `entropy` never blocks, because it fires on checksums, cache keys and minified assets.

If the proxy must not hold secret values, leave `exfiltration.mode` at `off` (**default**).
BuildFence then enforces by destination only, and no secret value enters the process.

## Process attribution

[`attribution: process`](docs/attribution.md) runs a root-owned helper on the runner for the life of the job.
The default, `attribution: client`, doesn't.
It reads the `User-Agent` from a request the proxy has already decrypted, and needs no privileges.

The helper needs root because `/proc/<pid>/fd` is readable only by its owner or root.
Build steps run as the runner user and the proxy as `buildfenceuser`, so neither can see the other's sockets.
The privilege lives in a separate process that only answers "which process owns this socket", so mitmproxy doesn't get it.

What limits the helper:

- It answers, it never acts. It serves one request type over a unix socket: a source port or destination in, a process description out. It can't change policy or affect whether a connection is allowed.
- The socket isn't world-reachable. It is created as `root:<proxy group>` with mode `0660`, or `0600` if the group can't be resolved.
- No external dependencies. The audit tier speaks the netlink audit protocol directly. Nothing outside your allowlist is installed: no `auditd`, no `libaudit`.
- The audit rule doesn't outlive the job. A rule left behind would generate records for every later job on that runner.
  - The helper deletes the rule on SIGTERM, and both the setup rollback trap and teardown stop the helper.
  - Teardown also kills any helper whose pid file was lost.
  - If the helper had to switch the audit subsystem on, it switches it off again.
- An existing audit consumer is left alone. Only one process at a time receives audit records, such as `auditd` on a self-hosted runner.
  - Taking delivery over, then handing it back at teardown, would silence that consumer for good. So the helper declines the audit tier and falls back to `/proc` lookups.
  - A stale owner whose process is gone doesn't block the tier. The kernel doesn't clear the setting when that process dies.
- Its output is bounded. Process names, binary paths and parent names are truncated and reduced to a safe character set. An `argv[0]` is whatever the caller chose, and it ends up in `report.json` and the job summary.
- It reads one environment variable. For [step attribution](docs/attribution.md#which-step-made-the-connection) it reads `/proc/<pid>/environ` of the process or its parent, which holds every secret the step was given. Only `GITHUB_ACTION` is kept, reduced to `[A-Za-z0-9_.-]`. The rest is discarded and never recorded or logged.
- Explicit-proxy mode runs without the audit tier. There the proxy runs as the runner user, so its own connections can't be filtered out by uid. Socket lookups still name processes; only short-lived processes are missed. `report.json` records the mode in effect, so "nothing attributed" can be told apart from "attribution wasn't running".

### Command lines

`attribution-cmdline` is off by default.
Command lines often carry credentials, for example `curl -H "Authorization: Bearer ..."` or `npm publish --//registry:_authToken=...`.
`/proc/<pid>/cmdline` is already world-readable on the runner.
Recording it puts those values in an uploaded artifact, which is a wider exposure.

- The string is scrubbed against your watched secret values and the payload scanner's credential patterns, so a token missing from `watch_env` is still removed.
- If the watched-secrets file couldn't be written, setup doesn't record command lines at all.
- A redactor can't recognise a custom internal credential format. If your pipeline passes credentials in such a format and they aren't in `watch_env`, leave this off.

### When the helper fails

A helper that can't start downgrades attribution to `client` with a warning.
The proxy stops asking a helper that stops answering.
Attribution is reporting only, so losing it never changes whether traffic flows.

## Reporting a vulnerability

**Please don't report security vulnerabilities through public GitHub issues.**

Use [GitHub Security Advisories](https://github.com/ai-avimiot/buildfence/security/advisories/new) to report a vulnerability privately.
We can then triage and fix it before public disclosure.

Please include:

- a description of the vulnerability and its impact;
- steps to reproduce, or a proof of concept;
- affected versions;
- any mitigations you know of.

## Response timeline

- Acknowledgement: within 5 business days of your report.
- Triage and assessment: within 10 business days.
- Fix and disclosure: agreed with the reporter, with a target of 90 days depending on severity and complexity.

## Scope

These count as security issues for this project:

- bypassing network policy enforcement;
- exposing or leaking traffic data outside the intended scope;
- certificate or TLS handling flaws that allow interception beyond BuildFence's monitoring role;
- privilege escalation in Docker containers or on the host;
- injection in policy files, configuration parsing or CI/CD workflow generation;
- disclosure of credentials or secrets captured during monitoring.

These are **out of scope**:

- issues in third-party dependencies (report them upstream);
- the proxy's intentional TLS interception, which is BuildFence's core function;
- issues that only affect development or test environments with no production impact;
- denial of service that needs physical or privileged host access.
