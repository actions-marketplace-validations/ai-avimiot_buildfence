# Migrating to BuildFence v2.0

**Nothing is required.**
v1 policies parse unchanged, every input keeps its meaning, and the defaults keep v1 behaviour.
Change the tag and your pipeline behaves as before:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v2
```

The major version marks a new policy schema and a new capability.
Nothing breaks.
This guide covers what changed and what you may want to turn on.

> **Moving on to v3?** v3.0 has breaking changes. See [Migrating to v3.0](migrating-to-v3.md).
> They are the internal-address guard on `version: "2"` policies, no Docker socket in container-mode job containers, and IPv6 and teardown checks that fail closed.
> This guide covers v2.x only.

## What changed without asking you

### QUIC and UDP entries no longer disappear from reports

Connections used to be deduplicated by `(destination IP, port)`, ignoring the transport.
A UDP entry to a host already recorded over TCP was dropped as a repeat.

That hid almost all QUIC.
An HTTP/3 client contacts a host over TCP/443 first, so every later UDP/443 datagram looked like a duplicate.
Enforce mode still rejected the traffic, because those rules are separate.
Monitor mode, which you run first to learn what your pipeline does, showed nothing.

**What you may notice:** monitor-mode reports can now have more entries for the same pipeline.
Those connections always happened. They were dropped from the report.

## What you can opt into

### Exfiltration detection (policy `version: "2"`)

To an allowlist, a token sent to a host your policy allows is an ordinary request.
BuildFence terminates TLS, so it can read the request itself.

Bump the version and add the block:

```yaml
version: "2"          # was "1"
mode: enforce

exfiltration:
  mode: block                        # off (default) | warn | block
  detectors: [env-secrets, patterns]
  watch_env: [GITHUB_TOKEN, NPM_TOKEN]

rules:
  - name: "Artifact store"
    allow_request_body: true         # opt this destination out of scanning
    allow:
      domains: ["uploads.example.com"]
      ports: [443]
      protocols: [https]
```

Read [SECURITY.md](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#payload-scanning) first.
With this on, the proxy holds your watched secret values in memory for the whole job.

**Roll it out in `warn` first.**
Findings are recorded and nothing is blocked.
You learn whether a legitimate request carries a credential before it starts failing.
Examples are an upload to an artifact store or a login to a private registry.
Move to `block` once the report is clean, or the exceptions have `allow_request_body: true`.

### Running without TLS interception

New in v2.0.
Clients that pin certificates or use mutual TLS refuse the certificate BuildFence presents.
Before v2.0 they had no good option.

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v2
  with:
    mode: enforce
    tls-intercept: 'false'   # no MITM at all
    dns: 'true'
```

No CA is created or installed and no proxy starts.
Those clients see the real certificate chain and work as before.
Enforcement falls back to the DNS layer, and conntrack logs the connections.

You keep domain allowlisting and a record of what was contacted.
You lose path rules, payload scanning and certificate verification, because nothing is in the TLS path to provide them.

BuildFence now also **detects pinning and names it**.
A client that refuses the forged certificate is recorded.
The report lists the host with the available fixes, so you don't get an unexplained handshake error in your build step.

### Naming who made each connection

New in v2.0.
Attribution says which client sent each request.
The free tier is on by default: `attribution: client` reads the `User-Agent` from requests BuildFence has already decrypted.
It costs nothing and needs no privileges.
Existing workflows gain a "who made these connections" section without any change.

If you want the process itself, rather than the name it reports:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v2
  with:
    mode: enforce
    attribution: process     # names the process behind the request
```

That starts a small root-owned helper on the runner, because only the owner or root can read `/proc/<pid>/fd`.
Read [Process attribution](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#process-attribution) before you turn it on.
This matters most if you also want `attribution-cmdline`, which records command lines and is off by default.

`attribution: off` restores the v1.x behaviour: no attribution collected and nothing added to the report.

`attribution: client` needs TLS interception to have anything to read.
With `tls-intercept: false` there is no decrypted request, so only `process` mode reports anything.
Setup tells you this, so you don't get an empty section.

### Version rules

| Policy | Behaviour |
| --- | --- |
| `version: "1"` | Parses as before. Payload scanning is off and unavailable |
| `version: "2"` | All of v1, plus `exfiltration:` and `allow_request_body` |

From v3.0, `version: "2"` also turns on the internal-destination guard and accepts `allowed_ips`, `methods` and `access`.
See [Migrating to v3.0](migrating-to-v3.md#internal-address-guard-on-every-version-2-rule).

v2 keys in a v1 policy are **refused**.
A file with `exfiltration: {mode: block}` under `version: "1"` fails to parse.
Otherwise it would run without the control, and you would believe you had it.

> **YAML note:** `mode: off` works.
> Bare `off` is a boolean in YAML 1.1, and BuildFence maps it back to the word you typed.
> `"off"` and `'off'` work too.

## New in CI, not in your pipeline

The repository now runs an [adversarial bypass suite](https://github.com/ai-avimiot/buildfence/blob/main/.github/workflows/bypass-suite.yml).
It tries to get past BuildFence's interception and checks each outcome, including the cases BuildFence doesn't catch.
The results are listed in [Known blind spots](hardening.md#known-blind-spots).
That information used to be spread across `SECURITY.md`. Now CI checks it on every change.

Nothing about this runs in your pipeline.

## What did not change

- Every action input and output keeps its name and meaning.
- Monitor mode still never blocks anything.
- The report is still metadata only, and query strings are still redacted.
- BuildFence still makes no network calls of its own: no telemetry, no account, no policy service, no data fetched at build time.

[Back to the BuildFence home page](index.md)
