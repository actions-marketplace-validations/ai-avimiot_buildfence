---
title: Exfiltration detection
description: >-
  How BuildFence scans outbound requests for secrets, what the report records
  about a finding, and what the scan costs.
---

# Exfiltration detection

This page covers secret scanning of outbound requests.
Read it if a job holds credentials and its policy allows hosts that accept uploads.
Set up BuildFence first with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

An allowlist stops a build step that sends your `GITHUB_TOKEN` to an unlisted host.
It does not stop the same token sent to a host you allow, such as a gist, a chat webhook or your own object store.
That request is an ordinary `POST`.
BuildFence decrypts TLS on the runner, so it can read the request and look for the secret.

## Turn it on

Exfiltration detection is off by default.
It needs policy `version: "2"`.
Version 2 also turns on the [internal-address guard](migrating-to-v3.md#internal-address-guard-on-every-version-2-rule).
Read [Migrating to v2.0](migrating-to-v2.md) first, and roll out with `mode: warn` before `mode: block`.

```yaml
version: "2"
mode: enforce

exfiltration:
  mode: block                        # off (default) | warn | block
  detectors: [env-secrets, patterns]
  watch_env: [GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, NPM_TOKEN]

rules:
  - name: "Artifact store"
    allow_request_body: true         # this endpoint is meant to receive credentials
    allow:
      domains: ["uploads.example.com"]
      ports: [443]
      protocols: [https]
```

Use `allow_request_body: true` on a rule whose host is meant to receive credentials.

## What it scans

BuildFence scans request bodies and query strings.
It does not scan headers by default.
A credential in an `Authorization:` header to an allowed host is almost always login, from tools such as `gh`, `git` or artifact uploads.
Blocking it would break ordinary builds.

To scan headers too, set `scan_headers: true`.
Expect to add `allow_request_body: true` to every host your job logs in to.

## Detectors

| Detector | Matches | Blocks? |
| --- | --- | --- |
| `env-secrets` | Values of the env vars in `watch_env` | Yes |
| `patterns` | Known credential formats | Yes |
| `entropy` | High-entropy blobs | No, report only |

- `env-secrets` also matches the base64, URL-encoded and hex-encoded forms of each value.
- `env-secrets` compares against your own secret values, so it needs no guessing and gives almost no false positives.
- `patterns` matches `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xox*`, PEM private keys and JWTs.
- `entropy` never blocks. It fires on checksums, cache keys and minified files.
- Values shorter than 12 characters are ignored. Short values such as `true` or a port number appear in nearly every request.

## What the report records

The report never contains the secret.
`report.json` is uploaded as a build artifact, so logging a match would publish the credential.

Each finding records:

- the source: the env var name or the pattern class
- a count
- a fingerprint keyed with a per-run salt

Repeats of the same value collapse into one finding within a report.
The fingerprint can't be matched outside that report.
See [Reports](reports.md) for the rest of the report.

## What it costs

The proxy keeps your watched secret values in memory to compare against them.
Read [Payload scanning in SECURITY.md](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#payload-scanning) before you turn this on.
