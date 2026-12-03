---
title: Reports
description: >-
  The files BuildFence writes for every run, what they record and never record,
  intercept health, and uploading findings to the GitHub Security tab.
---

# Reports

BuildFence writes a report for every run.
This page lists the files, what they contain and what they never contain.
It also shows how to send findings to the GitHub Security tab.

The report appears in the Job Summary and as an artifact named `network-report-<job id>`.
To get a first report, follow the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Report files

| File | Contents |
| --- | --- |
| `report.json` | Full machine-readable report |
| `summary.txt` | Plain-text summary for CI logs |
| `summary.md` | Job Summary with tables and collapsible sections |
| `buildfence.sarif` | SARIF 2.1.0 findings for the Security tab |
| `health.json` | Intercept health, see below |

With a baseline, the artifact also holds `baseline.network-policy.yml`.
See [New-destination baseline](baseline.md).

## What a report includes

- Each destination: domain, port, protocol, request count and bytes transferred.
- One record per connection for raw TCP, `tls: passthrough` and relayed container TLS.
  - The proxy logs it at its first message, and again when it ends or the proxy stops. Both lines share a `conn_id`. The report merges them into one record with the total bytes.
  - A connection still open at teardown keeps the byte count of its first message. This happens under `disable-sudo`, where the proxy never stops.
  - A connection the policy doesn't allow is logged once, at its first message.
- TLS certificate details: issuer CA, validity, and warnings for untrusted or self-signed certificates.
- Names for raw-IP destinations, taken from the job's own DNS log with no extra lookups.
- A DNS query log: every domain lookup and the IPs it resolved to.
- Policy analysis: which rules matched, which were unused, and suggested policy YAML for unmatched destinations.
- Proxy errors, see below.
- Possible DNS tunnelling, see below.
- IP enrichment, if you turn it on.

### Proxy errors

`proxy_errors` counts requests that failed with a `502` because the proxy's upstream connection reached the proxy itself instead of the server.
Nothing was sent, and the request is safe to retry.
It doesn't count as a block.

### Possible DNS tunnelling

The report flags query names that carry more random-looking data than one hashed label.
Hex, base32 and base36 data are all checked.
A 32-hex ELB or ECR name is not flagged.
It also flags 10 or more distinct such names under one zone, which suggests data split into short chunks.

Each label segment is compared with the entropy of random text over its own alphabet, so hex is caught too.

This is a heuristic, and a careful tunnel can stay under it.
It only reports and never blocks a query.
The control that stops DNS exfiltration is a policy with no wildcard DNS rule.

### IP enrichment

Set `ip-enrichment: true` to add the ASN owner, country and reverse DNS of each destination IP.

It is off by **default**.
The lookups go to Team Cymru's public DNS service and to your resolver's reverse zones.
That tells a third party every destination your build reached.
With it off, report generation makes no network calls.

## What is never recorded

The report holds connection metadata only.
This makes it safe to run in jobs that hold live cloud credentials.

- It records host, port, method, path, byte counts, TLS SNI and the certificate chain.
- It never records request headers, bodies or cookies.
- The URL query string is redacted before logging, for example `/download?<redacted>`.

Query strings often carry credentials, such as presigned-URL signatures, `?access_token=` and API keys.
The proxy decrypts TLS, so it could see them.
Redaction keeps them out of the uploaded artifact.

Running in credentialed and deploy jobs is covered in [TLS interception](tls.md).
The report is produced on the runner and is not tamper-proof.
To prove it wasn't edited, [sign it](compliance.md#signed-report-evidence).

## Intercept health

Every report has an intercept health section, in `health.json` and in the Job Summary.
It shows:

- whether the proxy and DNS server were still alive at teardown
- how many entries each interception path recorded
- whether the firewall boundary was still intact, as `boundary_intact` and `boundary_missing`

A broken intercept is reported as broken.
It can't pass as a clean run with zero connections.

A broken boundary is a warning in monitor mode and fails the job in enforce mode.
See [Enforce mode](enforce.md#a-broken-boundary-at-teardown).
What teardown checks is listed in [how it works](how-it-works.md).

## GitHub Security tab

You can upload the SARIF report so blocked connections show up as code scanning alerts.

| Rule | Finding |
| --- | --- |
| `NFW-001` | Blocked connection, or `would_block` in monitor mode |
| `NFW-002` | Untrusted TLS certificate |
| `NFW-003` | New destination, not in the baseline |

This needs the two-step variant.
Teardown writes the SARIF file, so the upload step must come after an explicit teardown.
The single-step action writes it in a post step after the whole job, so a mid-job upload would find nothing.

```yaml
    permissions:
      security-events: write
    steps:
      - name: Start BuildFence
        uses: ai-avimiot/buildfence/native-proxy/action-setup@v4
        with:
          mode: monitor

      # your normal workflow steps

      - name: Stop BuildFence
        if: always()
        uses: ai-avimiot/buildfence/native-proxy/action-teardown@v4

      - name: Upload to Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: /tmp/report/buildfence.sarif
          category: buildfence
```

Findings appear under Security, then Code scanning.
They have severity levels and persist across runs.
You manage them with GitHub's normal alert tools.
