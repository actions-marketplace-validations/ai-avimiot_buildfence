---
title: Compliance evidence
description: >-
  How BuildFence reports can serve as evidence for build-time network controls,
  the OWASP CI/CD risks it helps with, and how to sign a report.
---

# Compliance evidence

BuildFence's reports can serve as evidence for build-time network controls.
BuildFence doesn't make you compliant on its own.
This page maps the reports to common frameworks and shows how to sign them for an auditor.

To produce a first report, follow the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).
What a report contains is described in [Reports](reports.md).

## Frameworks

| Framework | Evidence BuildFence can provide |
| --- | --- |
| SOC 2 | Network activity logs for the build process |
| PCI DSS 4.0 | Monitoring evidence for CI/CD, which is in scope |
| NIST 800-53 | Supporting evidence for AU, SC and SI controls |
| EU NIS2 | Evidence for supply-chain security measures |

- AU is Audit and Accountability.
- SC is System and Communications Protection.
- SI is System and Information Integrity.

The report is produced on the runner and is not tamper-proof.
Sign it if an auditor needs proof it wasn't edited.

## OWASP CI/CD Top 10

BuildFence helps with 5 of the [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/):

| Risk | How BuildFence helps |
| --- | --- |
| SEC-3 Dependency Chain Abuse | Flags unexpected connections during package install |
| SEC-4 Poisoned Pipeline Execution | Blocks unexpected calls from a compromised step |
| SEC-6 Insufficient Credential Hygiene | Detects secrets sent to unallowed hosts |
| SEC-8 Ungoverned 3rd Party Services | Enforces a list of approved destinations |
| SEC-10 Insufficient Logging and Visibility | Logs network activity for every instrumented build |

Blocking happens in enforce mode only, see [Enforce mode](enforce.md).
Secret detection is described in [Exfiltration detection](exfiltration.md).

## Signed report evidence

An auditor may want proof that a report is the one the build produced.
BuildFence doesn't sign anything itself, because signing needs a service and BuildFence calls none.

You can sign the report in your own workflow with [GitHub artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations).
This is your choice to opt in to:

- It uses GitHub's attestation API and Sigstore.
- Public repositories use the public-good Sigstore instance. Private ones use GitHub's own.
- Private repositories need GitHub Enterprise Cloud.

### Signing

Use the two-step variant, so the report exists before the attestation step runs:

```yaml
    permissions:
      contents: read
      id-token: write            # sign with the job's OIDC identity
      attestations: write        # store the attestation
      artifact-metadata: write
    steps:
      - uses: ai-avimiot/buildfence/native-proxy/action-setup@v4
        with:
          mode: enforce

      # your normal workflow steps

      - uses: ai-avimiot/buildfence/native-proxy/action-teardown@v4
        if: always()

      - uses: actions/attest@v4   # pin to a commit SHA in production
        if: always()
        with:
          subject-path: /tmp/report/report.json
```

The attestation runs after teardown, when BuildFence has stopped enforcing.
Its calls to GitHub and Sigstore need no policy rules.

The single-step action can't do this.
It writes the report in a post step, after every step of the job.

### Verifying

Download the `network-report-<job>` artifact and run:

```bash
gh attestation verify report.json --repo OWNER/REPO
```

To also check which workflow produced it, add:

```bash
--signer-workflow OWNER/REPO/.github/workflows/build.yml
```

To check without calling the attestation API:

1. Run `gh attestation download` to save the bundle.
2. Run `gh attestation verify report.json --bundle <file> --repo OWNER/REPO`.

The certificate chain still comes from GitHub's or Sigstore's trust root.
For a fully offline check, first run `gh attestation trusted-root`.
Then pass its output with `--custom-trusted-root`.
