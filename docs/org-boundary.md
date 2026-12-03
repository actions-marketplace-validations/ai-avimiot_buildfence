---
title: Org boundary check
description: >-
  Cap what any repository's BuildFence policy may allow, with an offline check
  that runs as a required status check on policy changes.
---

# Org boundary check

A platform team can cap what any repo policy may allow.
`scripts/policy_boundary.py` compares repo policies against an org-wide boundary policy.
Read this page if you run BuildFence across many repositories.
For the policy format, see the [policy reference](policy.md).

## Running the check

The boundary is an ordinary policy file.
Its `mode` is ignored.
The check runs offline.

```bash
python3 scripts/policy_boundary.py \
  --boundary org-boundary.yml \
  .github/buildfence/*.yml
```

It passes only if every rule of every checked policy is covered by the boundary.

| Exit code | Meaning |
| --- | --- |
| `0` | Every rule is covered |
| `1` | At least one rule is not covered |
| `2` | A file is unreadable or invalid |

On exit code `1` it prints one explanation per failing rule.
Under GitHub Actions it also adds `::error::` annotations.

## What counts as covered

A repo rule passes if one boundary rule covers it on every field:

- `domains`: every name the rule's pattern can match.
- `ports`: a subset. Empty means all ports, so only a boundary rule with empty `ports` covers it.
- `protocols`: a subset.
- `paths`: a glob subset. Empty means all paths.
- `methods`: a subset. Empty means all methods.
- `allowed_ips`: each CIDR inside a boundary CIDR.
- `allow_request_body: true`: the boundary rule sets it too.
- `tls: passthrough`: the boundary rule sets it too.

Some cases need more detail:

- Wildcards are compared as globs. `*.a.com` covers `*.b.a.com` and `x.a.com`, but not `a.com`.
- `a.com` never covers `*.a.com`.
- `allowed_ips` is checked on every rule, including one with no protocols, because the DNS layer uses it.
- A domain that names an internal address or `localhost` is exempt in the boundary rule too.
- A `version: "1"` rule skips the internal-address check, so it passes only a `version: "1"` boundary.

Anything the checker can't prove counts as a failure.

## Using it in CI

Run the check as a required status check on policy changes:

```yaml
on:
  pull_request:
    paths: [".github/buildfence/**"]
jobs:
  policy-boundary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/checkout@v6
        with:
          repository: ai-avimiot/buildfence
          ref: v3
          path: .buildfence
      - run: python3 -m pip install --quiet pyyaml
      - run: >-
          python3 .buildfence/scripts/policy_boundary.py
          --boundary .github/org-boundary.yml
          .github/buildfence/*.yml
```

Keep the boundary file where repo authors can't change it in the same PR.
Protect it with CODEOWNERS, or check it out from an org repo.
Then mark `policy-boundary` as required in branch protection.

Back to the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).
