---
title: New-destination baseline
description: >-
  Flag destinations a job has not reached before, by diffing each run against a
  committed baseline or the last good run.
---

# New-destination baseline

The baseline flags any destination a job reaches that it hasn't reached before.
Use it to spot drift, such as a dependency that starts calling a new host.
It is opt-in and needs no service.
It works in monitor and enforce mode and doesn't change what is blocked.

If you haven't set up BuildFence yet, start with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Setup

A baseline is an ordinary network policy.
The `network-policy.yml` that a discovery run generates is a good start.
Commit it and point `baseline-file` at it:

```yaml
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor
          baseline-file: .github/buildfence/build.baseline.yml
          fail-on-new-destination: true   # optional: fail the job on drift
```

## What counts as new

BuildFence compares each destination the run reaches with the baseline rules.
A destination is its host, port and protocol.
With `dns: true`, DNS-only lookups count too.

Methods and paths are ignored.
The baseline asks whether this is a new place, not whether the request is allowed.

A destination that no baseline rule covers is reported as new in:

- the Job Summary
- `report.json`, under `baseline.new_destinations`
- `::warning::` annotations
- SARIF, as rule `NFW-003`

The `new-destination-count` output gives the count.
Set `fail-on-new-destination: true` to fail the job when it is not zero.

## How to accept a change

Accepting a change is a pull request.

The report artifact always contains `baseline.network-policy.yml`.
It is the baseline plus one rule for each new destination.
Review it, commit it over the old baseline, and the next run is clean.

Some hosts change name between runs, such as numbered CDN or runner-service names.
Replace their rules with a wildcard by hand.

The generated policy adds wildcard hint comments, such as `# consider "*.npmjs.org"`, when it sees several sibling subdomains.
Review and apply them by hand.
It never suggests wildcards for shared multi-tenant suffixes like `s3.amazonaws.com`.

## Using the last good run

Set `baseline-from: previous-run` to use the last successful run as the baseline.
Don't combine it with `baseline-file`.

```yaml
    permissions:
      actions: read
    steps:
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor
          baseline-from: previous-run
          github-token: ${{ github.token }}
```

BuildFence fetches `baseline.network-policy.yml` from the report artifact of the most recent successful run.
That run is of the same workflow and job, on the same branch.
For a pull request, it is the base branch.

- The fetch uses the GitHub API with `github-token`, which needs `actions: read`.
- It runs before interception starts, so you add nothing to your policy for it.
- Pull request runs and forks are never used as a baseline.
- The first run, or one whose artifact has expired, finds nothing and seeds the baseline.

A run that failed on `fail-on-new-destination` is not successful.
The destinations it flagged stay new until someone accepts them.
A run that only warned has accepted them for the next run.

## Edge cases

- Setup takes a copy of the baseline. A step can't add its own destination to the workspace file before teardown.
- If the baseline can't be read, the diff is reported as an error. With `fail-on-new-destination`, the job fails.
- Some connections are seen only by conntrack, as an IP with no name. One counts as known when the job's own DNS resolved that IP from a baseline name.
- Reverse DNS is never trusted for this.
- The updated baseline records such a destination by that DNS name, so a rotated IP stays known.
- The proxy's own upstream connections are skipped. Each one repeats a request already recorded by name.

## Limits

- The two-step `action-setup` supports `baseline-file` and `fail-on-new-destination`, but not `baseline-from: previous-run`.
- Container mode doesn't support the baseline.
