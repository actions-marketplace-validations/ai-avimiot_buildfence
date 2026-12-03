# Multi-job workflows

This page shows how to cover every job in a workflow, share one policy, and combine the reports.
Read it if your workflow has more than one job or uses a matrix.

<a id="the-one-thing-to-know-first"></a>

## Each job runs on its own runner

A GitHub workflow job is a fresh VM with its own filesystem and network namespace.
BuildFence sets up its proxy on each runner, so:

- One proxy **can't** see another job's traffic. No single proxy spans the workflow. This comes from how GitHub runs jobs.
- Jobs share no live state. GitHub's only channels between jobs are **artifacts** and **job outputs**. Anything you share, such as a combined report, goes through one of those after the job ends.

The rest of this page follows from that.

## 1. Cover every job

Add the action to each job you want monitored.
There is no workflow-wide setting.
A job is covered only if it runs the action:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor
      - run: npm ci && npm test

  e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: ai-avimiot/buildfence/native-proxy/action@v4   # cover this job too
        with:
          mode: monitor
      - run: npm run e2e
```

## 2. Share one policy across all jobs

This works without extra setup.
[Auto-resolution](policy.md#where-policies-live) picks the policy by **workflow file name**, not by job.
Every job in `ci.yml` gets the same allowlist:

```
.github/buildfence/
  common.network-policy.yml    # shared rules, apply to every job
  ci.network-policy.yml        # rules for ci.yml, apply to every job in ci.yml
```

Leave `policy-file` unset in each job.
`build` and `e2e` above are then both governed by `common ∪ ci`.

<a id="the-tradeoff-union-not-least-privilege"></a>

### The trade-off: union, not least privilege

One policy per workflow must allow the traffic of every job in it.
If `build` talks to npm and `deploy` talks to AWS, both jobs may reach both.
So `build` may reach AWS even though it never should.
For most teams, one file to maintain is worth that.

For tighter scoping, set `policy-file:` on the jobs that differ:

```yaml
  deploy:
    steps:
      - uses: ai-avimiot/buildfence/native-proxy/action-setup@v4
        with:
          policy-file: .github/buildfence/deploy.network-policy.yml   # deploy only
```

That job then skips auto-resolution and uses only that file.

<a id="appears-sometimes-is-what-makes-a-shared-policy-quiet"></a>

### `appears: sometimes` keeps a shared policy quiet

With one policy for several jobs, each job leaves most rules unused.
The npm rules do nothing in the deploy job, and the AWS rules do nothing in the build job.
Without help, every run would list those rules as `unused (candidate for removal)`.

Mark rules for one job, or for conditional steps, as `appears: sometimes`.
They are then not reported as unused when a job doesn't hit them.
This only affects the report. It doesn't change what is allowed.

```yaml
  - name: "AWS (deploy job only)"
    appears: sometimes
    allow:
      domains: ["*.amazonaws.com"]
      ports: [443]
      protocols: [https]
```

Multi-job and matrix workflows are the main use of the `appears` field.

## 3. Matrix jobs: give each leg a unique artifact name

The report artifact is named `network-report-<job id>` by default, so different jobs in one workflow don't collide.
Matrix legs of the same job share a job id, so their uploads would collide.
Give each leg its own name:

```yaml
  test:
    strategy:
      matrix:
        node: [18, 20, 22]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: monitor
          artifact-name: network-report-node${{ matrix.node }}
      - uses: actions/setup-node@v6
        with:
          node-version: ${{ matrix.node }}
      - run: npm ci && npm test
```

Jobs that aren't matrix legs need nothing, because the default name already keeps them apart.
Set `upload-artifact: false` on jobs whose report you don't need.

<a id="4-consolidate-the-reports-optional"></a>

## 4. Combine the reports (optional)

BuildFence has no workflow-level report. Each job produces its own.
For one view of the whole workflow, add a job that waits for the others, downloads every report artifact and merges them:

```yaml
  buildfence-report:
    needs: [build, e2e, test]
    if: always()
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v5
        with:
          pattern: network-report-*      # all per-job and per-matrix reports
          path: reports/
      # merge reports/*/report.json into one view, for example:
      - run: |
          find reports -name report.json -print
          # jq -s 'add' reports/*/report.json > merged-report.json
      - uses: actions/upload-artifact@v7
        with:
          name: network-report-merged
          path: reports/
```

BuildFence doesn't ship a "merge all job reports" action yet.
Each job's `report.json` is machine-readable, so a small `jq` or script step works until then.

## Summary

| Goal | How |
| --- | --- |
| Cover every job | Add the action to each job |
| One policy for all jobs | Leave `policy-file` unset |
| Tighter per-job policy | Set `policy-file:` on that job |
| Quiet "unused" reports | Mark shared rules `appears: sometimes` |
| Matrix without collisions | Unique `artifact-name:` per leg |
| One combined report | Aggregation job that merges `network-report-*` |
| Live shared state across jobs | Not possible. Use artifacts afterwards |

[Back to the BuildFence home page](index.md)
