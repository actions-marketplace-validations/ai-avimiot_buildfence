---
title: Attribution
description: >-
  How BuildFence records which client, which process and which workflow step
  made each outbound connection.
---

# Attribution

This page covers how BuildFence labels each connection with the client, process and workflow step that made it.
Read it when you review a report after an incident or a block.
Set up BuildFence first with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

A destination log can't tell you who sent a request.
Eight requests to `registry.npmjs.org` look the same whether npm made them or a postinstall script did.

## Who made the connection

Set the `attribution` input:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v4
  with:
    attribution: process       # client (default) | process | off
```

- `client` is the **default**. It reads the `User-Agent` of each decrypted request.
- `process` also runs a small root helper that names the process behind each socket.
- `off` records nothing.

### Sources

| Source | What it knows | Cost |
| --- | --- | --- |
| `user-agent` | The name the client reports | None |
| `proc` | PID, binary path and parent | A small root helper |
| `audit` | `connect()` calls as they happen | The same helper |

- `user-agent` is readable because BuildFence decrypts TLS. A tool that only watches packets can't see it. Example: `npm/10.2.4`.
- `proc` matches on the client's source port, so it is exact. It misses a process that exits before the lookup, because its `/proc` entry is gone.
- `audit` reads the kernel audit stream. It never misses a short-lived process, but it only has the destination. Two processes that reach the same host at the same moment look the same.
- The helper tries `proc` first and falls back to `audit`.

### Reading the report

The report groups connections by client.
Clients that caused a block or a secret finding come first:

```
Who made these connections (3 client(s)):
  postinstall.sh (curl/8.5.0) — 1x to 1 destination(s) [1 with secret findings, 1 blocked]
  npm — 2x to 1 destination(s)
  git/2.43.0 — 1x to 1 destination(s)
```

In the first row the process is `postinstall.sh`, but it told the server it was `curl`.
A `User-Agent` that doesn't match the process behind it is a sign to look closer.
A client can lie in its `User-Agent`, so `user-agent` alone identifies tools, not attackers.

### What process attribution costs

`attribution: process` runs a root-owned helper for the whole job.
It needs root because only the owner or root can read `/proc/<pid>/fd`.
Your build steps run as the runner user, and the proxy does not run as root, so root stays in this one helper.

- The helper talks the netlink audit protocol itself. It needs no `auditd` or `libaudit`, and installs nothing from outside your allowlist.
- It removes its audit rule when it exits, on success and on failure.
- If the helper fails to start, BuildFence falls back to `client` and logs a warning. The job does not fail.
- If the helper stops answering, the proxy stops asking it.
- Losing attribution never changes whether traffic flows.

### Command lines

`attribution-cmdline: true` also records each process's command line.
It is off by default.
Leave it off unless you need it, because CI scripts often put tokens in command-line arguments.

BuildFence scrubs the recorded string of your watched secret values and the built-in credential patterns.
It can't recognise a custom internal credential format.
For those, the safe choice is not to collect command lines.

### Without TLS interception

With `tls-intercept: false` there is no decrypted request, so `client` mode records nothing.
Only `process` mode reports anything.
It names the processes behind the conntrack rows, which are then the whole connection log.
See [TLS](tls.md#certificate-pinning-and-mtls).

## Which step made the connection

Every connection and DNS query in `report.json` has a `step` field.
It holds the display name of the workflow step that made it, or `null` when nothing ties it to a step.

- The job summary groups traffic by step.
- The blocked-connections table has a *Step* column.
- SARIF alerts name the step in their message and as a `logicalLocation`.
- SARIF fingerprints don't include the step, so renaming a step doesn't reopen an alert.

Step attribution is on by **default**.
Set `step-attribution: false` to turn it off.

### Where the step comes from

Both sources are read on the runner.
Nothing is fetched from the GitHub API or anywhere else.

| `step_source` | Comes from | Precision |
| --- | --- | --- |
| `env` | `GITHUB_ACTION` of the process | Step that launched the process |
| `timeline` | The runner's `_diag/Worker_*.log` | One second |

- `env` needs `attribution: process`. BuildFence reads `GITHUB_ACTION` from the environment of the process the helper found.
- With `env`, a daemon started in step 2 that connects during step 5 is charged to step 2. Step 5 is kept as `step_active`.
- `timeline` matches the connection time against step start and end times in the runner's log.
- With `timeline`, a connection in the second where one step ended and the next began gets `null`. The possible steps are kept in `step_candidates`.
- `step_id` is the step's context name: its `id:`, or a generated one such as `__run_2`.
- Steps inside a composite action are charged to the composite step.

### Limits

Step labels help an investigation but are not a security boundary.
A step can set `GITHUB_ACTION` on a child process or write to the Worker log, because both run as the runner user.
For that reason BuildFence makes no policy decision on steps and doesn't offer rules scoped to a step.
