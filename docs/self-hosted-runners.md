---
title: Self-hosted runners and ARC
description: >-
  Running BuildFence native mode on self-hosted GitHub Actions runners and on
  Actions Runner Controller (ARC): requirements, privileges, persistent-runner
  cleanup, and the limits.
---

# Self-hosted runners and ARC (beta)

This page covers native mode on self-hosted Linux runners and on [Actions Runner Controller](https://github.com/actions/actions-runner-controller) (ARC) runner pods.
Read it if you run your own runners.

Support is **beta**.
CI simulates a persistent runner on every change (see [How this is tested](#how-this-is-tested)).
No real ARC cluster runs in CI, and distros other than Ubuntu and Debian aren't tested.

The workflow is the same as on GitHub-hosted runners:

```yaml
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - uses: ai-avimiot/buildfence/native-proxy/action@v4
        with:
          mode: enforce
      - uses: actions/checkout@v6
      # ...
```

Setup checks the runner before it changes anything.
If something is missing, it fails with a message naming it.
The sections below list what it checks for.

## Requirements

| Tool | Needed when | Debian/Ubuntu package |
| --- | --- | --- |
| Linux | Always | Not a package |
| `python3` with PyYAML | Always | `python3`, `python3-yaml` |
| `ps`, `pgrep`, `pkill` | Always | `procps` |
| `iptables` | `transparent: true` or `tls-intercept: false` | `iptables` |
| `openssl`, `update-ca-certificates` | `tls-intercept: true` | `openssl`, `ca-certificates` |
| `curl` | The startup canary (default) | `curl` |
| `useradd`, `usermod`, `userdel` | `transparent: true` | `passwd` |
| `dig` or `nslookup` | `dns: true` | `dnsutils` |
| `pip` for root, on Python 3.12+ | First job on a host | `python3-pip` |

- `python3` and PyYAML must work for both the runner user and root.
- `iptables` can be nft or legacy, but must match the host.
- `pip` isn't needed if mitmproxy is preinstalled at `/usr/local/bin/mitmdump`.

Ubuntu 24.04 and Debian 13 meet the Python requirement.
Ubuntu 22.04 ships Python 3.10, which can't install mitmproxy, so `tls-intercept: true` doesn't work there.
`tls-intercept: false` may still work on older images, but it isn't tested.

Kernel modules needed: `xt_owner`, `xt_REDIRECT`, `nf_nat`, `xt_conntrack` and `xt_LOG`.
IPv6 enforce also needs `ip6t_REJECT` and `xt_multiport`.
Setup adds and removes a probe rule in an unused chain (`BUILDFENCE-PROBE`).
This confirms the kernel accepts the rules transparent mode needs.

A runner image for ARC, or for a VM template:

```dockerfile
FROM ghcr.io/actions/actions-runner:latest
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-yaml openssl iptables curl \
      dnsutils ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
USER runner
```

At the time of writing, the stock `actions-runner` image is Ubuntu 22.04.
If yours is too, start from an Ubuntu 24.04 base, or preinstall mitmproxy on Python 3.12 or newer.

## Privileges

Native mode needs **root, or passwordless `sudo` for the runner user**.
Setup checks with `sudo -n true` and fails at once otherwise.

It needs full sudo.
A sudoers entry that allows only some commands doesn't work.
BuildFence runs these as root: `iptables`, `ip6tables`, `useradd`, `userdel`, `sysctl`, `systemctl`, `update-ca-certificates`, `pip`, `python3`, `cp`, `tee`, `rm`, `chown`, `kill` and `pkill`.
It also runs the proxy as a dedicated user through `sudo -u`.
A list that includes `python3`, `cp` or `tee` gives root anyway, so restricting sudo to it wouldn't be a real boundary.

The runner user and its group can have any name.
Setup uses whatever user the job runs as.

**Running the runner as root works, but it weakens one control.**
In enforce mode, BuildFence rejects DNS sent straight to an external resolver.
That rule exempts uid 0, because the DNS interceptor forwards upstream as root.
When every step runs as root, steps can query external resolvers directly.
Setup warns when it sees this, so run the runner as an ordinary user with sudo.

If an image runs as root and has no `sudo` binary, setup puts a small shim on `PATH` for the job.
The shim uses `runuser` for `sudo -u`.

## Persistent runners

A GitHub-hosted runner is thrown away after each job.
A self-hosted runner isn't, so BuildFence must leave the host as it found it.
It must also cope with an earlier job that died before its teardown ran.

### What setup changes

| Change | Restored by |
| --- | --- |
| iptables and ip6tables rules | Targeted removal, then a sweep |
| `/etc/resolv.conf` and `systemd-resolved` | The state recorded before setup |
| Per-job CA in `/usr/local/share/ca-certificates` | Removal, then `update-ca-certificates` |
| `buildfenceuser` and its group membership | `userdel` |
| `net.ipv4.ip_forward`, `net.ipv4.conf.all.send_redirects` | The recorded values |
| `/opt/buildfence` and runtime files | Removal |
| Proxy, DNS interceptor, attribution helper | Stopped, SIGTERM first |

- The rules are the redirect, the conntrack LOG rule, the enforce rejects, the conntrack zone, the proxy-port guard and the `container-egress` chains.
- The sweep checks the live iptables and ip6tables rulesets for any `BUILDFENCE-*` chain or rule BuildFence could have added, including `-g` jumps. It also catches duplicates and rules whose proxy user is already gone.
- If setup had to add `DOCKER-USER` and its `FORWARD` jump, teardown removes them only while Docker hasn't created its own chains.
- For `resolv.conf`, setup records the content and the symlink target. It also records whether `systemd-resolved` was running, so a host that never ran it isn't left with it started.
- `buildfenceuser` is added to the runner user's group during the job.
- The runtime files are the watched-secrets file, the attribution socket and events, and PID files.
- SIGTERM comes first so the attribution helper can remove its audit rule.

The pre-job baseline lives in `/var/lib/buildfence`, owned by root.
It exists only while a BuildFence job is active.

### Stale state from a crashed job

If a runner is killed, or the host reboots mid-job, the post step never runs.
The next BuildFence setup on that host detects what was left.
That can be the baseline, the runtime directory, the trusted CA, the proxy user, live processes, or `NFW-` rules.
Setup restores the host first and warns that it did so.

Setup also deletes the previous job's connection log and report.
They can't leak into the next job's verdict.

### Restoring without waiting for the next BuildFence job

A job that doesn't use BuildFence would otherwise run on a host still filtered by a crashed job.
To prevent this, vendor a copy of [`native-proxy/reset-host.sh`](https://github.com/ai-avimiot/buildfence/blob/main/native-proxy/reset-host.sh) onto the host.
Run it from the runner's [job hooks](https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/running-scripts-before-or-after-a-job):

```bash
# in the runner's .env
ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/buildfence-hooks/reset-host.sh
```

- The hook needs `host_state.sh` and `host_state.py` beside it.
- It does nothing when nothing is left over.
- It refuses to touch a session that another runner on the same host still owns.
- `--all` also deletes the last job's logs and report.

### What stays on the host

- mitmproxy and its pinned dependencies, installed with `pip` into root's Python (`/usr/local`). A later job reuses that install.
- The pip wheel cache in `/tmp/buildfence-pip-cache`.
- The last job's `/tmp/report` and `/tmp/monitor-logs`, until the next setup or `reset-host.sh --all`. The single-step action uploads the report after teardown, so teardown can't delete it.

Because mitmproxy goes into the system Python, its site-packages hold mitmproxy's pinned versions of packages such as `cryptography`.
If other jobs on the host need the distro's versions, use a dedicated runner image or ephemeral runners.

On a persistent runner, every job also shares the workspace, the tool cache and the runner user's home with earlier jobs.
BuildFence doesn't change that.
If jobs from repositories that don't trust each other share a host, prefer ephemeral runners.

### Trust in earlier jobs

**A persistent host is only as trustworthy as every job that ran on it before.**
Each job has root, because BuildFence needs it.
An earlier job could have changed what a later BuildFence setup relies on:

- the reused mitmproxy install in `/usr/local`, which isn't checked against the lock once present
- the `iptables` and Python binaries
- the trust store
- a `reset-host.sh` hook kept in a path the runner user can write

The restore puts back BuildFence's own changes.
It doesn't detect tampering by an earlier job.
Keep the hook in a root-owned directory.
Use ephemeral runners when the jobs on a host don't all trust each other.

### One job per host

iptables rules, `/etc/resolv.conf`, the proxy user and port 53 are shared by the whole host.
In a container they are shared by the network namespace.
Two BuildFence jobs can't share them.

Setup records which runner owns the session (`RUNNER_NAME`).
If a second runner's setup finds a live session, it fails with a clear error and leaves the first job alone.
Its teardown does the same.
Run one runner per VM, or one runner per pod on ARC, where each pod has its own network namespace.

## ARC

Each ARC runner pod has its own network namespace.
The iptables rules BuildFence installs apply to that pod only.
You need three things:

1. **`NET_ADMIN` on the runner container.** Without it, even root can't change iptables, and setup fails with `this runner lacks CAP_NET_ADMIN`. `NET_RAW` isn't needed.
2. **Privilege escalation allowed.** `allowPrivilegeEscalation: false` sets the `no_new_privs` flag, and then `sudo` can't elevate. Setup names this case.
3. **An image with the [requirements](#requirements)** above.

A `gha-runner-scale-set` values snippet:

```yaml
template:
  spec:
    containers:
      - name: runner
        image: registry.example.com/actions-runner-buildfence:latest
        command: ["/home/runner/run.sh"]
        securityContext:
          allowPrivilegeEscalation: true
          capabilities:
            add: ["NET_ADMIN"]
```

The same for the legacy `RunnerDeployment` CRD:

```yaml
apiVersion: actions.summerwind.dev/v1alpha1
kind: RunnerDeployment
spec:
  template:
    spec:
      image: registry.example.com/actions-runner-buildfence:latest
      securityContext:
        capabilities:
          add: ["NET_ADMIN"]
```

ARC runners are usually ephemeral, with one job per pod.
Most of the [persistent-runner](#persistent-runners) handling then never runs, but it is there if a pod is reused.

### `containerMode`

| `containerMode` | What BuildFence covers |
| --- | --- |
| *(none)* | Every step in the runner container. Recommended |
| `dind` | Steps in the runner container |
| `kubernetes` | Steps in the runner pod |

With `dind`:

- The `dind` sidecar shares the pod's network namespace. Egress from containers it starts goes through `FORWARD`.
- That egress is logged as IP metadata but isn't inspected or enforced. This is the same as Docker on a GitHub-hosted runner.
- The sidecar's own `dockerd` traffic, such as image pulls, goes through the runner's `OUTPUT` rules and is intercepted.
- The sidecar doesn't trust BuildFence's CA. Allow your registries with `tls: passthrough`, or use `tls-intercept: false`.

With `kubernetes`:

- A job with `container:` or `services:` runs in a separate pod with its own network namespace. BuildFence's rules never see it.
- The container hooks' pod template would also need `NET_ADMIN` and the requirements. That combination isn't tested.

### Kernel log inside a pod

BuildFence records non-HTTP connection metadata through the iptables `LOG` target.
This covers raw TCP on other ports and UDP.
Inside a pod, those lines go to the node's kernel log, which the pod can't read.
Many kernels also drop them unless the node sets `net.netfilter.nf_log_all_netns=1`.

So in a pod the report usually has no `iptables-log` entries.
HTTP and HTTPS (through the proxy) and DNS (through the interceptor) are recorded as usual.
Enforcement isn't affected.

### DNS inside a pod

During the job, `/etc/resolv.conf` points only at the BuildFence interceptor (`127.0.0.53`).
The pod's `search` domains and `ndots` option aren't kept.
Use fully qualified names for in-cluster services, for example `svc.namespace.svc.cluster.local`.
Cluster-internal addresses also need `allowed_ips` on their rule under policy `version: "2"`.
Teardown restores the original file.

## Endpoints and policy differences

- **You don't need the GitHub-hosted runner agent rules.** The [runner rules](policy.md#github-hosted-runner-rules) allow `hosted-compute-*.githubapp.com` and Azure IMDS (`169.254.169.254`). Those calls come from the agent on GitHub's hosted VMs. A self-hosted runner doesn't make them, and BuildFence itself doesn't depend on either.
- **Your own host agents are intercepted too.** On a shared VM, anything else that makes HTTP or HTTPS calls during the job goes through the proxy. Examples are a cloud agent, monitoring, or a configuration-management daemon. So does the runner's own connection to GitHub. Allow them, or run the runner on a host without them.
- **Internal mirrors.** Under `version: "2"`, the internal-destination guard blocks an artifact mirror or registry on a private network. List its addresses in `allowed_ips` on its rule.
- **GitHub Enterprise Server.** The startup canary calls the job's own API host (`GITHUB_API_URL`), not `api.github.com`.

## How this is tested

[`.github/workflows/persistent-runner.yml`](https://github.com/ai-avimiot/buildfence/blob/main/.github/workflows/persistent-runner.yml) runs [`.github/scripts/persistent-runner-check.sh`](https://github.com/ai-avimiot/buildfence/blob/main/.github/scripts/persistent-runner-check.sh) on a GitHub-hosted VM.
It treats the VM as a self-hosted host that is never wiped, and runs many jobs back to back.
After each job it compares a snapshot of the host with the pre-job baseline.
The snapshot covers iptables and ip6tables rulesets, trust store, `resolv.conf`, users, groups, sudoers, sysctls, and leftover files and processes.

The jobs are:

- monitor
- enforce with `attribution: process`
- `tls-intercept: false` as a second sudo user with a different name
- a crashed job (no teardown, DNS interceptor killed) followed by a normal one
- duplicated and orphaned leftover rules, as several crashes or a lost baseline would leave
- a crash followed by `reset-host.sh`
- two runners on one host, where the second must refuse and leave the first intact
- root with no `sudo` binary
- a user without passwordless sudo, which must fail clearly and change nothing
- a process without `CAP_NET_ADMIN`, which must fail clearly and change nothing

To check a host yourself, run [`native-proxy/host_state.py snapshot`](https://github.com/ai-avimiot/buildfence/blob/main/native-proxy/host_state.py) before a job and after it.

[Back to the BuildFence home page](index.md)
