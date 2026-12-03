# Hardening

This page lists the traffic BuildFence's default setup doesn't see, and the settings that close each gap.
Read it before you rely on enforce mode in a job that handles secrets.
For the full enforcement boundary, see [SECURITY.md](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#enforcement-boundary).
To install BuildFence, start with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Known blind spots

BuildFence has an [adversarial bypass suite](https://github.com/ai-avimiot/buildfence/blob/main/.github/workflows/bypass-suite.yml).
It tries to get around BuildFence's own interception on every relevant change, and checks the result.
Cases marked `gap` are checked to stay uncaught.
If one starts being caught, the suite fails, because this page would then be wrong.

The suite confirms these are caught:

- HTTPS to a raw IP with no DNS lookup. This includes DNS-over-HTTPS, which looks the same.
- DNS-over-TLS on port 853.
- QUIC on UDP 443.
- Raw TCP on non-standard ports.
- DNS queries.
- Plain DNS sent straight to an external resolver.
  It is visible through conntrack, and rejected in enforce mode with `dns: true` for every user except root.

These are not caught by default:

| Gap | Default | Fix |
| --- | --- | --- |
| Containers started by build steps | Logged as IP metadata | `container-egress: true` |
| Steps that use sudo | Can skip the proxy | `disable-sudo` and `disable-docker` |
| Connections opened before setup | Not seen | Run BuildFence first |
| ARC `kubernetes` and `dind` containers | Not inspected | None yet |

### Containers started by build steps

A container started with `docker run`, Docker Compose or CDK asset bundling has its own network namespace.
Its traffic crosses the Docker bridge and the `FORWARD` chain, and never meets the `OUTPUT` redirect.

- Default: logged as IP metadata, not inspected or blocked.
- Fix: set `container-egress: true`. See [containers](containers.md#containers-started-by-build-steps) for what it covers and its limits.
- Tested by: the bypass suite checks both the default gap and that the setting closes it.

### Steps that use sudo

A step with `sudo` can run as `buildfenceuser`, and its traffic then skips the redirect.
It can also flush the iptables rules or stop the proxy.
GitHub-hosted runners give every step passwordless `sudo`.

- Fix on GitHub-hosted runners: set [`disable-sudo: true`](#sudo-lockdown) and [`disable-docker: true`](#docker-socket-lockdown), or run with no Docker on the runner.
- Elsewhere this can't be fixed without moving interception off the runner.
- Tested by: the bypass suite's lockdown job.

### Connections opened before setup

The redirect is a `nat` rule, which the kernel checks once per connection.
Connection logging only matches new connections.
A socket opened by an earlier step keeps its original path, and isn't redirected, inspected or logged.

- Fix: make BuildFence the first step, before anything that opens a long-lived connection.

### ARC container modes

BuildFence's rules live in the runner pod's network namespace.

- With `containerMode: kubernetes`, a job with `container:` or `services:` runs in a separate pod that the rules never see.
- With `containerMode: dind`, containers started through the sidecar leave through `FORWARD`. They are logged as IP metadata but not inspected, as with Docker on a hosted runner.
- See [self-hosted runners](self-hosted-runners.md#containermode).

## Sudo lockdown

`disable-sudo: true` removes the runner user's `sudo` as the last thing setup does.
After that, no step can flush the firewall, stop the proxy or DNS server, or run as `buildfenceuser`.
It is off by default.

### What it breaks

- Any step after setup that runs `sudo` fails.
  Examples are `apt-get install` and actions whose post-step uses sudo.
  Run privileged setup in a separate job.
- Cron and anacron are masked and stay off until GitHub discards the VM.
- `/opt` becomes `root:root` and loses group and world write.
  Later steps can't create entries directly in `/opt`. Existing directories such as `hostedtoolcache` keep their owners.
- In enforce mode, the post-step's report upload and pip cache save go through the firewall.
  Allow the artifact storage host (`productionresultssa*.blob.core.windows.net`), or rely on the job summary.
- It only runs on GitHub-hosted runners.
  Setup refuses on a self-hosted runner, where the lockdown would carry over into the next job.

### Turn it on

```yaml
- name: Start BuildFence
  uses: ai-avimiot/buildfence/native-proxy/action@v4
  with:
    mode: enforce
    disable-sudo: 'true'
    disable-docker: 'true'   # only if no later step needs Docker
```

Use it with `transparent: true` (**default**).
With `transparent: false` the proxy runs as the runner user and a step can stop it, so setup warns.

### What it does

- Denies the runner user every `sudo` command, except one read-only rule check that teardown uses.
- Checks that `sudo true` and `sudo -u buildfenceuser true` both fail, and fails setup if either works.
- Removes the setuid bit from a second sudo binary, if the image has one.
- Masks and stops cron and anacron, because cron runs root jobs from files the runner user could rewrite.
- Makes every such cron entry `root:root` with no group or world write. A symlink into a runner-writable place is replaced by a root-owned copy, or removed if it is dangling.
- Takes `/opt` back from the runner user, so a step can't rename `/opt/buildfence` and plant its own helper.
- Checks every directory from `/` down to the helper, and the files the helper runs.
  Each must be owned by root and must not be a symlink.
  None may have group or world write, unless it is a root-owned sticky directory.
  The owner matters, not the current mode: an owner can make a `0555` directory writable again.
- Fails setup if a cron entry is still writable, a cron unit is still active, or a path to the helper fails that check.

The details are in [how it works](how-it-works.md#sudo-lockdown-mechanics).

### Teardown with the lockdown on

Nothing can undo the lockdown, so teardown doesn't restore the runner.
The rules, the DNS server and the proxy stay up until GitHub discards the VM.
The CA variables keep pointing at the per-job CA, which stays valid.
Enforcement is never switched off mid-job, and there is no unmonitored window after teardown.

Teardown still checks every rule through the root helper, and fails an enforce job if one is gone.
It also builds the report and writes the job summary.

### What it doesn't cover

- Root paths that don't go through sudo or Docker.
  Examples are a root process a step started before setup, or extra privileges in a custom image.
- The report.
  Teardown and the report generator run from the action's checkout, which the runner user owns.
  A step can still make the report look clean. The lockdown protects the blocking: the rules and the proxy can't be removed.
  Teardown reads its settings from a root-owned file, so rewriting `GITHUB_ENV` doesn't change the verdict.
  See [SECURITY.md](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#the-verdict-and-report-run-as-the-job-user).

The bypass suite checks that these are refused with the lockdown on:

- `sudo -u buildfenceuser curl` and `sudo iptables -F`;
- the Docker socket, `su`, `pkexec` and `systemd-run`;
- every other setuid sudo.

It also checks that no sudoers, cron, `ld.so.preload` or account file is writable by the runner user.
A `helper-swap` probe tries to replace the root helper by renaming `/opt/buildfence`, and must be refused.
It also fails if any path to the helper is a symlink or not owned by root.

## Docker socket lockdown

Access to the Docker socket is root by another name, for example `docker run --privileged -v /:/host`.
A step that controls Docker's flags can also opt its containers out of `container-egress` with `--network host` or `--cap-add NET_ADMIN`.

`disable-docker: true` makes the socket root-only after setup.
It is off by default.

- It breaks `docker build` and `docker run`, Docker container actions, service containers and container jobs after setup.
  That is why it is a separate setting.
- A job that needs Docker after setup can't have a full lockdown.
- With `disable-sudo` on and the socket still reachable, setup warns.
  `health.json` sets `sudo_lockdown_docker_reachable` and the job summary shows a warning.
