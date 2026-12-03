# How it works

This page describes what BuildFence does on the runner in native mode.
Read it if you want to know what setup changes, what each kind of traffic goes through, and what teardown checks.
To install BuildFence, start with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Architecture

BuildFence runs mitmproxy on the GitHub Actions runner as a transparent proxy.
iptables redirects outbound HTTP and HTTPS into the proxy.
Tools that ignore `HTTP_PROXY` are captured too, such as Node.js `https.get()` and Go's default `net/http` client.

```
┌──────────────────────────────────────────────────────────────┐
│  GitHub Actions runner                                       │
│                                                              │
│  Your steps:                                                 │
│    npm install ──┐                                           │
│    pip install ──┤── iptables ──► mitmproxy ──► policy ──► web
│    curl / wget ──┤   (redirect)                              │
│    node https  ──┤                                           │
│    go net/http ──┘                                           │
│                                                              │
│    DNS queries ───► BuildFence DNS server ──► log + forward  │
│    Other TCP   ───► iptables LOG ──────────► metadata logged │
│                                                              │
│  Output: connections.jsonl → report → job summary            │
└──────────────────────────────────────────────────────────────┘
```

The proxy runs as a dedicated user, `buildfenceuser`.
The redirect rules match `-m owner ! --uid-owner buildfenceuser`.
Without that exception the proxy's own upstream connections would loop back into it.

## What setup does

1. Installs mitmproxy from a hash-pinned lock file.
   The single-step action caches the wheels between runs (`cache: false` turns this off).
2. Generates a per-job CA and adds it to the system trust store.
3. Creates `buildfenceuser` and starts `mitmdump` in transparent mode on port 8080, from a root-owned copy in `/opt/buildfence`.
   Before the proxy starts, the `BUILDFENCE-INPUT` chain limits the proxy port to loopback, so other hosts on the LAN or VPC can't reach it.
4. Adds the iptables `nat` redirect for TCP 80 and 443, and a `NFW-CONN` LOG rule for every new outbound connection.
5. Stops `systemd-resolved` if it runs, and points `/etc/resolv.conf` at the BuildFence DNS server on `127.0.0.53:53`.
6. Exports the CA variables, and in env-var-only mode the proxy variables, to `GITHUB_ENV`.
7. Writes its settings to the root-owned `/opt/buildfence/run/settings.env`.
8. Runs the [startup canary](#startup-canary).

In enforce mode setup also adds the rejects listed in the [enforcement boundary](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#enforcement-boundary).
If any step fails, setup rolls back its DNS and iptables changes so the runner keeps working.

Setup and teardown run their inline Python with `python3 -I`.
A planted `json.py` in the workspace, or a `PYTHONPATH` set by an earlier step, isn't loaded.

## What teardown does

1. Records intercept health while the proxy and DNS server are still running.
2. Runs the [boundary check](#teardown-boundary-check).
3. Stops the proxy and the DNS server, removes the iptables rules and restores system DNS.
4. Parses the `NFW-CONN` lines from the kernel log and merges them into the connection log.
5. Generates the report and writes the job summary.
6. Removes the CA and the proxy user.
7. Sets the CA variables back to their values before setup, or to the system CA bundle if they were unset. Later `git`, `curl`, `npm` and `pip` steps then work again.
   This step is skipped under `disable-sudo`, where the CA stays live.

With [`disable-sudo: true`](hardening.md#sudo-lockdown) teardown leaves the rules and the proxy running.
See [sudo lockdown mechanics](#sudo-lockdown-mechanics).

## Traffic coverage

### Transparent mode (default)

| Traffic | Captured by | Recorded |
| --- | --- | --- |
| HTTP and HTTPS on 80/443 | iptables redirect to mitmproxy | Full request metadata, TLS terminated |
| DNS queries | BuildFence DNS server | Every lookup and its answers |
| Other TCP and UDP | iptables `NFW-CONN` LOG rule | IP, port, protocol and UID only |

In enforce mode the DNS server answers `NXDOMAIN` for names the policy doesn't allow.

### Env-var-only mode (`transparent: false`)

| Traffic | Captured by | Recorded |
| --- | --- | --- |
| HTTP/HTTPS from proxy-aware tools | `HTTP_PROXY` variables | Full request metadata |
| HTTP/HTTPS from other tools | Not captured | Nothing |
| DNS queries (with `dns: true`) | BuildFence DNS server | Every lookup |
| Other TCP and UDP | Not captured | Nothing |

Proxy-aware tools include curl, wget, npm, pip, cargo, go and git.
Node.js `https.get()` and Go's default `net/http` client ignore the variables.
Env-var-only mode is not an enforcement boundary, because any process can ignore the variables or stop the proxy.

With `tls-intercept: false` no proxy runs.
BuildFence then enforces at the DNS layer and logs connections through conntrack.
See [TLS interception](tls.md#certificate-pinning-and-mtls).

## Environment variables

Setup writes these to `GITHUB_ENV`, so every later step gets them.

- CA trust, when TLS interception is on: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `NPM_CONFIG_CAFILE`, `PIP_CERT`, `CARGO_HTTP_CAINFO`.
- Proxy routing, in env-var-only mode only: `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy` and `https_proxy`, all set to `http://127.0.0.1:8080`.
- Internal state for teardown: `NFW_*` variables such as `NFW_MODE`, `NFW_LOG_DIR` and `NFW_PROXY_PID`.

Teardown and the single-step post-step read the `NFW_*` settings from `/opt/buildfence/run/settings.env` first.
A later step that rewrites `NFW_MODE` or `NFW_FAIL_ON_BLOCK` in `GITHUB_ENV` therefore can't weaken the verdict.
If the file is missing, the `GITHUB_ENV` values are used.
The baseline file is read from setup's snapshot in `/opt/buildfence/baseline.yml`.
Setup deletes any `settings.env` an earlier job left behind before it does anything else.

## Startup canary

A proxy that is up but records nothing produces the same report as a clean run.
The canary checks for this.
After setup, BuildFence makes one HTTPS request to the job's GitHub API host and requires it to appear in the connection log.

- `canary: true` (**default**) fails setup if the request isn't recorded, and rolls back the DNS and iptables changes.
- `canary: warn` only adds a warning. Use it in a deploy job where you would rather run unmonitored than block the deploy.
- `canary: false` skips the check.

In transparent mode the canary resolves the host against the upstream resolver and pins the address with `curl --resolve`.
An enforce policy can refuse the name at the DNS layer, and the canary has to test the proxy, so it bypasses that step.
A canary request the policy blocks still counts, because it proves logging works.
With `tls-intercept: false` the canary is skipped, since there is no proxy to test.

## Teardown boundary check

Before it removes any rule, native-mode teardown checks with `iptables -C` and `ip6tables -C` that the rules setup installed are still there.

With the transparent proxy (**default**), it checks:

- the 80/443 redirects and that the proxy is running;
- the proxy's own conntrack zone rule, if setup added it;
- the `NFW-CONN` LOG rule, `NFW-FWD` if setup added it, and `NFW-CONN6` when ip6tables was available;
- in enforce mode, the QUIC (UDP 443) and DoT (853) rejects, and the IPv6 web and DoT rejects when ip6tables was available;
- in enforce mode with `dns: true`, the direct-DNS (53) rejects;
- the `BUILDFENCE-INPUT` guard on the proxy port;
- with `container-egress`, every rule in the [container egress chains](#container-egress-chains).

With `tls-intercept: false`, it checks:

- the `NFW-CONN` LOG rule, and `NFW-CONN6` when ip6tables was available;
- in enforce mode with `dns: true`, the DNS (53) and DoT (853) rejects, IPv6 ones included when ip6tables was available.

With `transparent: false`, or `tls-intercept: false` where setup couldn't install iptables rules, nothing is checked.
The report says `not checked`.
Container mode has no boundary check.

Wherever rules are checked and `dns: true` is set, the DNS server must also still be running.

The result goes into `health.json` as `boundary_intact` and `boundary_missing`, and into the job summary.
A rule deleted mid-job means part of the job ran unenforced, so a broken boundary:

- fails the job in enforce mode, with both the single-step action and the two-step teardown;
- is a warning in enforce mode with `fail-on-block: false`;
- is a warning in monitor mode.

The check catches a step that deleted a rule.
It doesn't catch a step that deleted a rule and put it back before teardown.

Setup fails in enforce mode if it can't install the IPv6 rejects, for example on a kernel without `ip6t_REJECT`.
That problem then shows at setup, not as a broken boundary at teardown.

## Sudo lockdown mechanics

This section describes how [`disable-sudo`](hardening.md#sudo-lockdown) works.

- A file in `/etc/sudoers.d` that sorts last denies the runner user every command.
  sudo applies the last matching rule, so this overrides the image's `NOPASSWD: ALL`.
- One command stays allowed: a root-owned, read-only rule check with no arguments, which teardown uses for the boundary check.
- Setup then checks that `sudo true` and `sudo -u buildfenceuser true` both fail.
  If either still works, the step fails.
- Recent Ubuntu images ship two setuid sudo binaries (`sudo.ws` and `sudo-rs`).
  The second one loses its setuid bit.
- `cron`, `crond` and `anacron` units are masked with `--runtime` and stopped, and leftover cron and `run-parts` processes are killed.
- Cron entries the runner user could rewrite become `root:root` without group or world write. Symlinks into runner-writable places are replaced by root-owned copies, or removed if dangling.
- `/opt` becomes `root:root` without group or world write. Otherwise a step could rename `/opt/buildfence` and run its own helper through the one remaining sudo rule.
- Every path to the helper must be owned by root and not be a symlink, with no group or world write. A root-owned sticky directory is fine. The paths are `/` down to the helper, plus `run/`, `native-proxy/` and `teardown.sh`. Setup takes back what it can, then checks again.
- Setup fails if any cron entry is still writable, a cron unit is still active, or a path to the helper fails that check.
- `disable-docker: true` makes the Docker socket root-only.
  Removing the runner user from the `docker` group wouldn't help, because the job's processes already hold that group.

## Container egress chains

With `container-egress` on, setup adds these chains.

| Chain | Table | What it does |
| --- | --- | --- |
| `BUILDFENCE-CTR` | `nat` | Redirects bridge TCP 80/443 and UDP 53 |
| `BUILDFENCE-CTR-FWD` | `filter` | Logs new traffic that leaves the bridges |
| `BUILDFENCE-CTR-ENF` | `filter` | Enforce rejects for bridge traffic |
| `BUILDFENCE-CTR6` | `filter` (IPv6) | Logs IPv6 off the bridges, rejects it in enforce |
| `BUILDFENCE-INPUT` | `filter` | Limits the proxy and DNS ports to loopback and bridges |

- `PREROUTING` jumps to `BUILDFENCE-CTR` for `docker0` and `br-+`.
- `DOCKER-USER` jumps to `BUILDFENCE-CTR-FWD` with no interface match. Traffic that stays on a bridge returns at once.
- In enforce mode, traffic from `docker0` or `br-*` goes on to `BUILDFENCE-CTR-ENF`. It rejects new TCP 80/443 (which only reaches `FORWARD` when it bypassed the redirect), QUIC, DoT, DoQ and, with `dns: true`, TCP DNS.
- New traffic from any other interface is rejected.
- If `DOCKER-USER` isn't reachable from `FORWARD`, setup adds the jump in iptables and ip6tables. Teardown removes it unless Docker has created its `DOCKER` chain by then.
- Deleting any of these rules mid-job marks the [boundary](#teardown-boundary-check) broken.

## Single-step and two-step actions

`ai-avimiot/buildfence/native-proxy/action` is one step.
Its main script runs `setup.sh`.
Its post-step runs `teardown.sh` at the end of the job, even when the job fails (`post-if: always()`).

The post-step also uploads the report as the `network-report-<job id>` artifact.
Don't add your own `actions/upload-artifact` step for `/tmp/report/` with the single-step action.
The report is built in the post-step, after all your steps, so an in-job upload finds nothing.
For the same reason, the outputs (`status`, `blocked-count`, `report-path`) aren't available to later steps in the job.

The two-step variant uses `native-proxy/action-setup` and `native-proxy/action-teardown`.
Give the teardown step `if: always()` so the report is built when the build fails.
Use it when a later step in the same job needs the report or the outputs.

```yaml
- name: Start BuildFence
  uses: ai-avimiot/buildfence/native-proxy/action-setup@v4
  with:
    mode: monitor

# your build steps

- name: Stop BuildFence
  id: buildfence
  if: always()
  uses: ai-avimiot/buildfence/native-proxy/action-teardown@v4
```

Both variants take `upload-artifact: false` to skip the upload and `artifact-name` to rename it.
All inputs are listed in the [configuration reference](configuration.md).

## Native mode and container mode

| | Native mode | Container mode |
| --- | --- | --- |
| Proxy runs in | A process on the runner | A Docker container |
| Your workflow runs | As a normal GitHub Actions job | Again, under act |
| Docker needed | No | Yes, three images |
| Setup time | About 3 to 5 seconds | About 58 seconds |

See [containers](containers.md) for when to use container mode.
