# Migrating to BuildFence v3.0

v3.0 tightens several enforce-mode defaults.
Each change closes a way for traffic to get past the firewall, so none of them can be switched off.
If one affects you, the fix is a policy or workflow change, listed below.
Change the tag once you have checked each section:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v3   # was @v2
```

`@v2` stays on the 2.2.x line, and 2.2.2 adds only security fixes.
A pipeline that isn't ready keeps working there.
Most changes only matter in `enforce`. In `monitor` the same traffic is reported as `would_block`.
So **run one monitor job on `@v3` first** and read its report.

| You use | Read |
| --- | --- |
| A policy with `version: "2"` | [Internal-address guard](#internal-address-guard-on-every-version-2-rule) |
| Container mode with `workflow-file` | [No Docker socket](#act-job-containers-get-no-docker-socket) |
| IPv6-only hosts, `tls-intercept: false` or `transparent: false` | [AAAA answers](#aaaa-answers) |
| Native enforce on a self-hosted or custom kernel | [IPv6 rejects](#native-enforce-setup-fails-if-ip6tables-reject-rules-cannot-be-added) |
| Native enforce with steps that touch iptables or kill processes | [Teardown boundary check](#teardown-fails-enforce-jobs-when-the-boundary-was-not-intact) |
| Discovery-generated policies | [Generated policies](#discovery-generated-policies-do-not-pin-methods) |
| A common policy file with a per-workflow file | [Policy merge](#policy-merge-refuses-mixed-versions-and-keeps-exfiltration) |

## Breaking changes

### Internal-address guard on every `version: "2"` rule

**Who is affected:** anyone whose policy already says `version: "2"` and reaches an internal host by name.
For example, a policy that adopted exfiltration detection on v2.x.
A `version: "1"` policy isn't checked and behaves as before.

Under `version: "2"`, an allowed name only gets through if it resolves to a public address.
The guard applies when the upstream address is one of these:

- loopback, link-local, CGNAT, unique-local or reserved
- private (`10/8`, `172.16/12`, `192.168/16`)
- a cloud metadata or platform endpoint (`169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `192.0.0.192`)

What happens then:

- In enforce, the request is blocked with `403` and `X-BuildFence-Block-Reason: private-ip`. The report entry has a `block_reason` such as `destination 10.20.0.7 is a private address not listed in allowed_ips of any rule matching 'artifacts.corp.example'`.
- In enforce, the DNS interceptor answers `NXDOMAIN` for that name. It refuses the whole answer if any `A` or `AAAA` record is internal.
- In monitor, both are reported as `would_block` and allowed.

Typical cases:

- an artifact mirror or registry on a private network, reached from a self-hosted runner
- a service on `localhost` addressed by name
- a container-mode service on the Docker network

**Fix:** list the internal addresses on the rule that reaches them:

```yaml
version: "2"
rules:
  - name: "internal artifact mirror"
    allow:
      domains: ["artifacts.corp.example"]
      ports: [443]
      protocols: [https]
      allowed_ips: ["10.20.0.0/16"]   # IPs or CIDRs inside the internal ranges above
```

- An entry only exempts connections that match its own rule.
- A rule whose `domains` names the address itself (`"10.0.0.5"`, or `"localhost"` for loopback) needs no entry.
- Public addresses are refused in `allowed_ips`, because they need no exemption.
- Going back to `version: "1"` also removes the guard. It also removes exfiltration detection, `methods` and `access`.

With `transparent: false` (env-var proxy mode), plain-HTTP requests under a `version: "2"` policy are checked when the proxy connects upstream.
The proxy then resolves the name itself, through the DNS interceptor when `dns: true`.
It connects only to the address it checked, preferring IPv4.
Those requests no longer fall back to other addresses or reuse upstream connections.

### act job containers get no Docker socket

**Who is affected:** container mode with `workflow-file` (act), when steps run `docker` themselves.
Examples are `run: docker build`, `docker compose` and `docker run`.

act used to bind-mount the host's Docker socket into each job container.
A step with that socket can start a container with `--network host` and leave the firewall.
So v3 runs act with `--container-daemon-socket -`.

The default runner image, `catthehacker/ubuntu:act-22.04`, **does** have the `docker` CLI.
Those steps worked on v2.2.1 and now fail with "Cannot connect to the Docker daemon".
`uses: docker://…` steps and Docker container actions are started by act itself and still work.

**Fix:** run workflows that build or run images in native mode (`native-proxy/action`).
There, containers a step starts are logged as IP metadata through the `FORWARD` chain but not TLS-inspected.
See [Known blind spots](hardening.md#known-blind-spots) and [containers](containers.md).
Pipeline-command mode doesn't avoid this: its pipeline container has neither the socket nor the CLI.

Container mode also drops `NET_RAW` from act job containers and pipeline-command containers.
It sets `no-new-privileges` on pipeline-command containers.
Tools that open raw sockets fail there, such as `ping` where it relies on `NET_RAW`.
So do tools that rely on setuid binaries such as `sudo`.

### AAAA answers

**Who is affected:** enforce jobs that reach a destination only over IPv6.

In enforce, the IPv4-only proxy is in the path in native mode with the defaults (`transparent: true`, `tls-intercept: true`) and in container mode.
There, the DNS interceptor gives an empty answer (NOERROR, no records) to `AAAA` queries for allowed names.
This applies to every policy version.
Clients then use IPv4, which the proxy inspects.
IPv6 web and DoT traffic was already rejected there.
Blocked names still get `NXDOMAIN` for every query type.

With `tls-intercept: false` or `transparent: false` there is no IPv4-only proxy.
`AAAA` queries are then forwarded upstream like `A` queries.
Under `version: "2"` the internal-address guard checks the answer.
An internal `AAAA` record gets `NXDOMAIN` in enforce and `would_block` in monitor.
In monitor, `AAAA` queries are always forwarded.

**Fix:** none for HTTP and HTTPS.
A destination with no IPv4 address can't be reached in enforce with the proxy in the path.
Use `tls-intercept: false` for that workflow, or `monitor`.

### Native enforce setup fails if ip6tables REJECT rules cannot be added

**Who is affected:** native enforce on a runner whose kernel lacks `ip6t_REJECT` or `multiport`.
In practice that means some self-hosted or custom images.
GitHub-hosted Ubuntu runners have both.

Setup used to ignore a failure to add the IPv6 REJECT rules.
These rules cover uninspected IPv6 web and DoT in transparent mode, and IPv6 DNS and DoT with `tls-intercept: false`.
Ignoring the failure left IPv6 egress unenforced without a warning.
v3 fails setup with `::error title=BuildFence setup::could not add the ip6tables … REJECT rules`.
Setup still continues without IPv6 rules when `ip6tables` itself is unavailable.

**Fix:** use a runner kernel with `ip6t_REJECT` and `xt_multiport`, for example with `modprobe ip6t_REJECT` in the runner image.
Or run that job in `mode: monitor`.

### Teardown fails enforce jobs when the boundary was not intact

**Who is affected:** native enforce jobs whose steps delete or flush iptables rules, or stop the proxy or DNS interceptor.
This usually happens through `sudo`.

Before it removes anything, teardown checks that the rules setup installed are still present and its processes are still running.
It uses `iptables -C` and `ip6tables -C`.
The rules and processes checked for each setup are listed in [how it works](how-it-works.md).

The result is written to `health.json` (`boundary_intact`, `boundary_missing`) and the job summary.
A broken boundary:

- fails the job in enforce, with both the single-step action and the two-step teardown
- is a warning in enforce with `fail-on-block: false`
- is a warning in monitor

**Fix:** don't remove BuildFence's rules or stop its processes mid-job.
A step that needs to change the firewall belongs in a job without BuildFence, or before its setup step.

### Discovery-generated policies do not pin methods

**Who is affected:** anyone expecting a discovery run to write `methods` or `access` into the generated `network-policy.yml`.

Generated policies are still `version: "1"` and allow every method.
If every request seen for an HTTP(S) destination was `GET`, `HEAD` or `OPTIONS`, the rule gets a comment instead of a restriction:

```yaml
  - name: "files.pythonhosted.org"
    allow:
      domains: ["files.pythonhosted.org"]
      ports: [443]
      protocols: [https]
      # access: read-only  # only reads seen; needs version "2"
```

One run can't show a write that only happens on a cache miss or a release.
A pinned method would break the next such run.

**Fix:** none needed.
To restrict methods, set the policy to `version: "2"` and uncomment the line.
First check that the host never needs a write.
Some clients `POST` while only reading:

- `npm install` and `npm ci`, for the audit, unless you pass `--no-audit` or set `audit=false`
- `git clone` and `git fetch` over HTTPS (`git-upload-pack`)

### Policy merge refuses mixed versions and keeps exfiltration

**Who is affected:** auto-resolved policies, where `.github/buildfence/common.network-policy.yml` is merged with `.github/buildfence/<workflow>.network-policy.yml`.

- **Mixed versions are refused.** If the two files declare different `version` values, setup fails with `Cannot merge policies with different versions: … Set every file to version "2" (add allowed_ips to rules that must reach private addresses), or every file to version "1".` On v2.2.1 the merged file was always written as `version: "1"`.
- **Fix:** give both files the same version. If you choose `"2"`, check the [internal-address guard](#internal-address-guard-on-every-version-2-rule) for the common rules too.
- **`exfiltration:` and `allow_request_body` survive the merge.** v2.2.1 dropped both, so payload scanning was silently off on the auto-resolved path.
- The `exfiltration:` block is now taken whole from the last file that declares one, so the per-workflow file wins over common. A per-workflow file without one keeps common's.
- Same-name rules are still replaced whole by the per-workflow file.
- **What you may notice:** a configured `exfiltration: {mode: block}` now blocks.
- Each file's `mode:` is still ignored. The action's `mode` input decides.

An explicit `policy-file:` input is used as is and isn't merged.

## New features

- **`allowed_ips`** (policy `version: "2"`): a per-rule exemption from the internal-address guard, for internal hosts a rule should reach.
- **`methods` and `access`** (policy `version: "2"`): restrict a rule to some HTTP methods. For example, `access: read-only` allows `GET`, `HEAD` and `OPTIONS`. A request with another method is blocked with `X-BuildFence-Block-Reason: method`.
- **`scripts/policy_boundary.py`**: an offline check that every repo policy stays inside an org-wide boundary policy. Use it as a required status check. See [Org boundary check](org-boundary.md).
- **Hash-pinned native install**: the native proxy installs mitmproxy from `native-proxy/requirements-lock.txt` with `--require-hashes`. A non-default `mitmproxy-version` installs without hashes and logs a warning.
- **DNS-tunnel heuristic**: the report flags query names that carry random-looking encoded data, or many such names under one zone. It is report-only and never blocks.
- **Actionable denials**: the `403` body names the host, port, method, path and reason. For a plain policy miss it suggests a rule you can paste.
- The `X-BuildFence-Block-Reason` header carries `policy-miss`, `private-ip`, `method`, `domain-fronting`, `cert-identity` or `exfil`.
- Security blocks never suggest widening the policy, and the report's suggested rules leave them out too.

## What did not change

- Every action input and output keeps its name and meaning.
- Monitor mode still never blocks anything.
- `version: "1"` policies parse as before and aren't checked against internal addresses.
- The report is still metadata only, and query strings are still redacted.
- BuildFence still makes no network calls of its own: no telemetry, no account, no policy service, no data fetched at build time.

[Back to the BuildFence home page](index.md)
