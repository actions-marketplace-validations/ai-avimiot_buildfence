---
title: Policy reference
description: >-
  The BuildFence network policy file: rule fields, DNS, internal addresses,
  HTTP methods, policy versions, where policy files live and the rules
  GitHub-hosted runners need.
---

# Policy reference

This page describes the network policy file.
Read it when you review a generated policy or write rules by hand.
To create your first policy, follow the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## A minimal policy

```yaml
version: "1"
mode: monitor

rules:
  - name: "npm registry"
    allow:
      domains:
        - "registry.npmjs.org"
        - "*.npmjs.org"
      ports: [443]
      protocols: [https]

  - name: "GitHub"
    allow:
      domains:
        - "*.github.com"
        - "*.githubusercontent.com"
      ports: [443]
      protocols: [https]
```

- `version`, `mode` and `rules` are **required**.
- The action ignores the file's `mode:`. The `mode` input decides. See [configuration](configuration.md#basics).
- A connection is allowed when any rule matches it.
- `version: "2"` adds more rule fields. See [Version 1 and version 2](#version-1-and-version-2).

## Rule fields

| Field | Meaning | Version |
| --- | --- | --- |
| `name` | Unique rule name, required | 1 |
| `appears` | `always` (default) or `sometimes` | 1 |
| `allow.domains` | Host names or addresses, with `*` globs | 1 |
| `allow.ports` | Port numbers; empty means all ports | 1 |
| `allow.protocols` | `http`, `https`, `tcp`, `udp`, `dns` | 1 |
| `allow.paths` | URL path globs; empty means all paths | 1 |
| `allow.methods` | HTTP methods allowed; empty means all | 2 |
| `allow.access` | `read-only`, short for `GET`, `HEAD`, `OPTIONS` | 2 |
| `allow.allowed_ips` | Internal addresses this rule may reach | 2 |
| `allow_request_body` | Skip payload scanning for this rule | 2 |
| `tls` | `intercept` (default) or `passthrough` | 2 |

- Domains and paths match as globs, ignoring case for domains.
- `*.a.com` matches `x.a.com` but not `a.com`.
- In a glob, `?` matches any one character. Write a literal `?` as `[?]`.
- `allow_request_body` and the top-level `exfiltration:` block are described in [exfiltration detection](exfiltration.md).
- `tls: passthrough` is described in [certificate pinning and mTLS](tls.md#certificate-pinning-and-mtls).

### Sometimes-used destinations

Some destinations are not contacted on every run.
Examples are a package cache hit only on a cache miss, or a step that runs only in one matrix leg.
Mark those rules `appears: sometimes`.
The report then does not list them as unused when a run doesn't touch them.

```yaml
  - name: "pip cache mirror"
    appears: sometimes        # always (default) | sometimes
    allow:
      domains:
        - "*.pythonhosted.org"
      ports: [443]
      protocols: [https]
```

`appears` only changes the report.
It does not change what traffic is allowed.

## DNS rules

You don't need a DNS rule.
The DNS interceptor lets a name resolve when any rule allows that name, whatever that rule's ports or protocols.
The rules above already cover their own lookups.

Never add a wildcard DNS rule, such as `domains: ["*"]` on port 53.
Every query is forwarded to a public resolver.
A wildcard turns DNS into an open exfiltration channel.
For example, `<encoded-secret>.attacker.example` reaches the attacker's name server even though nothing connects there.

IPv6 lookups depend on the setup:

- In enforce mode with the IPv4-only proxy in the path, `AAAA` queries for allowed names get an empty answer. This is the default transparent mode, and container mode.
- With `tls-intercept: false` or `transparent: false` there is no such proxy. `AAAA` queries are then forwarded like `A` queries.

## Internal addresses

Under policy `version: "2"`, an allowed name gets through only if it resolves to a public address.
A `version: "1"` policy keeps its old behaviour and is not checked.

These upstream addresses count as internal:

| Category | Ranges |
| --- | --- |
| Loopback | `127.0.0.0/8`, `::1` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| Private | `10/8`, `172.16/12`, `192.168/16` |
| CGNAT | `100.64.0.0/10` |
| Unique-local | `fc00::/7` |
| Reserved | `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4` |
| Cloud metadata | `169.254.169.254`, `fd00:ec2::254` |
| Azure WireServer | `168.63.129.16` |
| OCI platform | `192.0.0.192` |

A connection to an internal address is outside the policy:

- In enforce mode it is blocked, with a `block_reason`.
- In monitor mode it is recorded as `would_block`.
- In enforce mode, the DNS interceptor also answers `NXDOMAIN` when an allowed name resolves to an internal address.

This stops an allowed or rebound name from reaching the runner, your internal network or instance credentials.

### Allowing an internal host

If a rule must reach an internal host, list its addresses in `allowed_ips`.
An example is a self-hosted runner's artifact mirror.

```yaml
  - name: "internal artifact mirror"
    allow:
      domains: ["artifacts.corp.example"]
      ports: [443]
      protocols: [https]
      allowed_ips: ["10.20.0.0/16"]   # IPs or CIDRs inside the ranges above
```

- A rule whose `domains` name the address itself needs no entry. Examples: `"10.0.0.5"`, or `"localhost"` for loopback.
- Each entry must be inside one of the internal ranges. Public addresses are refused, since they need no exemption.
- An entry only exempts connections that match its own rule: domain, port, protocol and path.
- At the DNS layer, an entry applies to the rule's domains whatever the rule's protocols.
- Forwarded `AAAA` answers are checked the same way as `A` answers.
- Where `AAAA` queries get an empty answer (see [DNS rules](#dns-rules)), an IPv6 entry only works for IP literals.
- The check covers the upstream destination only. The proxy's own container-mode networking is not affected.

## HTTP methods

A rule can limit which HTTP methods it allows.
Then a mirror the build only downloads from cannot also receive a `PUT` or `POST`.
This needs policy `version: "2"`.

```yaml
  - name: "PyPI files (download only)"
    allow:
      domains: ["files.pythonhosted.org"]
      ports: [443]
      protocols: [https]
      access: read-only        # shorthand for methods: [GET, HEAD, OPTIONS]
  - name: "artifact upload"
    allow:
      domains: ["uploads.example.com"]
      protocols: [https]
      methods: [GET, PUT]      # uppercase
```

- Valid methods are `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`, `CONNECT` and `TRACE`. Write them in uppercase.
- A rule without `methods` or `access` allows every method.
- A request with an unlisted method doesn't match that rule. It is blocked in enforce mode and `would_block` in monitor mode, unless another rule allows it.
- Use `methods` or `access` on a rule, not both.
- They apply to `http` and `https` only. TCP and DNS traffic matched by the same rule is unaffected.
- A rule with `methods` or `access` must include `http` or `https` in its protocols.

Methods limit what a request asks the server to do.
They don't limit what it carries.
A `GET` can still send data in its query string, headers or body.
A `GET` that upgrades to a WebSocket is allowed, and its frames are not inspected.
To check what leaves in a request, use [exfiltration detection](exfiltration.md).

A discovery run adds `# access: read-only` as a comment to a generated rule when every request it saw was read-only.
It stays a comment because one run can't show an upload that only happens on a cache miss or a release.

### Clients that POST while reading

Some clients send `POST` while only reading.
Check a monitor report before you make their hosts `read-only`.

- `npm install` and `npm ci` send `POST /-/npm/v1/security/advisories/bulk` to the registry for their audit. Keep `POST` in the registry rule, or turn the audit off with `npm ci --no-audit` or `audit=false` in `.npmrc`.
- `git clone` and `git fetch` over HTTPS send `POST …/git-upload-pack`. A rule for the git host needs `POST` too. You can narrow it with `paths`.

## Version 1 and version 2

Both versions are supported.
A `version: "1"` policy stays valid and keeps its old behaviour.

`version: "2"` adds:

- the internal-address check on every rule (see [Internal addresses](#internal-addresses))
- `allowed_ips`, `methods`, `access` and `tls: passthrough`
- `allow_request_body` and the `exfiltration:` block

Using any of these fields in a `version: "1"` policy fails setup with an error.
To upgrade, see [Migrating to v2.0](migrating-to-v2.md) and [the internal-address guard](migrating-to-v3.md#internal-address-guard-on-every-version-2-rule).

## Where policies live

Leave `policy-file` unset and BuildFence finds the policy itself.
It merges two files, so a shared baseline and per-workflow rules both apply:

```text
.github/buildfence/
  common.network-policy.yml      # shared baseline; you maintain this
  ci.network-policy.yml          # rules for ci.yml; BuildFence generates this
  release.network-policy.yml     # rules for release.yml
```

- The per-workflow file is named after the workflow file. For example, `ci.yml` uses `ci.network-policy.yml`.
- The allowed set is the union of both files.
- A workflow rule replaces a common rule with the same name, including its `allow_request_body`.
- An `exfiltration:` block comes whole from the last file that has one. The workflow file wins over common. A workflow file without one keeps common's.
- Each file's `mode:` is ignored. The action's `mode` input decides.

Both files must declare the same `version`.
A `"1"` common file with a `"2"` workflow file, or the other way round, fails setup.
The error names both files.
Set both to `"2"`, adding `allowed_ips` where a rule must reach an internal host, or both to `"1"`.

BuildFence generates the per-workflow file, not the common one.
In monitor mode, the report tells you to download the generated `network-policy.yml`.
Commit it to `.github/buildfence/<workflow>.network-policy.yml`.

If no `.github/buildfence/` files exist, BuildFence uses a repo-root `network-policy.yml`.
If that doesn't exist either, the run is a discovery run: it monitors everything and generates a policy.
Setting `policy-file` turns this off and uses that file only.

Each job runs on its own runner, so add the action to every job you want covered.
All jobs of a workflow find the same per-workflow policy.
For matrix jobs and combined reports, see [multi-job workflows](multi-job-workflows.md).

## GitHub-hosted runner rules

Enforce-mode jobs on GitHub-hosted runners need two extra rules.
Put them in `common.network-policy.yml`.
Both need policy `version: "2"`.

### Runner agent

The runner's background agent, `hosted-compute-agent`, reports to GitHub over **pinned** TLS.
It does this on its own, separately from your steps, so a discovery run may not see it.

If BuildFence intercepts it, the agent's calls fail as `tls_pinned`.
After 17 to 19 minutes, GitHub stops hearing from the runner.
The job then hangs until its timeout, with no teardown, report or log.
Shorter jobs never notice.

Allow the agent and pass its TLS through undecrypted:

```yaml
  - name: "GitHub-hosted runner agent"
    appears: sometimes
    tls: passthrough
    allow:
      domains:
        - "hosted-compute-request-orchestrator-*.githubapp.com"
        - "hosted-compute-watchdog-*.githubapp.com"
      ports: [443]
      protocols: [https]
```

### Azure guest agent

The Azure guest agent, `WALinuxAgent`, runs as root on the same runners.
It polls the instance metadata endpoint for health every few seconds, starting a couple of minutes into the job.
Without a rule, each poll is a block.
With `fail-on-block: true`, any enforce job longer than that fails at teardown.

Allow only that one read.
The metadata token paths (`/metadata/identity/...`) stay blocked.
The query separator is written `[?]` because a bare `?` matches any character.

```yaml
  - name: "Azure guest agent health"
    appears: sometimes
    allow:
      domains: ["169.254.169.254"]
      ports: [80]
      protocols: [http]
      paths: ["/metadata/instance", "/metadata/instance[?]*"]
      methods: [GET]
      allowed_ips: ["169.254.169.254/32"]
```

## Related pages

- [Org boundary check](org-boundary.md) caps what any repo policy may allow.
- [Configuration](configuration.md) lists every action input.
- [Enforce mode](enforce.md) explains blocking and failing.
