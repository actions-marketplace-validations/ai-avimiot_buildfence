---
title: TLS interception
description: >-
  How BuildFence's TLS interception behaves in deploy and credentialed jobs,
  and what to do with certificate-pinned and mutual-TLS clients.
---

# TLS interception

BuildFence decrypts HTTPS on the runner so it can check paths and scan for secrets.
This page covers what that means for jobs that hold live credentials, and for clients that refuse interception.
Set up BuildFence first with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Deploy and credentialed jobs

BuildFence works in jobs that hold live credentials, such as cloud deploys, OIDC token exchanges and package publishing.

- The proxy decrypts and re-encrypts, but doesn't change request contents. AWS SigV4 signs headers and payload, not the TLS session, so signatures stay valid.
- GitHub OIDC exchanges, `aws-actions/configure-aws-credentials` and full `cdk deploy` runs work with no changes.
- Setup exports `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `NPM_CONFIG_CAFILE` and similar variables. It also installs the per-job CA in the system trust store. npm, pip, the AWS SDKs and curl verify certificates as usual.
- Teardown sets those variables back to their earlier values, or to the system CA bundle, so steps after teardown work. Under `disable-sudo` the CA stays live and the variables are kept.
- Nothing decrypted is kept. The report holds connection metadata only, never headers, bodies or cookies. Query strings are redacted. See [Reports](reports.md).
- The startup canary fails setup if the intercept records nothing, and rolls back all DNS and iptables changes so the runner keeps working.
- The teardown health section flags a proxy or DNS server that died during the job.
- For a deploy job that should go ahead unmonitored rather than stop, set `canary: warn`.

## Certificate pinning and mTLS

BuildFence presents a certificate it creates for the requested host.
A per-job CA signs it, and setup installs that CA in the runner's trust store.
See [How it works](how-it-works.md).
Two kinds of client correctly refuse that certificate:

- Pinned clients accept only the real site's key, so they reject BuildFence's certificate.
- Mutual-TLS clients send a client certificate. The proxy can't finish the upstream handshake without the client's private key.

BuildFence detects pinning.
When a client rejects the certificate, the report names the host and suggests the two fixes below.
You see "pinned.example.com refused interception" instead of a handshake error inside your build step.

### Fix one host with `tls: passthrough`

Set `tls: passthrough` on the rule that allows the host.
BuildFence then relays that host's TLS untouched: the client sees the real certificate, and the server gets the client certificate.
All other traffic is still decrypted.

```yaml
version: "2"
rules:
  - name: "Pinned registry"
    tls: passthrough
    allow:
      domains: ["registry.example.com"]
      ports: [443]
      protocols: [https]
```

BuildFence decides on the TLS ClientHello, before any decryption.
A connection is passed through only if all of these hold:

- The SNI matches a passthrough rule's domains, port and `https` protocol.
- The job's own DNS resolved that SNI to the destination address. In explicit-proxy mode, the `CONNECT` host counts instead.

A step therefore can't borrow the exemption by sending a passthrough SNI to another address.
Such a connection is decrypted as usual, and the SNI and certificate checks apply.

#### What passthrough keeps

- The connection stays in the report as `status: passthrough`.
- The report records the SNI, the destination IP and the bytes relayed.
- The internal-destination guard still applies.

#### What you lose

For that host, you lose every check that needs the decrypted request:

- path, method and payload checks
- verification of the upstream certificate
- a view of the HTTP `Host` header

Without the `Host` header, a step that can reach the host could reach another service behind the same load balancer.
Limit passthrough rules to the exact names that pin.

The binding depends on BuildFence's DNS (`dns: true`, the **default**).
With `dns: false`, a destination given as an IP never matches, and the host stays decrypted.

#### Rejected combinations

The policy parser rejects `tls: passthrough` when the rule also has:

- `paths`
- `methods`
- `allow_request_body`
- a bare `*` domain

### Fix the whole workflow with `tls-intercept: false`

Set `tls-intercept: false` to run with no interception at all.
No CA is created or trusted and no proxy starts.
Pinned and mTLS clients see the real certificate chain and work unchanged.

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v4
  with:
    mode: enforce
    tls-intercept: 'false'   # pinned and mTLS clients work unchanged
    dns: 'true'
```

BuildFence then enforces at the DNS layer and logs connections with conntrack.
harden-runner works the same way.

- You keep: domain allowlist enforcement and a record of what was contacted.
- You lose: body, path and query checks, and upstream certificate verification.
- Attribution changes too. See [Attribution without TLS interception](attribution.md#without-tls-interception).
