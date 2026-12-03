---
title: Containers
description: >-
  How BuildFence covers containers that build steps start (container-egress in
  native mode), and how container mode differs.
---

# Containers

This page covers two separate things:

- `container-egress`: covering containers that your build steps start, in native mode.
- Container mode: running your whole workflow inside an isolated Docker network.

Most users want native mode, and `container-egress` if their jobs run containers.
Set up BuildFence first with the [quick start](https://github.com/ai-avimiot/buildfence#quick-start).

## Which do I need?

| | Native mode | Container mode |
| --- | --- | --- |
| Setup time | About 3-5 s (cached) | About 58 s |
| Docker required | No | Yes |
| Traffic covered | HTTP/HTTPS, DNS, TCP metadata | All TCP and DNS |
| Workflow change | Add one step | Wrapper workflow |
| Steps can run `docker` | Yes | No |

## Containers started by build steps

A container started with `docker run`, Docker Compose or CDK asset bundling has its own network namespace.
Its traffic crosses the Docker bridge through `PREROUTING` and `FORWARD`.
It never meets the `OUTPUT` redirect that covers the rest of the job.
Without `container-egress`, that traffic is logged as IP metadata but not inspected.

Turn on `container-egress` in native mode:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v4
  with:
    container-egress: 'true'
```

It is off by **default**, so `@v3` behaviour doesn't change on upgrade.
Turn it on for any job that runs containers.
It needs `transparent: true` and `tls-intercept: true`, which are both defaults.

### What it does

Setup adds a `nat PREROUTING` hook for `docker0` and every `br-*` bridge.
The hook uses a wildcard, so networks created after setup are covered too.
Setup also adds a chain in `DOCKER-USER` for traffic that leaves the bridges.
If Docker isn't running yet, setup creates `DOCKER-USER` and its `FORWARD` jump itself.
Teardown removes them only if Docker hasn't taken them over by then.

- HTTP and HTTPS (ports 80 and 443) go to the proxy. Plain HTTP gets the full request-level policy.
- TLS is judged on its SNI and destination, then relayed without decryption. Containers don't trust the per-job CA.
- The SNI counts only if the job's DNS resolved that name to the destination address. Otherwise, or with no SNI, the connection is judged by its IP. A container can't borrow an allowed name through the SNI.
- A borrowed name is recorded the same way in both modes. The record's host is the IP, the claimed name is in `tls_sni`, and it counts as a would-block or new destination by address.
- These connections appear in the report as `status: passthrough` with `origin: container`, one record per connection.
- DNS (UDP 53) goes to BuildFence's DNS server, whichever resolver the container asked. In enforce mode, a disallowed name gets `NXDOMAIN`, as on the host.
- Everything else is logged as forwarded IP metadata, and other ports are allowed, as on the host.
- In enforce mode, QUIC (UDP 443), DoT and DoQ (port 853) and TCP DNS from containers are rejected, as on the host.
- IPv6 that leaves the bridges is logged. In enforce mode it is refused, because the proxy is IPv4-only.

Relay mode can't see inside the TLS.
That means no path rules, no payload or secret scanning, and no check that the encrypted `Host` header matches the SNI.
A container could use domain fronting on a CDN that also serves an allowed name.
Use `intercept` where that matters.

### Decrypting container TLS

`container-egress: intercept` also decrypts container TLS, for path rules and payload scanning.
The container must then trust the per-job CA.
Mount `$SSL_CERT_FILE` as its CA bundle:

```sh
docker run -v "$SSL_CERT_FILE:/etc/ssl/certs/ca-certificates.crt:ro" my-image
```

The CA re-signs every container connection, so the bundle needs nothing else.
A container that doesn't trust the CA fails the handshake.
The report lists that host under *Container TLS failed*.
A disallowed host still counts as a block.

### Limits

- Destinations in Docker's default pools (`172.16.0.0/12`, `192.168.0.0/16`) and the host's own addresses are not redirected. Traffic that stays on `docker0` or `br-*`, such as Compose services talking to each other, goes direct.
- A host in those ranges that isn't on a Docker bridge is reached around the proxy. Examples are a LAN, a VPN, or an AWS default VPC (`172.31.x.x`). That traffic is logged, and in enforce mode new TCP 80/443 connections to it get a TCP reset, even if the policy allows the host.
- If your Docker daemon uses other pools, its bridges must fall inside these ranges. If not, traffic between its containers is redirected too.
- `--network host` containers use the host's `OUTPUT` path and don't trust the CA. Their HTTPS fails and is reported as pinning. Use bridge networking.
- A host-network container running as root falls under the DNS reject's root exemption. It can query external resolvers directly.
- Only `docker0` and `br-*` bridges are redirected. New forwarded traffic from any other interface that leaves the bridges is logged, and refused in enforce mode. Examples are a bridge renamed with `com.docker.network.bridge.name`, podman, LXD, libvirt and k3s `cni0`.
- With `br_netfilter` loaded, that also refuses traffic between containers on the same custom-named bridge.
- macvlan and ipvlan networks skip the host's netfilter and are not covered.
- This covers what containers send, not what a step with Docker access can do. The Docker socket is equal to root. A step that controls Docker's flags (`--privileged`, `--network host`, `--cap-add NET_ADMIN`) can opt its containers out. See [Hardening](hardening.md).
- Container IPv6 is never redirected. Enforce setup fails if the runner has IPv6 but `ip6tables` doesn't work. Monitor mode only warns.
- Process attribution doesn't apply. A container's sockets live in another network namespace.
- The DNS server gets a second listener on `0.0.0.0:15353`, because redirected container queries arrive at the bridge's address. Only loopback and the Docker bridges can reach it.
- If something flushes the firewall during the job, such as a `firewalld` reload or `iptables -F`, the rules are gone. Teardown's boundary check reports it and fails an enforce job.
- A plain Docker daemon restart keeps the rules. Docker doesn't flush `DOCKER-USER` or the built-in `nat` chains.

## Container mode

Container mode runs your workflow inside an isolated Docker network, for full raw TCP data inspection.
See [`examples/container-mode-workflow.yml`](https://github.com/ai-avimiot/buildfence/blob/main/examples/container-mode-workflow.yml).

In workflow-file mode, job containers don't get the Docker socket.
With it, a step could start a host-network container and leave the firewall.

The default runner image, `catthehacker/ubuntu:act-22.04`, has the `docker` CLI.
A `run: docker build` or `docker compose` step therefore fails with "Cannot connect to the Docker daemon".
Use native mode for those workflows.
See [Migrating to v3.0](migrating-to-v3.md#act-job-containers-get-no-docker-socket).

For how container mode isolates the network, see [Container mode in SECURITY.md](https://github.com/ai-avimiot/buildfence/blob/main/SECURITY.md#container-mode).
