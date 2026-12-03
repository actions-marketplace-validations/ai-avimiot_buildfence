"""Baseline diff: which destinations did this run reach that the baseline does not know?

The baseline is an ordinary network-policy file, usually one an earlier run
wrote as ``baseline.network-policy.yml``. A destination is *known* when some
baseline rule covers its host, port and protocol; methods and paths are ignored
because the question is "is this a new place", not "is this request allowed".
Accepting a new destination means committing the updated baseline this module
writes.
"""

import ipaddress
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from policy.matcher import PolicyEngine  # noqa: E402
from policy.parser import parse_policy_file  # noqa: E402

UPDATED_BASELINE_NAME = "baseline.network-policy.yml"
EMPTY_BASELINE = 'version: "1"\nmode: monitor\nrules: []\n'
HEADER = (
    "# BuildFence baseline: commit this file to accept the destinations it lists.\n"
    "# Rules this run added are at the end of 'rules'; review each before committing.\n"
)

_SAFE_HOST = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.:-]{0,252})")
_SAFE_PROTO = re.compile(r"[a-z0-9]{1,16}")

# A conntrack-only flow records the transport, the proxy records the
# application protocol; either names the same place.
_TRANSPORT_EQUIV = {
    "tcp": {"tcp", "http", "https"},
    "udp": {"udp"},
}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _strip_dns_sd(name: str) -> str:
    while name.startswith("_"):
        dot = name.find(".")
        if dot < 0:
            break
        name = name[dot + 1:]
    return name


def _rule_covers(rule, host: str, port, protocols: set[str]) -> bool:
    return (
        PolicyEngine._domain_matches(rule.domains, host)
        and PolicyEngine._port_matches(rule.ports, port)
        and bool(protocols & set(rule.protocols))
    )


def _dns_names_by_ip(report: dict) -> dict[str, set[str]]:
    """IP -> names the job's own DNS resolved to it (PTR is attacker-controlled, so not used)."""
    names: dict[str, set[str]] = {}
    for q in report.get("dns_summary", {}).get("queries", []):
        host = q.get("host", "")
        for ip in q.get("resolved_ips", []) or []:
            if host and ip:
                names.setdefault(ip, set()).add(host.rstrip("."))
    return names


def _add(out: dict, host: str, port, proto: str, count: int, statuses: dict) -> None:
    key = (host.lower(), port, proto)
    entry = out.setdefault(key, {
        "host": host, "port": port, "protocol": proto, "count": 0, "statuses": {},
    })
    entry["count"] += count
    for status, n in statuses.items():
        entry["statuses"][status] = entry["statuses"].get(status, 0) + n


def observed_destinations(report: dict) -> list[dict]:
    """Distinct (host, port, protocol) the run reached, DNS-only lookups included.

    The proxy's own upstream connections are skipped: each mirrors a request the
    proxy already logged by name, and the canary's goes to whichever IP
    the upstream resolver returned that minute.
    """
    out: dict[tuple, dict] = {}
    if "connections" in report:
        for c in report["connections"]:
            proto = str(c.get("protocol", "") or "")
            host = str(c.get("host", "") or "")
            if proto == "dns" or not host or host == "unknown" or c.get("proxy_upstream"):
                continue
            _add(out, host, c.get("port"), proto, 1, {str(c.get("status", "unknown")): 1})
    else:
        for dest in report.get("access_summary", {}).get("destinations", []):
            proto = str(dest.get("protocol", "") or "")
            host = str(dest.get("host", "") or "")
            if proto == "dns" or not host or host == "unknown":
                continue
            _add(out, host, dest.get("port"), proto, dest.get("count", 0),
                 dict(dest.get("statuses", {})))
    for q in report.get("dns_summary", {}).get("queries", []):
        host = str(q.get("host", "") or "").rstrip(".")
        if host:
            _add(out, host, 53, "dns", q.get("count", 0),
                 {str(q.get("status", "allowed")): q.get("count", 0)})
    return sorted(out.values(), key=lambda d: (d["host"].lower(), str(d["port"]), d["protocol"]))


def is_known(dest: dict, rules: list, names_by_ip: dict[str, set[str]]) -> bool:
    host, port, proto = dest["host"], dest["port"], dest["protocol"]
    if proto == "dns":
        clean = _strip_dns_sd(host)
        return any(
            PolicyEngine._domain_matches(r.domains, clean)
            or PolicyEngine._domain_matches(r.domains, host)
            for r in rules
        )
    if any(_rule_covers(r, host, port, {proto}) for r in rules):
        return True
    if not _is_ip(host):
        return False
    # An IP is known if the job's DNS resolved it from a name the baseline covers.
    protos = _TRANSPORT_EQUIV.get(proto, {proto})
    candidates = {host} | names_by_ip.get(host.strip("[]"), set())
    return any(_rule_covers(r, name, port, protos) for name in candidates for r in rules)


def diff(report: dict, rules: list) -> list[dict]:
    """Observed destinations no baseline rule covers."""
    names_by_ip = _dns_names_by_ip(report)
    new = []
    for dest in observed_destinations(report):
        if is_known(dest, rules, names_by_ip):
            continue
        if _is_ip(dest["host"]):
            resolved = sorted(names_by_ip.get(dest["host"].strip("[]"), ()))
            if resolved:
                dest["resolved_from"] = resolved
        new.append(dest)
    return new


def _suggested_rule(dest: dict) -> dict | None:
    """A ready-to-commit rule for *dest*, or None when it is not safe to write out.

    An IP the job resolved from a name is written as that name: the IP behind
    a name rotates between runs, the name does not.
    """
    host = dest["resolved_from"][0] if dest.get("resolved_from") else dest["host"]
    proto = str(dest.get("protocol", ""))
    port = dest.get("port")
    if not _SAFE_HOST.fullmatch(host) or not _SAFE_PROTO.fullmatch(proto) \
            or not isinstance(port, int) or isinstance(port, bool) \
            or not 1 <= port <= 65535:
        return None
    return {
        "name": f"{host[:60]} ({proto}/{port})",
        "allow": {"domains": [host], "ports": [port], "protocols": [proto]},
    }


def updated_baseline_yaml(baseline_text: str | None, new: list[dict]) -> str:
    """The baseline plus one rule per new destination; unchanged when nothing is new."""
    if baseline_text is not None and not new:
        return baseline_text
    data = yaml.safe_load(baseline_text or EMPTY_BASELINE) or {}
    rules = data.get("rules") or []
    names = {r.get("name") for r in rules if isinstance(r, dict)}
    seen = set()
    for dest in new:
        rule = _suggested_rule(dest)
        if rule is None:
            continue
        allow = rule["allow"]
        key = (allow["domains"][0].lower(), allow["ports"][0], allow["protocols"][0])
        if key in seen:
            continue
        seen.add(key)
        base, n = rule["name"], 2
        while rule["name"] in names:
            rule["name"] = f"{base} #{n}"
            n += 1
        names.add(rule["name"])
        rules.append(rule)
    data["rules"] = rules
    return HEADER + yaml.safe_dump(data, sort_keys=False, default_flow_style=None)


def run(report: dict, baseline_path: str | None, label: str,
        fail_on_new: bool) -> tuple[dict, str]:
    """Return (report section, updated baseline YAML).

    With no baseline (first run of ``baseline-from: previous-run``) everything
    observed seeds the updated baseline and nothing counts as new. A baseline
    that was named but cannot be read is an error, never an empty baseline:
    that would flag everything, and "no diff" would silently pass.
    """
    section: dict = {
        "source": label,
        "fail_on_new": fail_on_new,
        "status": "ok",
        "new_destinations": [],
        "new_count": 0,
        "observed": len(observed_destinations(report)),
    }
    if not baseline_path:
        section["status"] = "missing"
        return section, updated_baseline_yaml(None, diff(report, []))
    try:
        _mode, rules = parse_policy_file(baseline_path)
        with open(baseline_path, encoding="utf-8") as fh:
            text = fh.read()
    except Exception as exc:  # noqa: BLE001 - any unreadable baseline fails closed
        section["status"] = "error"
        section["error"] = f"could not read baseline: {exc}"
        return section, ""
    new = diff(report, rules)
    section["rules"] = len(rules)
    section["new_destinations"] = new
    section["new_count"] = len(new)
    return section, updated_baseline_yaml(text, new)
