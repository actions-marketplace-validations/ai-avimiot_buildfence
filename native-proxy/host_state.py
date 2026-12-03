#!/usr/bin/env python3
"""Host-state helpers for runners that outlive a job (self-hosted, ARC).

``purge`` deletes every netfilter rule BuildFence could have left behind, in
any table, however many times a crashed setup added it. It works from the
live ruleset rather than a list of what one setup installed, because the job
that installed them may be gone along with its state.

``snapshot`` prints the host state BuildFence touches in a stable, diffable
form, so a persistent runner can be checked against its pre-job baseline.

Both need root (run through sudo by host_state.sh).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
from typing import Callable, Iterable

TABLES = ("filter", "nat", "raw")
PROBE_CHAIN = "BUILDFENCE-PROBE"
# container-egress and listener-guard chains; purged along with every jump into them.
_CHAIN_SUFFIXES = ("PROBE", "CTR", "CTR-FWD", "CTR-ENF", "CTR-OTHER", "CTR6", "INPUT")
# PIPEWARDEN-* are v3's names, left behind by a crashed v3 job on a persistent runner.
OWN_CHAINS = tuple(f"{prefix}-{suffix}" for prefix in ("BUILDFENCE", "PIPEWARDEN")
                   for suffix in _CHAIN_SUFFIXES)
PROXY_CT_ZONE = "7770"

_UID_OWNER = re.compile(r"(!\s+)?--uid-owner\s+(\d+)")
_DNS_PORTS = re.compile(r"--dports?\s+(53|853|53,853)(\s|$)")


def _uid_exists(uid: int) -> bool:
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


def is_buildfence_rule(
    rule: str,
    table: str,
    proxy_uids: Iterable[int] = (),
    uid_exists: Callable[[int], bool] = _uid_exists,
) -> bool:
    """Whether a ``iptables -S`` line is one BuildFence installs."""
    if not rule.startswith("-A "):
        return False
    if '--log-prefix "NFW-' in rule or "--log-prefix NFW-" in rule:
        return True
    parts = rule.split()
    if parts[1] in OWN_CHAINS:
        return True
    for verb in ("-j", "-g"):
        if verb in parts and parts.index(verb) + 1 < len(parts) and parts[parts.index(verb) + 1] in OWN_CHAINS:
            return True
    if "-j CT" in rule and f"--zone-orig {PROXY_CT_ZONE}" in rule:
        return True
    owners = _UID_OWNER.findall(rule)
    uids = {int(u) for _, u in owners}
    if uids & {int(u) for u in proxy_uids if int(u) != 0}:
        return True
    # DNS/DoT rejects that exempt only root.
    if "-j REJECT" in rule and ("!", "0") in [(neg.strip(), u) for neg, u in owners]:
        if _DNS_PORTS.search(rule):
            return True
    # A redirect exempting a uid that no longer exists is what a crashed job
    # leaves once its proxy user is gone; nothing else can be relying on it.
    if (
        table == "nat"
        and "-j REDIRECT" in rule
        and re.search(r"--dport (80|443)(\s|$)", rule)
        and any(neg.strip() == "!" and not uid_exists(int(u)) for neg, u in owners)
    ):
        return True
    return False


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _binaries() -> list[str]:
    return [b for b in ("iptables", "ip6tables") if shutil.which(b)]


def purge(proxy_uids: Iterable[int], run: Callable = _run, binaries: Iterable[str] | None = None) -> int:
    """Delete every BuildFence rule (and probe chain); return how many went."""
    proxy_uids = list(proxy_uids)
    removed = 0
    for binary in binaries if binaries is not None else _binaries():
        for table in TABLES:
            listing = run([binary, "-t", table, "-S"])
            if listing.returncode != 0:
                continue
            lines = listing.stdout.splitlines()
            for line in lines:
                if not is_buildfence_rule(line, table, proxy_uids):
                    continue
                spec = shlex.split(line)
                spec[0] = "-D"
                if run([binary, "-t", table, *spec]).returncode == 0:
                    removed += 1
            for chain in OWN_CHAINS:
                if f"-N {chain}" in lines:
                    run([binary, "-t", table, "-F", chain])
                    run([binary, "-t", table, "-X", chain])
    return removed


# ---------------------------------------------------------------------------
# snapshot
# ---------------------------------------------------------------------------

_COUNTERS = re.compile(r"\[\d+:\d+\]")

SNAPSHOT_PATHS = (
    "/opt/buildfence",
    "/var/lib/buildfence",
    "/home/buildfenceuser",
    "/opt/pipewarden",
    "/var/lib/pipewarden",
    "/home/pipewardenuser",
    "/usr/local/share/ca-certificates/nfw-ca.crt",
    "/tmp/nfw-ca",
    "/tmp/nfw-watch-secrets.json",
    "/tmp/nfw-attribution.sock",
    "/tmp/nfw-attribution-events.jsonl",
    "/tmp/nfw-attribution.pid",
    "/tmp/nfw-proxy.pid",
)

PROCESS_PATTERN = re.compile(r"/opt/(?:buildfence|pipewarden)/|mitmdump|dns_server\.py|attribution_helper\.py|fail_fast_watcher\.py")


def _sha(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:16]
    except OSError as exc:
        return f"<{exc.__class__.__name__}>"


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        return f"<{exc.__class__.__name__}>"


def _ruleset(binary: str) -> list[str]:
    save = shutil.which(f"{binary}-save")
    if not save:
        return [f"{binary}: <not installed>"]
    return [f"{binary}: {line}" for line in normalize_ruleset(_run([save]).stdout)]


def normalize_ruleset(save_output: str) -> list[str]:
    """iptables-save output without counters, comments and empty tables.

    A table with only built-in ACCEPT chains and no rules is dropped: listing
    a table can instantiate it, which is not a change anyone could observe.
    """
    lines: list[str] = []
    table: list[str] = []
    for raw in save_output.splitlines():
        line = _COUNTERS.sub("[0:0]", raw.strip())
        if not line or line.startswith("#"):
            continue
        table.append(line)
        if line == "COMMIT":
            body = table[1:-1]
            trivial = all(ln.startswith(":") and ln.split()[1] == "ACCEPT" for ln in body)
            if not trivial:
                lines += table
            table = []
    return lines + table


def _processes() -> list[str]:
    found = []
    me = os.getpid()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if int(pid) == me:
            continue
        cmd = _read(f"/proc/{pid}/cmdline").replace("\0", " ").strip()
        if cmd and PROCESS_PATTERN.search(cmd) and "host_state.py" not in cmd:
            found.append(f"process: {cmd}")
    return sorted(found)


def snapshot() -> list[str]:
    lines: list[str] = []
    for binary in ("iptables", "ip6tables"):
        lines += _ruleset(binary)
    certs = "/usr/local/share/ca-certificates"
    lines.append("local-ca: " + " ".join(sorted(os.listdir(certs))) if os.path.isdir(certs) else "local-ca: <none>")
    lines.append("ca-bundle: " + _sha("/etc/ssl/certs/ca-certificates.crt"))
    if os.path.isdir("/etc/ssl/certs"):
        lines.append("ssl-certs-dir: " + hashlib.sha256(
            "\n".join(sorted(os.listdir("/etc/ssl/certs"))).encode()).hexdigest()[:16])
    link = os.readlink("/etc/resolv.conf") if os.path.islink("/etc/resolv.conf") else "<regular file>"
    lines.append(f"resolv.conf-link: {link}")
    lines += [f"resolv.conf: {ln}" for ln in _read("/etc/resolv.conf").splitlines() if ln.strip()]
    lines += [f"passwd: {ln}" for ln in _read("/etc/passwd").splitlines()]
    lines += [f"group: {ln}" for ln in _read("/etc/group").splitlines()]
    for secret in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers"):
        lines.append(f"{secret}: {_sha(secret)}")
    sudoers_d = "/etc/sudoers.d"
    if os.path.isdir(sudoers_d):
        lines += [f"sudoers.d/{n}: {_sha(os.path.join(sudoers_d, n))}" for n in sorted(os.listdir(sudoers_d))]
    for key in ("net/ipv4/ip_forward", "net/ipv4/conf/all/send_redirects"):
        lines.append(f"sysctl {key}: {_read('/proc/sys/' + key).strip()}")
    if shutil.which("systemctl"):
        state = _run(["systemctl", "is-active", "systemd-resolved"]).stdout.strip()
        lines.append(f"systemd-resolved: {state or 'unknown'}")
    if shutil.which("auditctl"):
        lines += [f"audit: {ln}" for ln in _run(["auditctl", "-l"]).stdout.splitlines()]
    lines += [f"exists: {p}" for p in SNAPSHOT_PATHS if os.path.lexists(p)]
    lines += _processes()
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_purge = sub.add_parser("purge", help="delete every BuildFence netfilter rule")
    p_purge.add_argument("--uid", type=int, action="append", default=[],
                         help="uid of the proxy user (repeatable)")
    sub.add_parser("snapshot", help="print the host state BuildFence touches")
    args = parser.parse_args(argv)

    if args.cmd == "purge":
        removed = purge(args.uid)
        if removed:
            print(f"BuildFence: removed {removed} leftover netfilter rule(s)")
        return 0
    print("\n".join(snapshot()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
