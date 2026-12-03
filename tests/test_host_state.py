"""Host-state handling for runners that outlive the job (self-hosted, ARC).

The rule sweep must catch every rule setup.sh can add, in the form
``iptables -S`` prints it, and nothing else; the shell side must refuse to run
without privileges, refuse to share a host, and clean only what is its own.
"""

import os
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NATIVE = os.path.join(REPO_ROOT, "native-proxy")
sys.path.insert(0, NATIVE)

import host_state  # noqa: E402

SETUP_SH = os.path.join(NATIVE, "setup.sh")
TEARDOWN_SH = os.path.join(NATIVE, "teardown.sh")
HOST_STATE_SH = os.path.join(NATIVE, "host_state.sh")
PROXY_UID = 999


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _setup_rules():
    """Every rule setup.sh adds, as (table, `-A ...` line) with the proxy user
    and port substituted the way the kernel stores them."""
    rules = []
    for line in _read(SETUP_SH).splitlines():
        line = line.strip()
        if line.startswith("#"):
            continue
        m = re.search(r"ip6?tables\s+(?:-t\s+(\w+)\s+)?-A\s+(.*)", line)
        if not m:
            continue
        body = m.group(2).split("2>/dev/null")[0].split("||")[0].split("; then")[0].rstrip("\\ ").strip()
        body = body.replace("buildfenceuser", str(PROXY_UID)).replace('"${PROXY_PORT}"', "8080")
        rules.append((m.group(1) or "filter", "-A " + body))
    return rules


class TestRuleRecognition:
    def test_every_rule_setup_adds_is_swept(self):
        rules = _setup_rules()
        assert len(rules) >= 15
        for table, rule in rules:
            assert host_state.is_buildfence_rule(rule, table, [PROXY_UID]), rule

    @pytest.mark.parametrize("table,rule", [
        ("filter", '-A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid'),
        ("filter", '-A FORWARD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-FWD: "'),
        ("raw", "-A OUTPUT -p tcp -m owner --uid-owner 999 -j CT --zone-orig 7770"),
        ("nat", "-A OUTPUT -p tcp -m owner ! --uid-owner 999 -m tcp --dport 443 -j REDIRECT --to-ports 8080"),
        ("filter", "-A OUTPUT ! -d 127.0.0.0/8 -p udp -m udp --dport 53 -m owner ! --uid-owner 0 "
                   "-j REJECT --reject-with icmp-port-unreachable"),
        ("filter", "-A OUTPUT -p tcp -m tcp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset"),
        ("filter", "-A OUTPUT ! -d ::1/128 -p udp -m owner ! --uid-owner 0 -m multiport --dports 53,853 "
                   "-j REJECT --reject-with icmp6-port-unreachable"),
        ("filter", "-A BUILDFENCE-PROBE -m conntrack --ctstate NEW -j LOG"),
    ])
    def test_kernel_listing_forms_are_recognised(self, table, rule):
        assert host_state.is_buildfence_rule(rule, table, [PROXY_UID], uid_exists=lambda u: True)

    def test_orphaned_redirect_is_recognised(self):
        """The proxy user is deleted at teardown; a crashed job's redirect then
        exempts a uid nobody has."""
        rule = "-A OUTPUT -p tcp -m owner ! --uid-owner 998 -m tcp --dport 443 -j REDIRECT --to-ports 8080"
        assert host_state.is_buildfence_rule(rule, "nat", [], uid_exists=lambda u: False)
        assert not host_state.is_buildfence_rule(rule, "nat", [], uid_exists=lambda u: True)

    @pytest.mark.parametrize("table,rule", [
        ("nat", "-A DOCKER -i docker0 -j RETURN"),
        ("nat", "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"),
        ("filter", "-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
        ("filter", "-A OUTPUT -p udp -m udp --dport 53 -m owner ! --uid-owner 1000 -j REJECT"),
        ("filter", "-A OUTPUT -p tcp -m tcp --dport 53 -m owner ! --uid-owner 0 -j ACCEPT"),
        ("filter", "-A OUTPUT -p tcp -m tcp --dport 22 -m owner ! --uid-owner 0 -j REJECT"),
        ("filter", '-A OUTPUT -j LOG --log-prefix "FW: "'),
        ("raw", "-A OUTPUT -p tcp -j CT --zone-orig 1"),
        ("filter", "-P OUTPUT ACCEPT"),
        ("filter", "-N BUILDFENCE-PROBE"),
        ("nat", "-A OUTPUT -p tcp -m owner ! --uid-owner 1000 -m tcp --dport 8443 -j REDIRECT --to-ports 9000"),
    ])
    def test_other_rules_are_left_alone(self, table, rule):
        assert not host_state.is_buildfence_rule(rule, table, [PROXY_UID], uid_exists=lambda u: False)

    def test_root_is_never_treated_as_the_proxy_user(self):
        rule = "-A OUTPUT -p tcp -m owner --uid-owner 0 -j ACCEPT"
        assert not host_state.is_buildfence_rule(rule, "filter", [0])


class TestPurge:
    def test_deletes_duplicates_and_the_probe_chain(self):
        listings = {
            "filter": "\n".join([
                "-P OUTPUT ACCEPT",
                "-N BUILDFENCE-PROBE",
                '-A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid',
                '-A OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid',
                "-A OUTPUT -o lo -j ACCEPT",
            ]),
            "nat": "-P OUTPUT ACCEPT",
            "raw": "",
        }
        calls = []

        def run(cmd):
            calls.append(cmd)
            if cmd[3] == "-S":
                return SimpleNamespace(returncode=0, stdout=listings[cmd[2]])
            return SimpleNamespace(returncode=0, stdout="")

        removed = host_state.purge([PROXY_UID], run=run, binaries=["iptables"])
        assert removed == 2
        deletes = [c for c in calls if "-D" in c]
        assert deletes == [[
            "iptables", "-t", "filter", "-D", "OUTPUT", "-m", "conntrack", "--ctstate", "NEW",
            "-j", "LOG", "--log-prefix", "NFW-CONN: ", "--log-uid",
        ]] * 2
        assert ["iptables", "-t", "filter", "-X", "BUILDFENCE-PROBE"] in calls
        assert not any("lo" in c for c in deletes)

    def test_container_egress_chains_and_their_jumps_go(self):
        listings = {
            "filter": "\n".join([
                "-N DOCKER-USER",
                "-N BUILDFENCE-CTR-FWD",
                "-A DOCKER-USER -i docker0 -j BUILDFENCE-CTR-FWD",
                "-A DOCKER-USER -j RETURN",
                "-A BUILDFENCE-CTR-FWD -d 172.16.0.0/12 -j RETURN",
            ]),
            "nat": "\n".join([
                "-N BUILDFENCE-CTR",
                "-A PREROUTING -i br-+ -j BUILDFENCE-CTR",
                "-A BUILDFENCE-CTR -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 8080",
            ]),
            "raw": "",
        }
        calls = []

        def run(cmd):
            calls.append(cmd)
            if cmd[3] == "-S":
                return SimpleNamespace(returncode=0, stdout=listings[cmd[2]])
            return SimpleNamespace(returncode=0, stdout="")

        assert host_state.purge([PROXY_UID], run=run, binaries=["iptables"]) == 4
        assert ["iptables", "-t", "filter", "-X", "BUILDFENCE-CTR-FWD"] in calls
        assert ["iptables", "-t", "nat", "-X", "BUILDFENCE-CTR"] in calls
        assert ["iptables", "-t", "filter", "-D", "DOCKER-USER", "-j", "RETURN"] not in calls
        assert not any("DOCKER-USER" in c and "-X" in c for c in calls)

    def test_listener_guard_and_ipv6_container_chains_go(self):
        listings = {
            "filter": "\n".join([
                "-N BUILDFENCE-INPUT",
                "-N BUILDFENCE-CTR-FWD",
                "-N BUILDFENCE-CTR-ENF",
                "-A INPUT -p tcp -m tcp --dport 8080 -j BUILDFENCE-INPUT",
                "-A INPUT -p udp -m udp --dport 15353 -j BUILDFENCE-INPUT",
                "-A BUILDFENCE-INPUT -i lo -j RETURN",
                "-A BUILDFENCE-INPUT -j DROP",
                "-A BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF",
                "-A INPUT -i lo -j ACCEPT",
            ]),
            "nat": "",
            "raw": "",
        }
        calls = []

        def run(cmd):
            calls.append(cmd)
            if cmd[3] == "-S":
                return SimpleNamespace(returncode=0, stdout=listings[cmd[2]])
            return SimpleNamespace(returncode=0, stdout="")

        assert host_state.purge([PROXY_UID], run=run, binaries=["iptables"]) == 5
        for chain in ("BUILDFENCE-INPUT", "BUILDFENCE-CTR-FWD", "BUILDFENCE-CTR-ENF"):
            assert ["iptables", "-t", "filter", "-X", chain] in calls
        assert ["iptables", "-t", "filter", "-D", "INPUT", "-i", "lo", "-j", "ACCEPT"] not in calls

    def test_ipv6_container_chain_is_purged(self):
        rule = "-A DOCKER-USER -j BUILDFENCE-CTR6"
        assert host_state.is_buildfence_rule(rule, "filter", [])
        assert host_state.is_buildfence_rule("-A FORWARD -i docker0 -g BUILDFENCE-CTR-ENF", "filter", [])

    @pytest.mark.parametrize("rule", [
        "-A DOCKER-USER -i docker0 -j PIPEWARDEN-CTR-FWD",
        "-A INPUT -p tcp -m tcp --dport 8080 -j PIPEWARDEN-INPUT",
        "-A PIPEWARDEN-PROBE -m conntrack --ctstate NEW -j LOG",
    ])
    def test_v3_chain_names_are_purged(self, rule):
        assert host_state.is_buildfence_rule(rule, "filter", [])

    def test_unreadable_table_is_skipped(self):
        def run(cmd):
            return SimpleNamespace(returncode=1, stdout="")
        assert host_state.purge([], run=run, binaries=["iptables"]) == 0


class TestSnapshotNormalisation:
    def test_counters_comments_and_empty_tables_are_dropped(self):
        before = ""
        after = "\n".join([
            "# Generated by iptables-save v1.8.10 on Mon",
            "*nat",
            ":PREROUTING ACCEPT [3:180]",
            ":OUTPUT ACCEPT [10:600]",
            "COMMIT",
            "# Completed",
        ])
        assert host_state.normalize_ruleset(before) == host_state.normalize_ruleset(after) == []

    def test_rules_and_custom_chains_are_kept(self):
        out = "\n".join(["*filter", ":OUTPUT ACCEPT [5:5]", ":BUILDFENCE-PROBE - [0:0]", "COMMIT"])
        assert host_state.normalize_ruleset(out) == [
            "*filter", ":OUTPUT ACCEPT [0:0]", ":BUILDFENCE-PROBE - [0:0]", "COMMIT"]


# ---------------------------------------------------------------------------
# Shell side, run against stubs
# ---------------------------------------------------------------------------

def _bash(script, tmp_path, path_dirs=(), env=None):
    full_env = {
        "PATH": ":".join([*map(str, path_dirs), "/usr/bin", "/bin"]),
        "PW_STATE_DIR": str(tmp_path / "state"),
        "HOME": str(tmp_path),
    }
    full_env.update(env or {})
    return subprocess.run(
        ["bash", "-c", f'set -euo pipefail\nsource "{HOST_STATE_SH}"\n{script}'],
        env=full_env, capture_output=True, text=True, check=False,
    )


def _stub(bindir, name, body):
    bindir.mkdir(exist_ok=True)
    path = bindir / name
    path.write_text("#!/bin/bash\n" + body + "\n")
    path.chmod(0o755)


class TestPrivileges:
    def test_root_without_sudo_gets_a_shim(self, tmp_path):
        """Custom images often run as root with no sudo binary at all."""
        bindir = tmp_path / "bin"
        for tool in ("env", "mktemp", "chmod", "cat", "sh", "dirname"):
            src = subprocess.run(["bash", "-c", f"command -v {tool}"], capture_output=True, text=True).stdout.strip()
            bindir.mkdir(exist_ok=True)
            os.symlink(src, bindir / tool)
        res = subprocess.run(
            ["/bin/bash", "-c",
             f'set -euo pipefail\nsource "{HOST_STATE_SH}"\npw_ensure_sudo\n'
             'sudo -n FOO=bar sh -c \'echo "shim:$FOO"\''],
            env={"PATH": str(bindir), "PW_EUID": "0", "RUNNER_TEMP": str(tmp_path)},
            capture_output=True, text=True, check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "shim:bar" in res.stdout

    def test_user_without_passwordless_sudo_is_refused(self, tmp_path):
        bindir = tmp_path / "bin"
        _stub(bindir, "sudo", 'echo "sudo: a password is required" >&2; exit 1')
        res = _bash("pw_ensure_sudo", tmp_path, [bindir], {"PW_EUID": "1001"})
        assert res.returncode != 0
        assert "no passwordless sudo" in res.stderr
        assert "a password is required" in res.stderr

    def test_missing_dependencies_are_named_with_packages(self, tmp_path):
        bindir = tmp_path / "bin"
        _stub(bindir, "uname", "echo Linux")
        _stub(bindir, "sudo", '[ "$1" = -n ] && shift; exec "$@"')
        res = subprocess.run(
            ["/bin/bash", "-c",
             f'source "{HOST_STATE_SH}"\npw_have() {{ [ "$1" = uname ]; }}\n'
             'ENABLE_TRANSPARENT=true ENABLE_TLS_INTERCEPT=true ENABLE_DNS=true pw_preflight'],
            env={"PATH": f"{bindir}:/usr/bin:/bin", "PW_EUID": "1001"},
            capture_output=True, text=True, check=False,
        )
        assert res.returncode != 0
        assert "missing on this runner:" in res.stderr
        for name in ("python3", "iptables", "openssl", "useradd", "dig"):
            assert name in res.stderr
        assert "apt-get install -y" in res.stderr and "dnsutils" in res.stderr

    def test_preflight_does_not_import_from_the_checkout(self, tmp_path):
        """`python3 -c` puts the working directory on sys.path, and sudo keeps it."""
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        marker = tmp_path / "imported"
        (workspace / "yaml.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
        bindir = tmp_path / "bin"
        _stub(bindir, "sudo", '[ "$1" = -n ] && shift; exec "$@"')
        script = (
            "pw_ensure_sudo() { :; }\npw_have() { :; }\nuname() { echo Linux; }\n"
            f'cd "{workspace}"\n'
            "ENABLE_TRANSPARENT=false ENABLE_TLS_INTERCEPT=true ENABLE_DNS=false pw_preflight || true"
        )
        py_dir = os.path.dirname(sys.executable)
        res = _bash(script, tmp_path, [bindir, py_dir], {"PW_EUID": "1001"})
        assert not marker.exists(), res.stderr

    def test_missing_net_admin_is_named(self, tmp_path):
        script = (
            "pw_ensure_sudo() { :; }\npw_have() { :; }\nsudo() { :; }\nuname() { echo Linux; }\n"
            "python3() { :; }\n"
            "pw_cap_in_bounding_set() { return 1; }\n"
            "ENABLE_TRANSPARENT=true ENABLE_TLS_INTERCEPT=false ENABLE_DNS=false pw_preflight"
        )
        res = _bash(script, tmp_path)
        assert res.returncode != 0
        assert "CAP_NET_ADMIN" in res.stderr and "NET_ADMIN" in res.stderr

    @pytest.mark.parametrize("hexmask,expected", [("000001ffffffffff", 0), ("00000000a80425fb", 1)])
    def test_bounding_set_bit_12(self, tmp_path, hexmask, expected):
        res = _bash(f'(( (16#{hexmask} >> 12) & 1 )) && echo yes || echo no', tmp_path)
        assert res.stdout.strip() == ("yes" if expected == 0 else "no")


class TestHostClaim:
    def _baseline(self, tmp_path, owner):
        state = tmp_path / "state"
        state.mkdir()
        (state / "baseline.env").write_text(f"OWNER={owner}\nRESOLVED_ACTIVE=false\n")

    def test_another_runners_live_session_is_refused(self, tmp_path):
        self._baseline(tmp_path, "runner-a")
        bindir = tmp_path / "bin"
        _stub(bindir, "pgrep", "exit 0")
        res = _bash("pw_claim_host", tmp_path, [bindir], {"RUNNER_NAME": "runner-b"})
        assert res.returncode != 0
        assert "runner-a" in res.stderr and "live BuildFence session" in res.stderr

    def test_own_crashed_session_is_restored(self, tmp_path):
        self._baseline(tmp_path, "runner-a")
        bindir = tmp_path / "bin"
        _stub(bindir, "pgrep", "exit 0")
        res = _bash('pw_restore_host() { echo "RESTORE $*"; }\npw_claim_host', tmp_path, [bindir],
                    {"RUNNER_NAME": "runner-a"})
        assert res.returncode == 0, res.stderr
        assert "never finished teardown" in res.stdout
        assert "RESTORE --purge-artifacts" in res.stdout

    def test_dead_foreign_session_is_stale_not_live(self, tmp_path):
        self._baseline(tmp_path, "runner-a")
        bindir = tmp_path / "bin"
        _stub(bindir, "pgrep", "exit 1")
        res = _bash('pw_restore_host() { echo "RESTORE $*"; }\npw_claim_host', tmp_path, [bindir],
                    {"RUNNER_NAME": "runner-b"})
        assert res.returncode == 0, res.stderr
        assert "RESTORE" in res.stdout


class TestScriptWiring:
    def test_setup_claims_the_host_before_changing_it(self):
        source = _read(SETUP_SH)
        claimed = source.index('PW_HOST_CLAIMED="true"')
        assert source.index("pw_preflight") < source.index("pw_claim_host") < claimed
        for mutation in ('sudo rm -rf "${RUNTIME_ROOT}"', 'sudo cp "${CA_DIR}', "sudo useradd", "iptables -t raw -A"):
            assert claimed < source.index(mutation), mutation

    def test_rollback_does_nothing_before_the_claim(self):
        """A refused setup must not tear down another runner's live session."""
        source = _read(SETUP_SH)
        rollback = source[source.index("rollback_on_failure() {"):source.index("trap rollback_on_failure EXIT")]
        guard = rollback.index('[ "${PW_HOST_CLAIMED}" = "true" ] || return 0')
        assert guard < rollback.index("sudo ")
        assert "pw_restore_host" in rollback

    def test_teardown_leaves_a_foreign_session_alone(self):
        source = _read(TEARDOWN_SH)
        check = source.index("if pw_foreign_session; then")
        for destructive in ("boundary_has iptables", "sudo kill", "sudo pkill", "sudo iptables"):
            assert check < source.index(destructive), destructive

    def test_teardown_always_ends_in_a_full_restore(self):
        source = _read(TEARDOWN_SH)
        assert "trap pw_restore_on_exit EXIT" in source
        assert source.index("    pw_restore_host\n    PW_RESTORED=\"true\"") < source.index("# 8. Exit code")

    def test_lockdown_and_boundary_check_never_restore_the_host(self):
        source = _read(TEARDOWN_SH)
        guard = 'if [ "${BOUNDARY_ONLY}" != "true" ] && [ "${SUDO_LOCKED}" != "true" ]; then\n    pw_ensure_sudo'
        assert guard in source
        assert source.index(guard) < source.index("trap pw_restore_on_exit EXIT")
        assert 'if [ "${SUDO_LOCKED}" != "true" ]; then\n    echo "::group::BuildFence: Restore host state"' in source

    def test_teardown_reads_only_this_jobs_kernel_log(self):
        source = _read(TEARDOWN_SH)
        assert "NFW_KLOG_OFFSET" in source
        assert "parse_nfw_log_file('${KLOG_EXCERPT}')" in source
        assert "syslog_path = '/var/log/syslog'" not in source

    def test_setup_starts_from_an_empty_log(self):
        source = _read(SETUP_SH)
        wipe = source.index('sudo rm -rf "${LOG_DIR}" /tmp/report')
        assert wipe < source.index('mkdir -p "${LOG_DIR}"')

    def test_sysctls_are_best_effort(self):
        """/proc/sys is read-only in many containers."""
        for line in _read(SETUP_SH).splitlines():
            if "sysctl -w" in line:
                assert "|| true" in line, line
