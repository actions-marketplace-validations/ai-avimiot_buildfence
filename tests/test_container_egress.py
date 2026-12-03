"""container-egress: Docker-bridge traffic redirected into the native proxy.

Covers the addon's container handling (relay by SNI, CA-trust failures), the
report's container summary, the forwarded-traffic log parser, and the shape of
the iptables rules setup.sh installs and teardown.sh removes.
"""

import json
import os
import re
import ssl
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from proxy.addon import NetworkMonitorAddon  # noqa: E402
from scripts.generate_report import (  # noqa: E402
    build_report,
    format_markdown_summary,
    format_summary,
    merge_connection_records,
)
from tests.conftest import MockServerConn, MockTCPMessage  # noqa: E402

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP_SH = os.path.join(REPO_ROOT, "native-proxy", "setup.sh")
TEARDOWN_SH = os.path.join(REPO_ROOT, "native-proxy", "teardown.sh")

GITHUB_IP = "140.82.112.6"
# Client source addresses: a container's is not one the host owns.
BRIDGE = ("172.17.0.2", 40000)
LOOPBACK = ("127.0.0.1", 40000)

POLICY = """
version: "2"
mode: enforce
rules:
  - name: github
    allow:
      domains: ["api.github.com"]
      ports: [443, 80]
      protocols: [https, http]
"""


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _client_hello(sni: str) -> bytes:
    ctx = ssl.create_default_context()
    out = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return out.read()


def _client_hello_without_sni() -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    out = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return out.read()


def _client(peername=BRIDGE, client_id="c1"):
    # Transparent mode sets sockname to the original destination.
    return SimpleNamespace(transport_protocol="tcp", tls_established=False,
                           id=client_id, sockname=(GITHUB_IP, 443), peername=peername)


def _nextlayer(sni, dest, peername=BRIDGE):
    context = SimpleNamespace(
        client=_client(peername),
        server=SimpleNamespace(address=(dest, 443)),
        layers=[],
        options=SimpleNamespace(),
    )
    hello = _client_hello(sni)
    return SimpleNamespace(layer=None, context=context, data_client=lambda: hello)


def _addon(tmp_path, log_file, monkeypatch, egress="relay", mode="enforce", resolved=None):
    monkeypatch.setenv("CONTAINER_EGRESS", egress)
    path = tmp_path / "policy.yml"
    path.write_text(POLICY)
    a = NetworkMonitorAddon(policy_file=str(path), mode=mode, log_path=log_file)
    names = resolved if resolved is not None else {GITHUB_IP: ["api.github.com"]}
    a._dns_names = lambda ip: list(names.get(ip, []))
    a._resolve_host_from_dns = lambda ip: (names.get(ip) or [""])[-1]
    return a


def _tcp_flow(nl, killed):
    return SimpleNamespace(
        client_conn=nl.context.client,
        server_conn=MockServerConn(host=GITHUB_IP, port=443),
        messages=[MockTCPMessage(content=b"x" * 300)],
        kill=lambda: killed.append(True),
    )


class TestContainerDetection:
    @pytest.mark.parametrize("peername, expected", [
        (BRIDGE, True),
        (("192.168.16.2", 40000), True),
        (LOOPBACK, False),
        (("::ffff:127.0.0.1", 40000), False),
        (("::1", 40000, 0, 0), False),
        (None, False),
    ])
    def test_source_address_tells_container_from_host(self, tmp_path, log_file, monkeypatch,
                                                      peername, expected):
        a = _addon(tmp_path, log_file, monkeypatch)
        assert a._is_container(_client(peername)) is expected

    def test_host_traffic_from_an_own_non_loopback_address(self, tmp_path, log_file, monkeypatch):
        """OUTPUT-redirected host traffic keeps the source the route picked (e.g. eth0)."""
        from proxy import addon as addon_module
        monkeypatch.setattr(addon_module, "_is_local_address", lambda ip: ip == "10.1.0.4")
        a = _addon(tmp_path, log_file, monkeypatch)
        assert a._is_container(_client(("10.1.0.4", 40000))) is False
        assert a._is_container(_client(BRIDGE)) is True

    def test_local_address_probe(self):
        from proxy.addon import _is_local_address
        assert _is_local_address("127.0.0.1") is True
        assert _is_local_address("192.0.2.123") is False

    def test_off_never_classifies(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, egress="off")
        assert a._is_container(_client(BRIDGE)) is False

    def test_unknown_value_is_off(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, egress="bogus")
        assert a._is_container(_client(BRIDGE)) is False


class TestRelay:
    pytest.importorskip("mitmproxy")

    def test_container_tls_is_relayed_and_judged_by_sni(self, tmp_path, log_file, monkeypatch):
        from mitmproxy.proxy.layers import TCPLayer
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        assert isinstance(nl.layer, TCPLayer)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_start(flow)
        a.tcp_message(flow)
        a.tcp_end(flow)
        [entry] = merge_connection_records(_read(log_file))
        assert entry["status"] == "passthrough" and entry["origin"] == "container"
        assert entry["host"] == "api.github.com" and entry["server_ip"] == GITHUB_IP
        assert not killed
        assert not a._container_tls

    def test_one_record_per_connection_with_total_bytes(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_start(flow)
        a.tcp_message(flow)
        for size in (1200, 50, 4000):
            flow.messages.append(MockTCPMessage(content=b"x" * size))
            a.tcp_message(flow)
        [opened] = _read(log_file)
        assert opened["status"] == "passthrough" and opened["bytes_transferred"] == 300
        a.tcp_end(flow)
        records = _read(log_file)
        assert [r["conn_id"] for r in records] == [opened["conn_id"]] * 2
        [entry] = merge_connection_records(records)
        assert entry["status"] == "passthrough" and entry["bytes_transferred"] == 5550

    def test_open_connection_reaches_the_report_without_shutdown(self, tmp_path, log_file,
                                                                 monkeypatch):
        """Under disable-sudo the proxy is never stopped, so teardown reads an open flow."""
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        a.tcp_message(_tcp_flow(nl, []))
        report = build_report(merge_connection_records(_read(log_file)))
        assert report["total_connections"] == 1
        [entry] = report["connections"]
        assert entry["host"] == "api.github.com" and entry["status"] == "passthrough"

    def test_two_connections_keep_two_records(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch)
        for flow_id in ("f1", "f2"):
            nl = _nextlayer("api.github.com", GITHUB_IP)
            a.next_layer(nl)
            flow = _tcp_flow(nl, [])
            flow.id = flow_id
            a.tcp_message(flow)
            a.tcp_end(flow)
        assert len(_read(log_file)) == 4
        assert len(merge_connection_records(_read(log_file))) == 2

    def test_blocked_connection_is_recorded_once_at_first_byte(self, tmp_path, log_file,
                                                               monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, resolved={GITHUB_IP: ["evil.example"]})
        nl = _nextlayer("evil.example", GITHUB_IP)
        a.next_layer(nl)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_message(flow)
        assert [e["status"] for e in _read(log_file)] == ["blocked"]
        flow.messages.append(MockTCPMessage(content=b"y" * 10))
        a.tcp_message(flow)
        a.tcp_end(flow)
        assert [e["status"] for e in _read(log_file)] == ["blocked"]
        assert flow.messages[-1].content == b""

    def test_open_connections_are_recorded_at_shutdown(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_message(flow)
        flow.messages.append(MockTCPMessage(content=b"x" * 20))
        a.tcp_message(flow)
        a.done()
        assert [r["bytes_transferred"] for r in _read(log_file)] == [300, 320]
        [entry] = merge_connection_records(_read(log_file))
        assert entry["status"] == "passthrough" and entry["bytes_transferred"] == 320

    def test_disallowed_sni_is_blocked_before_any_byte(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, resolved={GITHUB_IP: ["evil.example"]})
        nl = _nextlayer("evil.example", GITHUB_IP)
        a.next_layer(nl)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_start(flow)
        a.tcp_message(flow)
        [entry] = _read(log_file)
        assert entry["status"] == "blocked" and entry["host"] == "evil.example"
        assert killed and flow.messages[-1].content == b""

    def test_sni_the_job_never_resolved_there_is_judged_by_address(self, tmp_path, log_file,
                                                                   monkeypatch):
        """Borrowing an allowed name for another address must not borrow its allowance."""
        a = _addon(tmp_path, log_file, monkeypatch, resolved={})
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_start(flow)
        a.tcp_message(flow)
        [entry] = _read(log_file)
        assert entry["host"] == GITHUB_IP and entry["tls_sni"] == "api.github.com"
        assert entry["status"] == "blocked" and "did not resolve" in entry["block_reason"]
        assert GITHUB_IP in entry["block_reason"]
        assert killed

    @pytest.mark.parametrize("mode, status", [("enforce", "blocked"), ("monitor", "would_block")])
    def test_borrowed_name_is_recorded_the_same_way_in_both_modes(self, tmp_path, log_file,
                                                                  monkeypatch, mode, status):
        name = "uploads." + "api.example"
        a = _addon(tmp_path, log_file, monkeypatch, mode=mode, resolved={})
        nl = _nextlayer(name, GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_start(flow)
        a.tcp_message(flow)
        a.tcp_end(flow)
        [entry] = _read(log_file)
        assert entry["host"] == GITHUB_IP and entry["tls_sni"] == name
        assert entry["status"] == status

    def test_unbound_sni_of_an_allowed_name_does_not_borrow_its_allowance_in_monitor(
            self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, mode="monitor", resolved={})
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_message(flow)
        a.tcp_end(flow)
        [entry] = _read(log_file)
        assert entry["host"] == GITHUB_IP and entry["status"] == "would_block"

    def test_borrowed_allowed_name_is_a_new_destination_for_the_baseline(
            self, tmp_path, log_file, monkeypatch):
        """Filed under the claimed name, a borrowed SNI would match a baseline rule."""
        from scripts.baseline_diff import observed_destinations
        a = _addon(tmp_path, log_file, monkeypatch, mode="monitor", resolved={})
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_message(flow)
        a.tcp_end(flow)
        hosts = {d["host"] for d in observed_destinations({"connections": _read(log_file)})}
        assert hosts == {GITHUB_IP}

    def test_monitor_records_a_disallowed_connection_while_it_is_still_open(
            self, tmp_path, log_file, monkeypatch):
        """Under disable-sudo the proxy is never stopped, so tcp_end and done() may not come."""
        a = _addon(tmp_path, log_file, monkeypatch, mode="monitor",
                   resolved={GITHUB_IP: ["evil.example"]})
        nl = _nextlayer("evil.example", GITHUB_IP)
        a.next_layer(nl)
        flow = _tcp_flow(nl, [])
        a.tcp_message(flow)
        assert [e["status"] for e in _read(log_file)] == ["would_block"]
        flow.messages.append(MockTCPMessage(content=b"z" * 10))
        a.tcp_message(flow)
        a.tcp_end(flow)
        assert [e["status"] for e in _read(log_file)] == ["would_block"]
        assert flow.messages[-1].content == b"z" * 10

    def test_tls_without_sni_does_not_borrow_a_name_from_the_ip_map(self, tmp_path, log_file,
                                                                    monkeypatch):
        """A shared CDN address resolved for an allowed name must not vouch for an SNI-less hello."""
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        nl.data_client = lambda: _client_hello_without_sni()
        a.next_layer(nl)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_start(flow)
        a.tcp_message(flow)
        [entry] = _read(log_file)
        assert entry["host"] == GITHUB_IP and not entry.get("tls_sni")
        assert entry["status"] == "blocked" and "without an SNI" in entry["block_reason"]
        assert killed

    def test_monitor_relays_and_records_would_block(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, mode="monitor", resolved={})
        nl = _nextlayer("uploads.github.com", GITHUB_IP)
        a.next_layer(nl)
        killed = []
        flow = _tcp_flow(nl, killed)
        a.tcp_start(flow)
        a.tcp_message(flow)
        a.tcp_end(flow)
        [entry] = _read(log_file)
        assert entry["status"] == "would_block" and entry["origin"] == "container"
        assert not killed and flow.messages[-1].content

    def test_host_traffic_is_not_relayed(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP, peername=LOOPBACK)
        a.next_layer(nl)
        assert nl.layer is None

    def test_intercept_mode_does_not_relay(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, egress="intercept")
        nl = _nextlayer("api.github.com", GITHUB_IP)
        a.next_layer(nl)
        assert nl.layer is None

    def test_non_tls_is_left_to_mitmproxy(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch)
        nl = _nextlayer("api.github.com", GITHUB_IP)
        nl.data_client = lambda: b"GET / HTTP/1.1\r\n"
        a.next_layer(nl)
        assert nl.layer is None


class TestUntrustedCa:
    def _failed(self, sni, peername=BRIDGE):
        context = SimpleNamespace(client=_client(peername),
                                  server=SimpleNamespace(address=(GITHUB_IP, 443)))
        return SimpleNamespace(conn=SimpleNamespace(sni=sni), context=context)

    def test_allowed_host_is_reported_as_untrusted_ca(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, egress="intercept")
        a.tls_failed_client(self._failed("api.github.com"))
        [entry] = _read(log_file)
        assert entry["status"] == "tls_untrusted_ca" and entry["origin"] == "container"

    @pytest.mark.parametrize("mode, status", [("enforce", "blocked"), ("monitor", "would_block")])
    def test_disallowed_host_still_counts_as_a_block(self, tmp_path, log_file, monkeypatch,
                                                     mode, status):
        a = _addon(tmp_path, log_file, monkeypatch, egress="intercept", mode=mode)
        a.tls_failed_client(self._failed("evil.example"))
        [entry] = _read(log_file)
        assert entry["status"] == status and entry["host"] == "evil.example"

    def test_host_client_keeps_pinning_status(self, tmp_path, log_file, monkeypatch):
        a = _addon(tmp_path, log_file, monkeypatch, egress="intercept")
        a.tls_failed_client(self._failed("evil.example", peername=LOOPBACK))
        [entry] = _read(log_file)
        assert entry["status"] == "tls_pinned" and "origin" not in entry


class TestAttribution:
    def test_helper_is_not_asked_about_a_container_port(self, tmp_path, log_file, monkeypatch):
        """The port lives in another network namespace: a host lookup names a stranger."""
        monkeypatch.setenv("ATTRIBUTION_MODE", "process")
        monkeypatch.setenv("ATTRIBUTION_SOCKET", str(tmp_path / "sock"))
        a = _addon(tmp_path, log_file, monkeypatch)
        a._ask_helper = lambda *_: pytest.fail("helper queried for a container")
        from policy.models import ConnectionEntry
        entry = ConnectionEntry(timestamp="", protocol="https", host="h", port=443, origin="container")
        a._attribute(SimpleNamespace(client_conn=_client()), None, entry)


class TestReport:
    CONNS = [
        {"timestamp": "t", "protocol": "https", "host": "api.github.com", "port": 443,
         "status": "passthrough", "origin": "container"},
        {"timestamp": "t", "protocol": "https", "host": "pinned.example", "port": 443,
         "status": "tls_untrusted_ca", "origin": "container", "tls_sni": "pinned.example"},
        {"timestamp": "t", "protocol": "https", "host": "host.example", "port": 443,
         "status": "tls_pinned"},
    ]

    def test_summary(self):
        report = build_report(self.CONNS)
        assert report["containers"] == {"connections": 2, "tls_untrusted_ca": ["pinned.example"]}
        assert report["tls_pinned"]["hosts"] == ["host.example"]

    def test_rendered(self):
        report = build_report(self.CONNS)
        report.setdefault("generated_at", "now")
        assert "does not trust the BuildFence CA" in format_summary(report)
        assert "BuildFence CA not trusted" in format_markdown_summary(report)


class TestLogParser:
    def test_forwarded_container_line(self):
        sys.path.insert(0, os.path.join(REPO_ROOT, "native-proxy"))
        from log_parser import parse_nfw_log_line
        line = ("Nov 30 10:00:00 runner kernel: [1.2] NFW-CTR: IN=docker0 OUT=eth0 "
                "SRC=172.17.0.2 DST=140.82.112.6 LEN=60 PROTO=TCP SPT=40000 DPT=9999 SYN")
        parsed = parse_nfw_log_line(line)
        assert parsed["dst_port"] == 9999 and parsed["origin"] == "container"
        assert parsed["uid"] == -1


def _read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class TestRuleShape:
    def setup_method(self):
        self.setup = _read_text(SETUP_SH)
        self.teardown = _read_text(TEARDOWN_SH)
        start = self.setup.index('if [ "${CONTAINER_EGRESS}" != "off" ]; then\n        # Containers')
        self.block = self.setup[start:self.setup.index('echo "iptables rules configured"', start)]

    def test_chains_are_hooked_only_after_they_are_filled(self):
        last_fill = max(self.block.rindex("-A BUILDFENCE-CTR "), self.block.rindex("-A BUILDFENCE-CTR-FWD "))
        assert self.block.index("-A PREROUTING") > self.block.rindex("-A BUILDFENCE-CTR ")
        assert self.block.index("-I DOCKER-USER") > last_fill

    def test_dns_redirect_precedes_the_private_returns(self):
        assert self.block.index("--dport 53 -j REDIRECT") < self.block.index("-j RETURN")

    def test_both_bridge_kinds_are_hooked(self):
        for iface in ("docker0", "br-+"):
            assert f"-t nat -A PREROUTING -i {iface} -j BUILDFENCE-CTR" in self.block
        # Unconditional: anything forwarded off the bridges, whatever came in.
        assert "sudo iptables -I DOCKER-USER -j BUILDFENCE-CTR-FWD" in self.block

    def test_enforce_only_rejects(self):
        rejects = [ln for ln in self.block.splitlines() if "-j REJECT" in ln]
        assert rejects
        enforce = self.block.index('if [ "${MODE}" = "enforce" ]')
        assert all(self.block.index(ln) > enforce for ln in rejects)

    @pytest.mark.parametrize("script", ["setup", "teardown"])
    def test_every_rule_and_chain_is_removed(self, script):
        source = self.setup if script == "setup" else self.teardown
        added = re.findall(r"sudo iptables (?:-t nat )?-[AI] (\S+ .*?)$", self.block, re.M)
        assert len(added) >= 12
        for body in added:
            if body.startswith(("OUTPUT", "FORWARD")):
                continue
            table = "-t nat " if ("BUILDFENCE-CTR " in body or body.startswith(("PREROUTING", "BUILDFENCE-CTR "))) \
                and not body.startswith(("BUILDFENCE-CTR-FWD", "DOCKER-USER")) else ""
            assert f"sudo iptables {table}-D {body} 2>/dev/null" in source, body
        for chain in ("-t nat -X BUILDFENCE-CTR", "-X BUILDFENCE-CTR-FWD"):
            assert f"sudo iptables {chain}" in source

    def _chain(self, chain, binary="iptables"):
        return [ln.strip() for ln in self.block.splitlines() if f"{binary} -A {chain} " in ln]

    def test_forward_exempts_bridges_not_private_ranges(self):
        """Private hosts off the bridges (LAN, VPC) skip the nat redirect, so
        FORWARD must not wave them through as well."""
        fwd = self._chain("BUILDFENCE-CTR-FWD")
        assert fwd[:3] == [
            "sudo iptables -A BUILDFENCE-CTR-FWD -o docker0 -j RETURN",
            "sudo iptables -A BUILDFENCE-CTR-FWD -o br-+ -j RETURN",
            'sudo iptables -A BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "',
        ]
        assert not any(" -d " in ln for ln in fwd)

    def test_enforce_refuses_unproxied_web_traffic_and_other_bridges(self):
        enf = self._chain("BUILDFENCE-CTR-ENF")
        assert enf[0] == ("sudo iptables -A BUILDFENCE-CTR-ENF -p tcp -m multiport --dports 80,443 "
                          "-m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset")
        fwd = self._chain("BUILDFENCE-CTR-FWD")
        assert fwd[3:] == [
            "sudo iptables -A BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF",
            "sudo iptables -A BUILDFENCE-CTR-FWD -i br-+ -g BUILDFENCE-CTR-ENF",
            "sudo iptables -A BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable",
        ]
        enforce = self.block.index('if [ "${MODE}" = "enforce" ]')
        assert self.block.index("-A BUILDFENCE-CTR-FWD -i docker0 -g") > enforce

    def test_no_uplink_dependency(self):
        """Without an IPv4 default route the old uplink hook was skipped with a warning."""
        for source in (self.setup, self.teardown):
            assert "CTR_UPLINK" not in source
            assert "BUILDFENCE-CTR-OTHER" not in source
        assert "ip -4 route show default" not in self.block

    def test_forward_reaches_docker_user_without_docker(self):
        i = self.block.index("sudo iptables -I FORWARD -j DOCKER-USER")
        assert "! sudo iptables -C FORWARD -j DOCKER-USER" in self.block[i - 120:i]
        for source in (self.setup, self.teardown):
            assert "sudo iptables -D FORWARD -j DOCKER-USER 2>/dev/null" in source
            assert "sudo ip6tables -D FORWARD -j DOCKER-USER 2>/dev/null" in source

    def test_ipv6_from_the_bridges_is_logged_and_refused_in_enforce(self):
        v6 = self._chain("BUILDFENCE-CTR6", "ip6tables")
        assert v6[:3] == [
            "sudo ip6tables -A BUILDFENCE-CTR6 -o docker0 -j RETURN",
            "sudo ip6tables -A BUILDFENCE-CTR6 -o br-+ -j RETURN",
            'sudo ip6tables -A BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "',
        ]
        assert v6[3] == ("sudo ip6tables -A BUILDFENCE-CTR6 -m conntrack --ctstate NEW "
                         "-j REJECT --reject-with icmp6-adm-prohibited")
        assert "sudo ip6tables -I DOCKER-USER -j BUILDFENCE-CTR6" in self.block
        for source in (self.setup, self.teardown):
            assert "sudo ip6tables -D DOCKER-USER -j BUILDFENCE-CTR6 2>/dev/null" in source
            assert "sudo ip6tables -X BUILDFENCE-CTR6 2>/dev/null" in source

    def test_enforce_without_ip6tables_fails_closed(self):
        i = self.block.index("needs ip6tables to refuse IPv6")
        tail = self.block[i:i + 200]
        assert "exit 1" in tail
        assert 'elif [ "${MODE}" = "enforce" ]' in self.block[i - 200:i]

    def test_teardown_parses_forwarded_ipv6(self):
        sys.path.insert(0, os.path.join(REPO_ROOT, "native-proxy"))
        from log_parser import parse_nfw_log_line
        line = ("Nov 30 10:00:00 runner kernel: [1.2] NFW-CTR: IN=br-1 OUT=eth0 "
                "SRC=fd00:5eed::2 DST=2001:0db8:5eed:0000:0000:0000:0000:0001 LEN=80 TC=0 "
                "HOPLIMIT=63 FLOWLBL=1 PROTO=TCP SPT=40000 DPT=9997 SYN")
        parsed = parse_nfw_log_line(line)
        assert parsed["dst_port"] == 9997 and parsed["origin"] == "container"


    def test_zone_exemption_is_removed(self):
        for iface in ("docker0", "br-+"):
            rule = f"-t raw -D OUTPUT -o {iface} -p tcp -m owner --uid-owner buildfenceuser -j RETURN"
            assert rule in self.setup and rule in self.teardown

    def test_rollback_removes_container_rules(self):
        trap = self.setup[self.setup.index("rollback_on_failure() {"):self.setup.index("trap rollback_on_failure EXIT")]
        assert "remove_container_rules" in trap

    def test_dns_listens_beyond_loopback_only_with_container_egress(self):
        assert 'DNS_LISTEN_ADDR="127.0.0.53"' in self.setup
        i = self.setup.index('DNS_EXTRA_LISTEN="0.0.0.0:${CONTAINER_DNS_PORT}"')
        assert 'if [ "${CONTAINER_EGRESS}" != "off" ]' in self.setup[i - 120:i]
        assert '--to-ports "${CONTAINER_DNS_PORT}"' in self.block


class TestListenerGuard:
    def setup_method(self):
        self.setup = _read_text(SETUP_SH)
        self.teardown = _read_text(TEARDOWN_SH)

    def test_proxy_and_dns_listeners_accept_only_loopback_and_bridges(self):
        guard = [ln.strip() for ln in self.setup.splitlines() if "iptables -A BUILDFENCE-INPUT " in ln]
        assert guard == [
            "sudo iptables -A BUILDFENCE-INPUT -i lo -j RETURN",
            "sudo iptables -A BUILDFENCE-INPUT -i docker0 -j RETURN",
            "sudo iptables -A BUILDFENCE-INPUT -i br-+ -j RETURN",
            "sudo iptables -A BUILDFENCE-INPUT -j DROP",
        ]
        assert 'sudo iptables -I INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT' in self.setup
        assert 'sudo iptables -I INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT' in self.setup

    def test_bridges_are_let_in_only_with_container_egress(self):
        i = self.setup.index("sudo iptables -A BUILDFENCE-INPUT -i docker0 -j RETURN")
        assert 'if [ "${CONTAINER_EGRESS}" != "off" ]; then' in self.setup[i - 120:i]

    def test_guard_precedes_the_dns_listener(self):
        assert self.setup.index("sudo iptables -N BUILDFENCE-INPUT") < self.setup.index("DNS_EXTRA_LISTEN=\"0.0.0.0:")

    def test_guard_precedes_the_proxy_listener(self):
        """mitmdump binds 0.0.0.0 the moment it starts; the readiness wait is no excuse."""
        hook = self.setup.index('sudo iptables -I INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT')
        assert hook < self.setup.index("--listen-host 0.0.0.0")

    @pytest.mark.parametrize("script", ["setup", "teardown"])
    def test_guard_is_removed(self, script):
        source = self.setup if script == "setup" else self.teardown
        for rule in ('-D INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT',
                     '-D INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT',
                     "-X BUILDFENCE-INPUT"):
            assert f"sudo iptables {rule}" in source, rule
        if script == "setup":
            trap = source[source.index("rollback_on_failure() {"):source.index("trap rollback_on_failure EXIT")]
            assert "remove_input_guard" in trap


def test_dns_server_answers_on_its_extra_listener(tmp_path):
    """The container listener must serve queries, not merely bind."""
    import socket
    import time
    script = os.path.join(REPO_ROOT, "proxy", "dns_server.py")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        main_port = s.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        extra_port = s.getsockname()[1]
    env = {**os.environ, "DNS_LISTEN_ADDR": "127.0.0.1", "DNS_LISTEN_PORT": str(main_port),
           "DNS_EXTRA_LISTEN": f"127.0.0.1:{extra_port}", "UPSTREAM_DNS": "127.0.0.1",
           "LOG_PATH": str(tmp_path / "c.jsonl"), "DNS_IP_MAP_PATH": str(tmp_path / "m.json"),
           "POLICY_FILE": ""}
    proc = subprocess.Popen([sys.executable, script], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # readiness.buildfence.invalid is answered locally, without upstream.
        query = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                 b"\x09readiness\x0abuildfence\x07invalid\x00\x00\x01\x00\x01")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(0.5)
            for _ in range(20):
                c.sendto(query, ("127.0.0.1", extra_port))
                try:
                    reply, _ = c.recvfrom(512)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                pytest.fail("no reply on the extra listener")
        assert reply[:2] == b"\x12\x34"
    finally:
        proc.kill()
        proc.wait()


class TestInputValidation:
    def _run(self, **env):
        full = {"PATH": os.environ["PATH"], **env}
        return subprocess.run(["bash", SETUP_SH], env=full, capture_output=True, text=True)

    def test_unknown_value_fails_before_touching_the_runner(self):
        res = self._run(INPUT_CONTAINER_EGRESS="yes")
        assert res.returncode == 1 and "container-egress must be one of" in res.stderr

    @pytest.mark.parametrize("env", [
        {"INPUT_TRANSPARENT": "false"},
        {"INPUT_TLS_INTERCEPT": "false"},
    ])
    def test_needs_the_transparent_proxy(self, env):
        res = self._run(INPUT_CONTAINER_EGRESS="true", **env)
        assert res.returncode == 1 and "needs the transparent proxy" in res.stderr


class TestDockerOwnedJump:
    """Docker deletes and re-inserts FORWARD -> DOCKER-USER when it starts, so a
    jump setup added before Docker ran is Docker's by teardown time."""

    @pytest.mark.parametrize("script, binary", [("setup", "iptables"), ("setup", "ip6tables"),
                                                ("teardown", "iptables"), ("teardown", "ip6tables")])
    def test_jump_and_chain_are_left_once_docker_runs(self, script, binary):
        source = _read_text(SETUP_SH if script == "setup" else TEARDOWN_SH)
        delete = source.index(f"sudo {binary} -D FORWARD -j DOCKER-USER")
        drop = source.index(f"sudo {binary} -X DOCKER-USER")
        guard = source.rindex(f"! sudo {binary} -n -L DOCKER > /dev/null 2>&1; then", 0, delete)
        assert guard < delete < drop
        assert delete - guard < 300
