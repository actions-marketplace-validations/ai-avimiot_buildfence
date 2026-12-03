"""Tests for the baseline / new-destination diff."""

import json
import os
import subprocess
import sys
import textwrap

import yaml

from policy.parser import parse_policy_file, parse_policy_string
from scripts.baseline_diff import (
    UPDATED_BASELINE_NAME,
    diff,
    observed_destinations,
    run,
    updated_baseline_yaml,
)
from scripts.generate_report import generate_report
from scripts.generate_sarif import RULE_INDEX, generate_sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BASELINE = textwrap.dedent("""\
    version: "1"
    mode: monitor
    rules:
      - name: "github"
        allow:
          domains: ["*.github.com", "github.com"]
          ports: [443]
          protocols: [https]
      - name: "npm"
        allow:
          domains: ["registry.npmjs.org"]
          ports: [443]
          protocols: [https]
""")


def _rules(text=BASELINE):
    return parse_policy_string(text)[1]


def _report(dests=(), dns=()):
    return {
        "access_summary": {"destinations": list(dests), "tls_cert_warnings": []},
        "dns_summary": {"queries": list(dns)},
    }


def _dest(host, port=443, proto="https", count=1, status="allowed"):
    return {"host": host, "port": port, "protocol": proto, "count": count,
            "statuses": {status: count}}


def _dns(host, ips=(), status="allowed"):
    return {"host": host, "count": 1, "status": status, "resolved_ips": list(ips)}


class TestDiff:
    def test_known_destinations_are_not_new(self):
        report = _report([_dest("api.github.com"), _dest("registry.npmjs.org")])
        assert diff(report, _rules()) == []

    def test_unknown_host_is_new(self):
        report = _report([_dest("api.github.com"), _dest("evil.example")])
        new = diff(report, _rules())
        assert [d["host"] for d in new] == ["evil.example"]

    def test_known_host_on_new_port_is_new(self):
        new = diff(_report([_dest("registry.npmjs.org", port=8443)]), _rules())
        assert [(d["host"], d["port"]) for d in new] == [("registry.npmjs.org", 8443)]

    def test_known_host_on_new_protocol_is_new(self):
        new = diff(_report([_dest("registry.npmjs.org", port=443, proto="udp")]), _rules())
        assert [d["protocol"] for d in new] == ["udp"]

    def test_wildcard_and_case_insensitive(self):
        assert diff(_report([_dest("CODELOAD.GitHub.com")]), _rules()) == []

    def test_methods_and_paths_do_not_make_a_destination_new(self):
        text = textwrap.dedent("""\
            version: "2"
            mode: monitor
            rules:
              - name: "pypi"
                allow:
                  domains: ["pypi.org"]
                  ports: [443]
                  protocols: [https]
                  paths: ["/simple/*"]
                  methods: [GET]
        """)
        assert diff(_report([_dest("pypi.org")]), _rules(text)) == []

    def test_dns_only_lookup_of_unknown_name_is_new(self):
        new = diff(_report(dns=[_dns("x1y2.exfil.example")]), _rules())
        assert [(d["host"], d["protocol"]) for d in new] == [("x1y2.exfil.example", "dns")]

    def test_dns_lookup_of_known_name_is_not_new(self):
        assert diff(_report(dns=[_dns("api.github.com"),
                                 _dns("_https._tcp.api.github.com")]), _rules()) == []

    def test_ip_destination_known_through_dns_answer(self):
        report = _report([_dest("140.82.112.6", port=443)],
                         dns=[_dns("api.github.com", ["140.82.112.6"])])
        assert diff(report, _rules()) == []

    def test_ip_destination_with_no_known_name_is_new(self):
        report = _report([_dest("203.0.113.7", port=443)],
                         dns=[_dns("evil.example", ["203.0.113.7"])])
        new = diff(report, _rules())
        hosts = {d["host"]: d for d in new}
        assert "203.0.113.7" in hosts
        assert hosts["203.0.113.7"]["resolved_from"] == ["evil.example"]

    def test_ip_known_name_must_still_match_port(self):
        report = _report([_dest("140.82.112.6", port=22, proto="tcp")],
                         dns=[_dns("api.github.com", ["140.82.112.6"])])
        assert len(diff(report, _rules())) == 1

    def test_conntrack_tcp_flow_known_through_https_rule(self):
        report = _report([_dest("140.82.112.6", port=443, proto="tcp")],
                         dns=[_dns("api.github.com", ["140.82.112.6"])])
        assert diff(report, _rules()) == []

    def test_conntrack_udp_flow_not_covered_by_https_rule(self):
        report = _report([_dest("140.82.112.6", port=443, proto="udp")],
                         dns=[_dns("api.github.com", ["140.82.112.6"])])
        assert len(diff(report, _rules())) == 1

    def test_connections_skip_proxy_upstream_and_dns(self):
        report = {
            "connections": [
                {"protocol": "https", "host": "api.github.com", "port": 443, "status": "allowed"},
                {"protocol": "https", "host": "api.github.com", "port": 443, "status": "data"},
                {"protocol": "tcp", "host": "140.82.114.6", "port": 443, "status": "logged",
                 "proxy_upstream": True},
                {"protocol": "tcp", "host": "198.51.100.1", "port": 22, "status": "logged"},
                {"protocol": "dns", "host": "api.github.com", "port": 53, "status": "allowed"},
            ],
            "dns_summary": {"queries": [_dns("api.github.com")]},
        }
        obs = {(d["host"], d["port"], d["protocol"]): d for d in observed_destinations(report)}
        assert set(obs) == {("api.github.com", 443, "https"), ("198.51.100.1", 22, "tcp"),
                            ("api.github.com", 53, "dns")}
        assert obs[("api.github.com", 443, "https")]["count"] == 2
        assert [d["host"] for d in diff(report, _rules())] == ["198.51.100.1"]

    def test_observed_merges_duplicates_and_skips_unknown(self):
        report = _report([_dest("a.example"), _dest("A.example", count=2),
                          _dest("unknown"), _dest("", port=1)])
        obs = observed_destinations(report)
        assert [(d["host"], d["count"]) for d in obs] == [("a.example", 3)]


class TestUpdatedBaseline:
    def test_no_new_keeps_file_byte_for_byte(self):
        assert updated_baseline_yaml(BASELINE, []) == BASELINE

    def test_new_rules_appended_and_result_parses(self, tmp_path):
        report = _report([_dest("evil.example"), _dest("registry.npmjs.org", port=80, proto="http")],
                         dns=[_dns("only-dns.example")])
        new = diff(report, _rules())
        text = updated_baseline_yaml(BASELINE, new)
        path = tmp_path / "b.yml"
        path.write_text(text)
        _mode, rules = parse_policy_file(str(path))
        assert len(rules) == 2 + 3
        # Accepting the update closes the diff.
        assert diff(report, rules) == []

    def test_ip_destination_is_accepted_by_its_name(self):
        report = _report([_dest("203.0.113.7")], dns=[_dns("svc.example", ["203.0.113.7"])])
        new = [d for d in diff(report, _rules()) if d["protocol"] == "https"]
        data = yaml.safe_load(updated_baseline_yaml(BASELINE, new))
        assert data["rules"][-1]["allow"]["domains"] == ["svc.example"]

    def test_hostile_host_is_reported_but_never_written(self):
        host = 'evil.example"]\n  - name: x'
        new = diff(_report([_dest(host)]), _rules())
        assert len(new) == 1
        data = yaml.safe_load(updated_baseline_yaml(BASELINE, new))
        assert len(data["rules"]) == 2

    def test_rule_name_collision_is_suffixed(self):
        text = BASELINE + (
            '  - name: "evil.example (https/443)"\n'
            "    allow:\n"
            '      domains: ["other.example"]\n'
            "      ports: [443]\n"
            "      protocols: [https]\n"
        )
        new = diff(_report([_dest("evil.example")]), _rules(text))
        out = updated_baseline_yaml(text, new)
        names = [r.name for r in parse_policy_string(out)[1]]
        assert "evil.example (https/443) #2" in names

    def test_missing_baseline_seeds_everything_observed(self):
        report = _report([_dest("a.example"), _dest("203.0.113.9", proto="tcp")],
                         dns=[_dns("svc.example", ["203.0.113.9"])])
        out = updated_baseline_yaml(None, diff(report, []))
        rules = parse_policy_string(out)[1]
        assert diff(report, rules) == []
        # The IP is seeded by the name it was resolved from, so a rotated IP
        # behind the same name stays known next run.
        rotated = _report([_dest("203.0.113.10", proto="tcp")],
                          dns=[_dns("svc.example", ["203.0.113.10"])])
        assert diff(rotated, rules) == []


class TestRun:
    def test_unreadable_baseline_is_an_error_not_empty(self, tmp_path):
        bad = tmp_path / "bad.yml"
        bad.write_text("version: 1\nrules: [")
        section, updated = run(_report([_dest("a.example")]), str(bad), "bad.yml", True)
        assert section["status"] == "error"
        assert updated == ""

    def test_nonexistent_baseline_is_an_error(self, tmp_path):
        section, _ = run(_report(), str(tmp_path / "nope.yml"), "nope.yml", False)
        assert section["status"] == "error"

    def test_no_baseline_is_missing(self):
        section, updated = run(_report([_dest("a.example")]), None, "", True)
        assert section["status"] == "missing"
        assert section["new_count"] == 0
        assert any("a.example" in r.domains for r in parse_policy_string(updated)[1])


class TestSarif:
    def test_new_destination_rule_and_result(self):
        report = _report()
        report["baseline"] = {"fail_on_new": False, "new_destinations": [
            {"host": "evil.example", "port": 443, "protocol": "https", "count": 2}]}
        sarif = generate_sarif(report, baseline_file=".github/buildfence/baseline.yml")
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert rules[RULE_INDEX["NFW-003"]]["id"] == "NFW-003"
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        r = results[0]
        assert r["ruleId"] == "NFW-003"
        assert r["level"] == "warning"
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == \
            ".github/buildfence/baseline.yml"

    def test_fail_on_new_raises_level(self):
        report = _report()
        report["baseline"] = {"fail_on_new": True, "new_destinations": [
            {"host": "evil.example", "port": 443, "protocol": "https", "count": 1}]}
        assert generate_sarif(report)["runs"][0]["results"][0]["level"] == "error"

    def test_no_baseline_no_results(self):
        assert generate_sarif(_report())["runs"][0]["results"] == []


def _write_log(path, entries):
    with open(path, "w") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


class TestEndToEnd:
    LOG = [
        {"timestamp": "t1", "protocol": "https", "host": "api.github.com", "port": 443,
         "path": "/", "method": "GET", "status": "allowed", "bytes_transferred": 1},
        {"timestamp": "t2", "protocol": "https", "host": "new.example.invalid", "port": 443,
         "path": "/", "method": "POST", "status": "allowed", "bytes_transferred": 1},
    ]

    def test_report_summary_sarif_and_updated_baseline(self, tmp_path):
        log = tmp_path / "c.jsonl"
        _write_log(log, self.LOG)
        base = tmp_path / "baseline.yml"
        base.write_text(BASELINE)
        out = tmp_path / "out"
        report = generate_report(str(log), str(out), baseline_enabled=True,
                                 baseline_path=str(base),
                                 baseline_label=".github/buildfence/baseline.yml",
                                 fail_on_new=True)
        assert report["baseline"]["new_count"] == 1
        saved = json.loads((out / "report.json").read_text())
        assert saved["baseline"]["new_destinations"][0]["host"] == "new.example.invalid"
        assert "New destinations vs baseline" in (out / "summary.md").read_text()
        assert "new.example.invalid" in (out / "summary.txt").read_text()
        sarif = json.loads((out / "buildfence.sarif").read_text())
        assert any(r["ruleId"] == "NFW-003" for r in sarif["runs"][0]["results"])
        _m, rules = parse_policy_file(str(out / UPDATED_BASELINE_NAME))
        assert any("new.example.invalid" in r.domains for r in rules)

    def test_without_baseline_flag_nothing_changes(self, tmp_path):
        log = tmp_path / "c.jsonl"
        _write_log(log, self.LOG)
        report = generate_report(str(log), str(tmp_path / "out"))
        assert "baseline" not in report
        assert not (tmp_path / "out" / UPDATED_BASELINE_NAME).exists()

    def test_cli_annotations_are_sanitised(self, tmp_path):
        log = tmp_path / "c.jsonl"
        entries = self.LOG + [
            {"timestamp": "t3", "protocol": "https", "host": "x\n::error::pwned", "port": 443,
             "status": "allowed", "bytes_transferred": 0},
        ]
        _write_log(log, entries)
        base = tmp_path / "baseline.yml"
        base.write_text(BASELINE)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts", "generate_report.py"),
             "--input", str(log), "--output", str(tmp_path / "out"),
             "--baseline", str(base), "--fail-on-new"],
            capture_output=True, text=True, check=True,
        )
        lines = proc.stdout.splitlines()
        assert any(line.startswith("::error title=BuildFence new destination::new.example.invalid:443")
                   for line in lines)
        ours = [line for line in lines if "BuildFence new destination" in line]
        assert any("<non-printable host>" in line for line in ours)
        assert not any("pwned" in line for line in ours)


def test_generated_policy_with_one_host_on_two_ports_parses():
    from scripts.generate_report import generate_complete_policy_yaml
    report = _report([_dest("168.63.129.16", port=53, proto="udp"),
                      _dest("168.63.129.16", port=80, proto="tcp")])
    rules = parse_policy_string(generate_complete_policy_yaml(report))[1]
    assert len(rules) == 2
