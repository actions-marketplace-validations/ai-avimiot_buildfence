"""Per-step attribution: tie each connection to the workflow step that made it."""

import json
import os

import yaml

from policy.attribution import Attribution, better
from policy.steps import (
    StepWindow,
    annotate,
    clean_name,
    locate_worker_log,
    parse_connection_ts,
    parse_worker_log,
    step_from_environ,
    summarise,
)
from scripts.attribution_helper import process_info, step_of
from scripts.generate_report import format_markdown_summary, format_summary, generate_report
from scripts.generate_sarif import generate_sarif

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Shape copied from a GitHub-hosted runner 2.338.2 Worker log.
WORKER_LOG = """\
[2026-11-30 19:46:30Z INFO Worker] Job message:
 {
  "steps": [
    {
      "contextName": "first",
      "inputs": {"lit": "[2026-11-30 19:46:31Z INFO StepsRunner] Processing step: DisplayName='forged'"}
    }
  ]
 }
[2026-11-30 19:46:30Z INFO StepsRunner] Processing step: DisplayName='First named step'
[2026-11-30 19:46:30Z INFO StepsRunner] Evaluating: success()
[2026-11-30 19:46:30Z INFO StepsRunner] Starting the step.
[2026-11-30 19:46:32Z INFO StepsRunner] Step result:
{
  "action": "run",
  "stepContextName": "first",
  "result": "succeeded"
}
[2026-11-30 19:46:32Z INFO StepsRunner] Processing step: DisplayName='Run echo "GITHUB_ACTION=$GITHUB_ACTION" | grep -E '^x' | sort'
[2026-11-30 19:46:32Z INFO StepsRunner] Starting the step.
[2026-11-30 19:46:32Z INFO StepsRunner] Step result:
  "stepContextName": "__run",
[2026-11-30 19:46:32Z INFO StepsRunner] Processing step: DisplayName='Run actions/checkout@v4'
[2026-11-30 19:46:32Z INFO StepsRunner] Starting the step.
[2026-11-30 19:46:40Z INFO StepsRunner] Step result:
  "stepContextName": "__actions_checkout",
[2026-11-30 19:46:41Z INFO StepsRunner] Processing step: DisplayName='Build'
[2026-11-30 19:46:41Z INFO StepsRunner] Starting the step.
"""

T0 = parse_connection_ts("2026-11-30T19:46:30+00:00")


def _windows():
    return parse_worker_log(WORKER_LOG.splitlines())


class TestWorkerLog:
    def test_parses_names_contexts_and_bounds(self):
        windows = _windows()
        assert [w.name for w in windows] == [
            "First named step",
            "Run echo \"GITHUB_ACTION=$GITHUB_ACTION\" | grep -E '^x' | sort",
            "Run actions/checkout@v4",
            "Build",
        ]
        assert [w.context for w in windows] == ["first", "__run", "__actions_checkout", ""]
        assert windows[0].start == T0
        assert windows[0].end == T0 + 2
        assert windows[2].end == T0 + 10
        assert windows[3].end is None

    def test_job_message_text_cannot_forge_a_step(self):
        """Step scripts are quoted inside the job message, never at column 0."""
        assert "forged" not in [w.name for w in _windows()]

    def test_unfinished_step_is_closed_by_the_next(self):
        windows = parse_worker_log([
            "[2026-11-30 10:00:00Z INFO StepsRunner] Processing step: DisplayName='a'",
            "[2026-11-30 10:00:05Z INFO StepsRunner] Processing step: DisplayName='b'",
        ])
        assert windows[0].end == windows[1].start

    def test_display_name_is_cleaned(self):
        assert clean_name("a\x1b[31mb\nc") == "a [31mb c"
        assert len(clean_name("x" * 500)) == 96

    def test_empty_input(self):
        assert parse_worker_log([]) == []


class TestEnviron:
    def test_extracts_only_github_action(self):
        raw = b"PATH=/usr/bin\x00GITHUB_TOKEN=ghs_secret\x00GITHUB_ACTION=__run_2\x00"
        assert step_from_environ(raw) == "__run_2"

    def test_ignores_lookalike_keys(self):
        raw = b"GITHUB_ACTION_PATH=/x\x00GITHUB_ACTIONS=true\x00"
        assert step_from_environ(raw) == ""

    def test_context_is_restricted_to_safe_chars(self):
        assert step_from_environ(b"GITHUB_ACTION=a|b<c>`d\x00") == "abcd"

    def test_helper_reads_environ_with_parent_fallback(self, tmp_path):
        (tmp_path / "10").mkdir()
        (tmp_path / "10" / "environ").write_bytes(b"GITHUB_ACTION=build\x00")
        assert step_of(10, str(tmp_path)) == "build"
        assert step_of(11, str(tmp_path)) == ""
        assert step_of(0, str(tmp_path)) == ""

    def test_process_info_carries_the_step(self, tmp_path):
        pid_dir = tmp_path / "5678"
        pid_dir.mkdir()
        (pid_dir / "status").write_text("Name:\tcurl\nPPid:\t7\n")
        (tmp_path / "7").mkdir()
        (tmp_path / "7" / "status").write_text("Name:\tbash\nPPid:\t1\n")
        (tmp_path / "7" / "environ").write_bytes(b"GITHUB_ACTION=deploy\x00")
        info = process_info(5678, proc_root=str(tmp_path))
        assert info.step == "deploy"
        assert info.to_dict()["step"] == "deploy"


class TestAttributionMerge:
    def test_round_trip(self):
        a = Attribution(source="audit", comm="curl", step="__run")
        assert Attribution.from_dict(a.to_dict()).step == "__run"

    def test_empty_step_is_omitted(self):
        assert "step" not in Attribution(source="proc", comm="curl").to_dict()

    def test_better_keeps_the_losers_step(self):
        winner = Attribution(source="proc", comm="curl")
        loser = Attribution(source="audit", comm="curl", step="__run")
        assert better(winner, loser).step == "__run"


class TestTimestamps:
    def test_iso(self):
        assert parse_connection_ts("2026-11-30T19:46:30.5+00:00") == T0 + 0.5
        assert parse_connection_ts("2026-11-30T19:46:30Z") == T0

    def test_syslog_uses_year_hint(self):
        assert parse_connection_ts("Nov 30 19:46:30", 2026) == T0
        assert parse_connection_ts("Nov  3 01:02:03", 2026) is not None

    def test_garbage(self):
        assert parse_connection_ts("") is None
        assert parse_connection_ts("yesterday") is None
        assert parse_connection_ts(None) is None


def _conn(ts_offset, **extra):
    ts = f"2026-11-30T19:46:{30 + ts_offset:02d}.500000+00:00" if ts_offset < 30 else ""
    return {"timestamp": ts, "protocol": "https", "host": "h.example", "port": 443,
            "status": "allowed", **extra}


class TestAnnotate:
    def test_timeline_inside_one_window(self):
        conns = [_conn(5)]
        stats = annotate(conns, _windows())
        assert conns[0]["step"] == "Run actions/checkout@v4"
        assert conns[0]["step_id"] == "__actions_checkout"
        assert conns[0]["step_source"] == "timeline"
        assert stats["timeline"] == 1

    def test_boundary_second_is_ambiguous_not_guessed(self):
        conns = [_conn(2)]
        stats = annotate(conns, _windows())
        assert conns[0]["step"] is None
        assert len(conns[0]["step_candidates"]) == 3
        assert stats["ambiguous"] == 1

    def test_open_last_step_takes_late_traffic(self):
        conns = [{"timestamp": "2026-11-30T20:00:00+00:00", "host": "x", "port": 1}]
        annotate(conns, _windows())
        assert conns[0]["step"] == "Build"

    def test_env_wins_and_maps_to_display_name(self):
        conns = [_conn(2, attribution={"source": "proc", "step": "first"})]
        annotate(conns, _windows())
        assert conns[0]["step"] == "First named step"
        assert conns[0]["step_source"] == "env"
        assert "step_candidates" not in conns[0]

    def test_background_process_records_both(self):
        conns = [_conn(5, attribution={"source": "proc", "step": "first"})]
        annotate(conns, _windows())
        assert conns[0]["step"] == "First named step"
        assert conns[0]["step_active"] == "Run actions/checkout@v4"

    def test_unknown_env_context_falls_back_to_running_step(self):
        conns = [_conn(5, attribution={"source": "proc", "step": "__composite_inner"})]
        annotate(conns, _windows())
        assert conns[0]["step"] == "Run actions/checkout@v4"
        assert conns[0]["step_id"] == "__composite_inner"

    def test_env_without_worker_log_uses_the_context(self):
        conns = [_conn(5, attribution={"source": "proc", "step": "__run_3"})]
        annotate(conns, [])
        assert conns[0]["step"] == "__run_3"

    def test_unknown_env_context_on_a_boundary_is_not_guessed(self):
        conns = [_conn(2, attribution={"source": "audit", "step": "__self"})]
        annotate(conns, _windows())
        assert conns[0]["step"] is None
        assert conns[0]["step_id"] == "__self"
        assert len(conns[0]["step_candidates"]) == 3

    def test_no_signal_degrades_to_null(self):
        conns = [{"host": "x", "port": 1}, {"timestamp": "Jan  1 00:00:00", "host": "y", "port": 2}]
        stats = annotate(conns, _windows())
        assert all(c["step"] is None and c["step_source"] is None for c in conns)
        assert stats["none"] == 2

    def test_post_step_does_not_steal_the_context(self):
        windows = [StepWindow("Run actions/checkout@v4", T0, T0 + 1, "__actions_checkout"),
                   StepWindow("Post Run actions/checkout@v4", T0 + 9, T0 + 10, "__actions_checkout")]
        conns = [_conn(20, attribution={"step": "__actions_checkout"})]
        annotate(conns, windows)
        assert conns[0]["step"] == "Run actions/checkout@v4"


class TestSummarise:
    def test_groups_and_counts(self):
        conns = [
            {"step": "Build", "step_source": "timeline", "host": "a", "port": 443, "status": "allowed"},
            {"step": "Build", "step_source": "env", "host": "a", "port": 443, "status": "blocked"},
            {"step": "Build", "protocol": "dns", "host": "a", "port": 53},
            {"step": None, "step_candidates": ["x", "y"], "host": "b", "port": 443},
            {"step": None, "host": "c", "port": 443},
        ]
        out = summarise(conns)
        assert out["ambiguous"] == 1 and out["unattributed"] == 1
        row = out["steps"][0]
        assert row["connections"] == 2 and row["dns_queries"] == 1
        assert row["blocked"] == 1 and row["destinations"] == ["a:443"]
        assert row["sources"] == ["timeline", "env"]


class TestLocate:
    def test_follows_the_ancestor_worker(self, tmp_path):
        runner = tmp_path / "runner" / "2.338.2"
        (runner / "bin").mkdir(parents=True)
        (runner / "bin" / "Runner.Worker").write_text("")
        (runner / "_diag").mkdir()
        log = runner / "_diag" / "Worker_20261130-194629-utc.log"
        log.write_text("x")
        old = runner / "_diag" / "Worker_20261129-000000-utc.log"
        old.write_text("x")
        os.utime(old, (1, 1))
        proc = tmp_path / "proc"
        for pid, ppid, exe in ((300, 200, "/usr/bin/python3"),
                               (200, 100, str(runner / "bin" / "Runner.Worker")),
                               (100, 1, "/sbin/init")):
            (proc / str(pid)).mkdir(parents=True)
            (proc / str(pid) / "status").write_text(f"Name:\tx\nPPid:\t{ppid}\n")
            (proc / str(pid) / "exe").symlink_to(exe)
        found = locate_worker_log(str(proc), fallback_globs=(), start_pid=300)
        assert found == str(log)

    def test_fallback_globs(self, tmp_path):
        diag = tmp_path / "cached" / "2.1" / "_diag"
        diag.mkdir(parents=True)
        (diag / "Worker_1.log").write_text("")
        found = locate_worker_log(str(tmp_path / "noproc"),
                                  fallback_globs=(str(tmp_path / "cached" / "*" / "_diag"),),
                                  start_pid=300)
        assert found == str(diag / "Worker_1.log")

    def test_nothing_found(self, tmp_path):
        assert locate_worker_log(str(tmp_path), fallback_globs=(), start_pid=300) == ""


class TestReport:
    def _run(self, tmp_path, step_attribution=True, worker_log=None):
        log = tmp_path / "connections.jsonl"
        entries = [
            _conn(5, status="blocked", host="evil.example"),
            _conn(5, attribution={"source": "proc", "comm": "curl", "step": "first"}),
            {**_conn(12), "protocol": "dns", "host": "evil.example", "port": 53,
             "status": "blocked"},
        ]
        log.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
        wl = tmp_path / "Worker_1.log"
        wl.write_text(WORKER_LOG)
        out = tmp_path / "out"
        report = generate_report(str(log), str(out), mode="enforce",
                                 step_attribution=step_attribution,
                                 worker_log=str(wl) if worker_log is None else worker_log)
        return report, out

    def test_report_tags_connections_and_groups_by_step(self, tmp_path):
        report, out = self._run(tmp_path)
        saved = json.loads((out / "report.json").read_text())
        steps = [c["step"] for c in saved["connections"]]
        assert steps == ["Run actions/checkout@v4", "First named step", "Build"]
        names = [r["step"] for r in saved["steps"]["steps"]]
        assert names == steps
        assert saved["steps"]["worker_log"] is True
        md = (out / "summary.md").read_text()
        assert "Connections by step" in md
        assert "| Step |" in md
        assert "Connections by step" in (out / "summary.txt").read_text()

    def test_sarif_names_the_step_without_changing_fingerprints(self, tmp_path):
        _, out = self._run(tmp_path)
        sarif = json.loads((out / "buildfence.sarif").read_text())
        results = sarif["runs"][0]["results"]
        https = next(r for r in results if "[https]" in r["message"]["text"])
        assert "workflow step: Run actions/checkout@v4" in https["message"]["text"]
        assert https["locations"][0]["logicalLocations"] == [
            {"name": "Run actions/checkout@v4", "kind": "workflow-step"}]
        assert https["partialFingerprints"]["primaryLocationLineHash"] == \
            "nfw-blocked-evil.example-443"
        dns = next(r for r in results if "[dns]" in r["message"]["text"])
        assert "workflow step: Build" in dns["message"]["text"]

    def test_off_leaves_the_report_unchanged(self, tmp_path):
        report, out = self._run(tmp_path, step_attribution=False)
        assert "steps" not in report
        assert all("step" not in c for c in report["connections"])
        sarif = json.loads((out / "buildfence.sarif").read_text())
        for r in sarif["runs"][0]["results"]:
            assert "logicalLocations" not in r["locations"][0]

    def test_missing_worker_log_degrades(self, tmp_path):
        report, out = self._run(tmp_path, worker_log=str(tmp_path / "nope.log"))
        assert report["steps"]["worker_log"] is False
        by_host = {c["host"]: c["step"] for c in report["connections"]}
        assert by_host["evil.example"] is None
        assert by_host["h.example"] == "first"
        assert "Worker log not found" in format_summary(report)

    def test_markdown_escapes_step_names(self):
        report = {
            "generated_at": "x", "total_connections": 1, "allowed_connections": 1,
            "blocked_connections": 0, "connections": [],
            "steps": {"steps": [{"step": "a|b <img> [x](y)", "step_id": "", "connections": 1,
                                 "dns_queries": 0, "destinations": ["h:1"], "blocked": 0,
                                 "with_findings": 0, "sources": ["timeline"]}],
                      "ambiguous": 0, "unattributed": 0, "worker_log": True},
        }
        md = format_markdown_summary(report)
        assert "<img>" not in md and "](y)" not in md and "a\\|b" in md

    def test_sarif_without_steps_is_unchanged(self):
        report = {"access_summary": {"destinations": [
            {"host": "h", "port": 1, "protocol": "https", "statuses": {"blocked": 1}}]}}
        loc = generate_sarif(report)["runs"][0]["results"][0]["locations"][0]
        assert "logicalLocations" not in loc


class TestWiring:
    ACTIONS = ("action.yml", "native-proxy/action/action.yml",
               "native-proxy/action-setup/action.yml")

    def _read(self, rel):
        with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fh:
            return fh.read()

    def test_input_declared_everywhere_with_same_default(self):
        for rel in self.ACTIONS:
            inp = yaml.safe_load(self._read(rel))["inputs"]["step-attribution"]
            assert inp["default"] == "true"

    def test_forwarded_to_setup(self):
        assert 'process.env["INPUT_STEP-ATTRIBUTION"]' in self._read(
            "native-proxy/action/src/main.js")
        assert "INPUT_STEP_ATTRIBUTION" in self._read(
            "native-proxy/action/dist/setup/index.js")
        assert "INPUT_STEP_ATTRIBUTION: ${{ inputs.step-attribution }}" in self._read(
            "native-proxy/action-setup/action.yml")

    def test_setup_exports_and_teardown_passes_flag(self):
        assert "NFW_STEP_ATTRIBUTION=${STEP_ATTRIBUTION}" in self._read("native-proxy/setup.sh")
        teardown = self._read("native-proxy/teardown.sh")
        assert "--step-attribution" in teardown


class TestTamperedLog:
    def test_non_dict_attribution_and_non_string_step(self, tmp_path):
        log = tmp_path / "c.jsonl"
        entries = [
            {**_conn(5), "attribution": ["x"], "status": "blocked"},
            {**_conn(5), "step": {"a": 1}, "status": "blocked"},
        ]
        log.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
        for flag in (True, False):
            out = tmp_path / f"out-{flag}"
            report = generate_report(str(log), str(out), step_attribution=flag,
                                     worker_log=str(tmp_path / "none"))
            assert (out / "buildfence.sarif").exists()
            assert format_summary(report)


class TestNearestAuditEvent:
    def test_timestamped_row_takes_the_nearest_connect(self):
        from policy.attribution import apply_events
        events = [
            {"ts": T0 + 1, "dst_ip": "127.0.0.53", "dst_port": 53, "comm": "npm", "step": "traffic"},
            {"ts": T0 + 30, "dst_ip": "127.0.0.53", "dst_port": 53, "comm": "nslookup",
             "step": "teardown"},
        ]
        conns = [
            {"timestamp": "2026-11-30T19:46:31.2+00:00", "host": "127.0.0.53", "port": 53},
            {"timestamp": "", "host": "127.0.0.53", "port": 53},
        ]
        assert apply_events(conns, events) == 2
        assert conns[0]["attribution"]["step"] == "traffic"
        assert conns[1]["attribution"]["step"] == "teardown"
        assert "ts" not in conns[0]["attribution"]
