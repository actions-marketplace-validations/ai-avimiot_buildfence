"""Teardown's writes to connections.jsonl wait for the proxy's log lock.

Under disable-sudo the proxy and DNS server keep running through teardown and
append under flock, so a rewrite that ignores the lock can drop their records.
The shipped teardown.sh snippets are cut out and run as they are.
"""

import fcntl
import json
import os
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEARDOWN_SH = os.path.join(REPO_ROOT, "native-proxy", "teardown.sh")

with open(TEARDOWN_SH, encoding="utf-8") as _fh:
    _SOURCE = _fh.read()


def _snippet(start: str, end: str) -> str:
    i = _SOURCE.index(start)
    j = _SOURCE.index(end, i) + len(end)
    return _SOURCE[i:j]


IPTABLES_MERGE = _snippet('python3 -I -c "\nimport sys, json, os, fcntl',
                          '" || echo "Warning: Failed to parse iptables logs"')
ATTRIBUTION_MERGE = _snippet('python3 -I -c "\nimport sys, json, fcntl',
                             '" || echo "Warning: Failed to merge attribution events"')

PROXY_RECORD = {"protocol": "tcp", "host": "198.51.100.7", "port": 5432,
                "status": "allowed", "conn_id": "c1", "bytes_transferred": 10}
LATE_RECORD = {"protocol": "tcp", "host": "198.51.100.8", "port": 22,
               "status": "allowed", "conn_id": "c2", "bytes_transferred": 3}


def _run_while_locked(tmp_path, snippet):
    log = tmp_path / "connections.jsonl"
    log.write_text(json.dumps(PROXY_RECORD) + "\n")
    klog = tmp_path / "kernel-conn.log"
    klog.write_text(
        "Dec  1 10:00:00 runner kernel: [1.0] NFW-CONN: IN= OUT=eth0 SRC=10.1.0.4 "
        "DST=203.0.113.5 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP "
        "SPT=54321 DPT=443 WINDOW=65535 RES=0x00 SYN URGP=0 UID=1001 GID=1001\n"
    )
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"dst_ip": "198.51.100.7", "dst_port": 5432, "comm": "psql"}) + "\n")
    path = os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"]
    env = dict(os.environ, PATH=path, PROJECT_ROOT=REPO_ROOT, LOG_DIR=str(tmp_path),
               KLOG_EXCERPT=str(klog), ATTRIBUTION_EVENTS=str(events))
    with open(log, "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        proc = subprocess.Popen(["bash", "-c", snippet], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        assert proc.poll() is None, "teardown touched the log while the proxy held its lock"
        held.write(json.dumps(LATE_RECORD) + "\n")
        held.flush()
        fcntl.flock(held, fcntl.LOCK_UN)
    out, err = proc.communicate(timeout=30)
    assert "Warning" not in out, out + err
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_iptables_merge_waits_for_the_log_lock(tmp_path):
    records = _run_while_locked(tmp_path, IPTABLES_MERGE)
    assert [r["host"] for r in records] == ["198.51.100.7", "198.51.100.8", "203.0.113.5"]
    assert records[2]["method"] == "iptables-log"


def test_attribution_rewrite_keeps_a_record_written_meanwhile(tmp_path):
    records = _run_while_locked(tmp_path, ATTRIBUTION_MERGE)
    assert [r["host"] for r in records] == ["198.51.100.7", "198.51.100.8"]
    assert records[0]["attribution"]["comm"] == "psql"
