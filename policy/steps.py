"""Which workflow step made a connection.

Two local signals, never a network lookup:

``env``
    ``GITHUB_ACTION`` read from ``/proc/<pid>/environ`` of the process the
    attribution helper identified (``attribution: process`` only). The runner
    sets it per step to the step's context name — its ``id:``, or a generated
    ``__run_2`` / ``__actions_checkout``. It follows the process, so a daemon
    started in step 2 that phones home during step 5 is charged to step 2.

``timeline``
    The runner's own ``_diag/Worker_*.log`` records when each step started and
    finished, with its display name and context name. Every connection carries
    a timestamp, so one that falls inside exactly one step's window belongs to
    it. The log has one-second resolution: a connection in the second where one
    step ended and the next began is reported as ambiguous rather than guessed.

Neither is tamper-proof. Both are written by, or inherited from, code running
as the runner user, so a step can set ``GITHUB_ACTION`` on a child or append
to the Worker log. This is forensic labelling for a report, which is why no
policy decision is made on it.

Everything except :func:`locate_worker_log` is pure so it is testable off-runner.
"""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_STEP_LENGTH = 96

# Display names are author-chosen text and end up in Markdown and SARIF.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_CONTEXT_SAFE = re.compile(r"[^A-Za-z0-9_.-]")

_PROCESSING = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})Z INFO StepsRunner\] "
    r"Processing step: DisplayName='(?P<name>.*)'\s*$"
)
_RESULT = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})Z INFO StepsRunner\] Step result:"
)
_CONTEXT = re.compile(r'^\s*"stepContextName":\s*"(?P<ctx>[^"]*)"')

_SYSLOG_TS = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$")


@dataclass
class StepWindow:
    name: str
    start: float
    end: float | None = None   # None: still running when the log was read
    context: str = ""


def clean_name(value: str) -> str:
    cleaned = _CONTROL.sub(" ", value or "").strip()
    return cleaned[:MAX_STEP_LENGTH]


def clean_context(value: str) -> str:
    return _CONTEXT_SAFE.sub("", value or "")[:MAX_STEP_LENGTH]


def step_from_environ(raw: bytes) -> str:
    """The ``GITHUB_ACTION`` value from raw ``/proc/<pid>/environ`` bytes.

    The rest of the environment holds the job's secrets and is never kept.
    """
    if not raw:
        return ""
    for item in raw.split(b"\x00"):
        if item.startswith(b"GITHUB_ACTION="):
            return clean_context(item[len(b"GITHUB_ACTION="):].decode("utf-8", "ignore"))
    return ""


def _parse_worker_ts(text: str) -> float:
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(
        tzinfo=timezone.utc).timestamp()


def parse_worker_log(lines) -> list[StepWindow]:
    """Step windows from an iterable of Worker log lines."""
    windows: list[StepWindow] = []
    current: StepWindow | None = None
    for line in lines:
        if "StepsRunner]" in line:
            m = _PROCESSING.match(line)
            if m:
                ts = _parse_worker_ts(m.group("ts"))
                if current is not None and current.end is None:
                    current.end = ts
                current = StepWindow(name=clean_name(m.group("name")), start=ts)
                windows.append(current)
                continue
            m = _RESULT.match(line)
            if m and current is not None and current.end is None:
                current.end = _parse_worker_ts(m.group("ts"))
            continue
        if current is not None and not current.context and '"stepContextName"' in line:
            m = _CONTEXT.match(line)
            if m:
                current.context = clean_context(m.group("ctx"))
    return windows


def parse_connection_ts(value: str, year: int | None = None) -> float | None:
    """Epoch seconds for a connection-log timestamp, or None.

    Proxy and DNS entries are ISO 8601; conntrack entries merged from syslog are
    ``Nov 30 19:48:13`` with no year, which runner syslog writes in UTC.
    """
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    if _SYSLOG_TS.match(value):
        try:
            y = year or datetime.now(timezone.utc).year
            dt = datetime.strptime(f"{y} {' '.join(value.split())}", "%Y %b %d %H:%M:%S")
            return dt.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None
    return None


def steps_at(windows: list[StepWindow], ts: float) -> list[StepWindow]:
    """Every window whose (second-granular) span contains *ts*."""
    second = int(ts)
    found = []
    for w in windows:
        end = w.end if w.end is not None else float("inf")
        if w.start <= second <= end:
            found.append(w)
    return found


def annotate(connections: list[dict], windows: list[StepWindow]) -> dict:
    """Set ``step`` / ``step_id`` / ``step_source`` on every connection.

    The process environment wins over the timeline: it is exact about which
    step launched the process, where the timeline can only say which step was
    running. When the two disagree the running step is kept as ``step_active``,
    the shape of a background process outliving the step that started it.
    """
    by_context: dict[str, str] = {}
    for w in windows:
        # A post step reuses its main step's context name; keep the main one.
        if w.context:
            by_context.setdefault(w.context, w.name)
    year = None
    if windows:
        year = datetime.fromtimestamp(windows[0].start, timezone.utc).year
    stats = {"env": 0, "timeline": 0, "ambiguous": 0, "none": 0}

    for conn in connections:
        ts = parse_connection_ts(conn.get("timestamp", ""), year)
        active = steps_at(windows, ts) if ts is not None else []
        attribution = conn.get("attribution")
        if not isinstance(attribution, dict):
            attribution = {}
        env_id = clean_context(str(attribution.get("step", "")))

        conn["step"] = None
        conn["step_source"] = None
        if env_id:
            conn["step_id"] = env_id
            conn["step_source"] = "env"
            if env_id in by_context:
                conn["step"] = by_context[env_id]
            elif len(active) == 1:
                # Composite actions run inner steps under their own context
                # names (e.g. __self), and the running step has not logged its
                # context yet; neither is in by_context.
                conn["step"] = active[0].name
            elif active:
                conn["step_candidates"] = [w.name for w in active]
            elif not windows:
                conn["step"] = env_id
            if len(active) == 1 and active[0].name != conn["step"]:
                conn["step_active"] = active[0].name
            stats["env"] += 1
        elif len(active) == 1:
            conn["step"] = active[0].name
            if active[0].context:
                conn["step_id"] = active[0].context
            conn["step_source"] = "timeline"
            stats["timeline"] += 1
        elif len(active) > 1:
            conn["step_source"] = "timeline"
            conn["step_candidates"] = [w.name for w in active]
            stats["ambiguous"] += 1
        else:
            stats["none"] += 1
    return stats


def summarise(connections: list[dict]) -> dict:
    """Per-step rows for the report, in the order steps first made traffic."""
    rows: dict[str, dict] = {}
    unattributed = 0
    ambiguous = 0
    for conn in connections:
        step = conn.get("step")
        if not step or not isinstance(step, str):
            if conn.get("step_candidates"):
                ambiguous += 1
            else:
                unattributed += 1
            continue
        row = rows.setdefault(step, {
            "step": step, "step_id": conn.get("step_id") or "",
            "connections": 0, "dns_queries": 0, "destinations": [],
            "blocked": 0, "with_findings": 0, "sources": [],
        })
        if conn.get("protocol") == "dns":
            row["dns_queries"] += 1
        else:
            row["connections"] += 1
            dest = f"{conn.get('host', 'unknown')}:{conn.get('port', 0)}"
            if dest not in row["destinations"]:
                row["destinations"].append(dest)
        if conn.get("status") in ("blocked", "would_block"):
            row["blocked"] += 1
        if conn.get("exfil_findings"):
            row["with_findings"] += 1
        source = conn.get("step_source")
        if source and source not in row["sources"]:
            row["sources"].append(source)
    return {
        "steps": list(rows.values()),
        "ambiguous": ambiguous,
        "unattributed": unattributed,
    }


def _ancestor_worker_roots(proc_root: str = "/proc", start_pid: int = 0) -> list[str]:
    """Runner roots of any ``Runner.Worker`` in this process's ancestry.

    Walking our own ancestors, rather than every Worker on the host, picks the
    right runner when several share one machine.
    """
    roots = []
    pid = start_pid or os.getpid()
    for _ in range(64):
        if pid <= 1:
            break
        try:
            exe = os.readlink(os.path.join(proc_root, str(pid), "exe"))
        except OSError:
            exe = ""
        if os.path.basename(exe) == "Runner.Worker":
            roots.append(os.path.dirname(os.path.dirname(exe)))
        try:
            with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8") as fh:
                ppid = next((int(line.split()[1]) for line in fh if line.startswith("PPid:")), 0)
        except (OSError, ValueError, IndexError):
            break
        pid = ppid
    return roots


_FALLBACK_DIAG_GLOBS = (
    "/home/runner/actions-runner/cached/*/_diag",
    "/home/runner/actions-runner/_diag",
    "/home/runner/runners/*/_diag",
)


def locate_worker_log(proc_root: str = "/proc",
                      fallback_globs: tuple[str, ...] = _FALLBACK_DIAG_GLOBS,
                      start_pid: int = 0) -> str:
    """Path of the current job's Worker log, or "" when none can be found."""
    dirs = [os.path.join(r, "_diag")
            for r in _ancestor_worker_roots(proc_root, start_pid)]
    if not dirs:
        for pattern in fallback_globs:
            dirs.extend(glob.glob(pattern))
    candidates = []
    for d in dirs:
        candidates.extend(glob.glob(os.path.join(d, "Worker_*.log")))
    best, best_mtime = "", -1.0
    for path in candidates:
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if mtime > best_mtime:
            best, best_mtime = path, mtime
    return best


def load_windows(path: str) -> list[StepWindow]:
    if not path:
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return parse_worker_log(fh)
    except OSError:
        return []
