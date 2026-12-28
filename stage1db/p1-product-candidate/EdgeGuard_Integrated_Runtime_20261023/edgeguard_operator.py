#!/usr/bin/env python3
"""Minimal EdgeGuard operator entrypoint for the pinned bounded integrated runtime.

Run/inspect/view exec the integrity-checked integrated program.
status/stop inspect /proc and the existing session report. stop sends
SIGINT only to the proven owning integrated supervisor (never broad process kill).
Not an unattended daemon or crash-recovery manager.
"""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

NAME = "EdgeGuard_Integrated_Runtime_20261023"
REL = Path("stage1db/p1-product-candidate") / NAME
ORIGINAL_SHA256 = "563be3a0c7c1ef279de365f0aaaf249ff791cae0435ad23e25bb1366bf9a413c"
STOP_CONFIRM = "STOP_OWNED_EDGEGUARD_INTEGRATED_RUNTIME"
ACTIVE = {"STARTING", "RUNNING", "STOPPING"}
FINISHED = "PASS_INTEGRATED_BOUNDED_STOP"
MAX_REPORT = 16384


class Blocked(RuntimeError):
    pass


def ensure(condition: bool, error: str):
    if not condition:
        raise Blocked(error)


def verified_paths():
    root = Path.home() / "projects/edgeguard"
    base = root / REL
    program = base / "edgeguard_integrated.py"
    ensure(base.is_dir() and not base.is_symlink(), "EXPECTED_INTEGRATED_DIRECTORY_MISSING")
    ensure(program.is_file() and not program.is_symlink(), "ORIGINAL_INTEGRATED_SCRIPT_MISSING")
    digest = hashlib.sha256(program.read_bytes()).hexdigest()
    ensure(digest == ORIGINAL_SHA256, "ORIGINAL_RUNTIME_SHA256_MISMATCH_REFUSE_TO_OPERATE")
    normal = root / "stage1db/p1-product-candidate/EdgeGuard_Normal_Runtime_20261023/edgeguard_normal_runtime.py"
    ensure(normal.is_file() and not normal.is_symlink(), "ORIGINAL_NORMAL_RUNTIME_MISSING")
    return root, base, program, normal


def latest_session(base: Path):
    parent = base / "sessions"
    ensure(parent.is_dir() and not parent.is_symlink(), "INTEGRATED_SESSIONS_MISSING")
    sessions = sorted((p for p in parent.glob("integrated_*") if p.is_dir() and not p.is_symlink()
                      and (p / "session.json").is_file() and not (p / "session.json").is_symlink()),
                     key=lambda p: p.name)
    ensure(bool(sessions), "NO_INTEGRATED_REPORT_AVAILABLE")
    session = sessions[-1]
    raw = session / "session.json"
    ensure(raw.stat().st_size <= MAX_REPORT, "SESSION_REPORT_TOO_LARGE")
    doc = json.loads(raw.read_text("utf-8"))
    ensure(type(doc) is dict and doc.get("schema") == "edgeguard.integrated_session.v1", "SESSION_SCHEMA_CHANGED")
    return session, doc


def process_info(pid: int):
    """Read Linux proc owner, parent and start tick; return None if disappeared."""
    if type(pid) is not int or pid < 2:
        return None
    try:
        proc = Path(f"/proc/{pid}")
        txt = (proc / "stat").read_text()
        tail = txt.rsplit(") ", 1)[1].split()
        # after 'comm': state (index 0), ppid (1), starttime (19)
        return {"pid": pid, "ppid": int(tail[1]), "ticks": int(tail[19]),
                "uid": proc.stat().st_uid, "cwd": Path(os.readlink(proc / "cwd")),
                "argv": [b.decode("utf-8", "replace") for b in
                         (proc / "cmdline").read_bytes().split(b"\0") if b]}
    except (OSError, IndexError, ValueError):
        return None


def command_script_matches(proc: dict, target: Path):
    """Check script positional token from Python -B script run invocation."""
    argv = proc["argv"]
    if "run" not in argv or not argv:
        return False
    for word in argv[1:]:
        if word == "run":
            break
        if word.endswith(".py"):
            script = Path(word)
            resolved = script if script.is_absolute() else proc["cwd"] / script
            return resolved == target
    return False


def boot_epoch():
    try:
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def held_by_someone(lock: Path):
    """Checks that some process holds the integrated manager lock; doesn't claim who."""
    if not lock.is_file() or lock.is_symlink():
        return False
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
    finally:
        os.close(fd)


def owned_supervisor(session: Path, doc: dict, base: Path, program: Path, normal: Path):
    """Return proven parent PID/start tick, otherwise None; never guess from port or ps."""
    if doc.get("result") not in ACTIVE:
        return None
    try:
        expected_pid = int(session.name.rsplit("_", 1)[1])
    except (ValueError, IndexError):
        return None
    child = process_info(doc.get("runtime_pid"))
    owner = process_info(expected_pid)
    if child is None or owner is None:
        return None
    if child["ppid"] != expected_pid or child["uid"] != os.geteuid() or owner["uid"] != os.geteuid():
        return None
    if not command_script_matches(child, normal) or not command_script_matches(owner, program):
        return None
    if owner["cwd"] != base or child["cwd"] != normal.parent:
        return None
    # Bind current owner to recorded creation time to rule out a stale PID reuse.
    try:
        created = dt.datetime.fromisoformat(doc["created_at_utc"]).timestamp()
        boot = boot_epoch()
        if boot is None or abs((boot + owner["ticks"] / os.sysconf("SC_CLK_TCK")) - created) > 180:
            return None
    except (KeyError, OSError, ValueError, TypeError):
        return None
    if not held_by_someone(base / "integrated_runtime.lock"):
        return None
    # Re-read to make sure no PID has been reused during verification.
    owner2, child2 = process_info(expected_pid), process_info(child["pid"])
    if owner2 is None or child2 is None:
        return None
    if owner2["ticks"] != owner["ticks"] or child2["ticks"] != child["ticks"]:
        return None
    return {"pid": expected_pid, "ticks": owner["ticks"], "child_pid": child["pid"]}


def show_status(base: Path, program: Path, normal: Path):
    session, doc = latest_session(base)
    owner = owned_supervisor(session, doc, base, program, normal)
    print("EDGEGUARD_SESSION=" + str(session))
    print("EDGEGUARD_RECORDED_RESULT=" + str(doc.get("result")))
    print("EDGEGUARD_LIVE_OWNER=" + ("VERIFIED_ACTIVE" if owner else "NOT_VERIFIED_ACTIVE"))
    if owner:
        print("EDGEGUARD_OWNER_PID=" + str(owner["pid"]))
    print("EDGEGUARD_BUSINESS_HEALTH_VERIFIED=NO_PROCESS_OWNERSHIP_ONLY")
    print("EDGEGUARD_D3_SCOPE=" + str(doc.get("d3_status", "UNKNOWN")))
    print("EDGEGUARD_SOURCE_LEDGER=" + str(doc.get("d2_ledger", "UNAVAILABLE")))
    return owner


def stop(base: Path, program: Path, normal: Path):
    session, doc = latest_session(base)
    ensure(doc.get("result") == "RUNNING", "STOP_BLOCKED_SESSION_NOT_RUNNING")
    owner = owned_supervisor(session, doc, base, program, normal)
    ensure(owner is not None, "STOP_BLOCKED_NO_VERIFIED_OWNED_LIVE_SESSION")
    # One final identity check immediately before signaling. Never use group signal.
    now = owned_supervisor(session, doc, base, program, normal)
    ensure(now is not None and now == owner, "STOP_BLOCKED_OWNER_CHANGED")
    # pidfd pins the process identity across PID reuse; no unsafe os.kill fallback.
    ensure(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
           "PIDFD_UNAVAILABLE_REFUSE_TO_SIGNAL")
    fd = os.pidfd_open(owner["pid"], 0)
    try:
        final = owned_supervisor(session, doc, base, program, normal)
        ensure(final is not None and final == owner, "STOP_BLOCKED_OWNER_CHANGED_AFTER_PIDFD_OPEN")
        signal.pidfd_send_signal(fd, signal.SIGINT, None, 0)
    finally:
        os.close(fd)
    print("EDGEGUARD_GRACEFUL_STOP_REQUESTED=YES")
    print("STOP_TARGET_VERIFIED_OWNER_PID=" + str(owner["pid"]))
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        live = process_info(owner["pid"])
        if live is None or live["ticks"] != owner["ticks"]:
            _, report = latest_session(base)
            result = report.get("result", "UNKNOWN")
            print("EDGEGUARD_STOP_FINAL_RESULT=" + str(result))
            ensure(result == FINISHED, "STOP_COMPLETE_BUT_FINAL_RECEIPT_REQUIRES_REVIEW")
            return
        time.sleep(.5)
    raise Blocked("GRACEFUL_STOP_TIMEOUT_NO_FORCE_KILL_REVIEW_OWNED_PROCESS")


def main():
    ensure(len(sys.argv) >= 2, "USAGE_INSPECT_RUN_STATUS_STOP_VIEW")
    action = sys.argv[1]
    ensure(action in ("inspect", "run", "status", "stop", "view"), "UNKNOWN_ACTION")
    root, base, program, normal = verified_paths()
    if action == "status":
        ensure(len(sys.argv) == 2, "STATUS_TAKES_NO_OPTIONS")
        show_status(base, program, normal)
    elif action == "stop":
        ensure(sys.argv[2:] == ["--confirm", STOP_CONFIRM], "EXPLICIT_STOP_APPROVAL_REQUIRED")
        stop(base, program, normal)
    else:
        # The integrated owner identity contract requires cwd == its pinned base.
        # Without this, launching from another terminal directory causes a false
        # NOT_VERIFIED_ACTIVE despite a valid live supervisor. Keep ALL PID,
        # start-tick, parent-child and flock checks in owned_supervisor unchanged.
        if action == "run":
            os.chdir(base)
        os.execv(sys.executable, [sys.executable, "-B", str(program), *sys.argv[1:]])


if __name__ == "__main__":
    try:
        main()
    except (Blocked, OSError, ValueError, json.JSONDecodeError) as exc:
        print("EDGEGUARD_OPERATOR_BLOCKED=" + str(exc), file=sys.stderr)
        sys.exit(2)
