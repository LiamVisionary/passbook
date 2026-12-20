# SPDX-License-Identifier: Apache-2.0
"""Coordinate a service switch with this Mac's existing HivemindOS collector.

Only the loaded LaunchAgent is in scope. A collector under a streaming
PassBook grant exits with its broker and launchd replaces it. A standalone
collector can keep running through the switch and refresh after sign-in.
Neither path calls the HivemindOS software updater.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import passbook_lineage

LABEL = "com.agent-control-room.telemetry"
RESERVE = "/maintenance/reserve-update"


def _job() -> tuple[int, int] | None:
    if sys.platform != "darwin":
        return None
    plist = Path.home() / "Library" / "LaunchAgents" / (LABEL + ".plist")
    if not plist.is_file():
        return None
    # No launchctl print or dump of the job's environment.
    listing = subprocess.check_output(["/bin/launchctl", "list"], text=True, timeout=3)
    for line in listing.splitlines():
        row = line.split()
        if len(row) == 3 and row[2] == LABEL and (row[0].isdigit() or row[0] == "-"):
            port = subprocess.run(["/usr/libexec/PlistBuddy", "-c", "Print :EnvironmentVariables:AGENT_TELEMETRY_PORT",
                                   str(plist)], check=False, capture_output=True, text=True, timeout=3)
            number = int(port.stdout.strip()) if port.returncode == 0 else 8787
            if not 0 < number < 65536:
                raise ValueError("invalid local port")
            return (int(row[0]) if row[0].isdigit() else 0), number
    return None


def _request(port: int, path: str, method: str = "GET", token: str = "") -> dict:
    # No redirects, proxies, command line arguments or remote addresses.
    headers = {"x-hivemind-maintenance-reservation": token} if token else {}
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            return {}
        result = json.loads(response.read(2 ** 20))
        return result if isinstance(result, dict) and result.get("ok") is True else {}


def _identity(port: int) -> tuple[int, int]:
    health = _request(port, "/health")
    process = health.get("process")
    pid = process.get("pid") if isinstance(process, dict) else None
    started = health.get("collectorStartedAtMs")
    if not isinstance(pid, int) or pid <= 1 or not isinstance(started, int) or started <= 0:
        raise ValueError("collector unavailable")
    return pid, started


_ERRORS = (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError)


def managed_child(broker_pid: int) -> int | None:
    """Only discount a streaming call for the actual local collector."""
    try:
        job = _job()
        if job and job[0]:
            _, port = job
            pid, _ = _identity(port)
            if passbook_lineage.table().get(pid) == broker_pid:
                return port
    except _ERRORS:
        pass
    return None


@contextlib.contextmanager
def reserve(port: int):
    """An anonymous reservation fails immediately when a chat is active."""
    try:
        result = _request(port, RESERVE, "POST")
    except _ERRORS:
        yield False
        return
    token = result.get("reservationToken")
    if not isinstance(token, str) or not token:
        yield False
        return
    try:
        yield result.get("activeChatRunCount") == 0 and result.get("updateStarting") is True
    finally:
        # A replacement collector has already discarded the reservation.
        with contextlib.suppress(*_ERRORS):
            _request(port, RESERVE, "DELETE", token)


def refresh(since_ms: int, *, broker_pid: int | None = None) -> str:
    """Refresh once, even if launchd already replaced a broker-owned child."""
    if not 0 < since_ms <= time.time() * 1000:
        return "unavailable"
    try:
        job = _job()
        if not job:
            return "off"
        launcher, port = job
        # launchd can briefly list a job without a pid between launches.
        # Never start a stopped job ourselves.
        if not launcher:
            return "unavailable" if time.time() * 1000 - since_ms < 30000 else "off"
        if broker_pid == 0:
            return "locked"
        pid, started = _identity(port)
        parents = passbook_lineage.table()
        if broker_pid and parents.get(pid) == broker_pid:
            return "current"
        if not passbook_lineage.inside(pid, launcher, parents):
            return "unverified"
        # The app writes the timestamp AFTER restoring the vault. A collector
        # launched during restart may be healthy but have no PassBook grant.
        # Never loop on a launch that already tried with the vault open.
        if started >= since_ms:
            return "standalone" if broker_pid else "current"
        with reserve(port) as ready:
            if not ready or _job() != job or _identity(port) != (pid, started):
                return "busy"
            subprocess.run(["/bin/launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LABEL}"],
                           check=True, capture_output=True, timeout=10)
        for _ in range(20):
            time.sleep(0.5)
            with contextlib.suppress(*_ERRORS):
                new_pid, new_start = _identity(port)
                if new_start >= since_ms and new_start > started:
                    if not broker_pid or passbook_lineage.table().get(new_pid) == broker_pid:
                        return "refreshed"
                    replacement = _job()
                    if replacement and passbook_lineage.inside(new_pid, replacement[0], passbook_lineage.table()):
                        return "standalone"
    except _ERRORS:
        pass
    return "unavailable"
