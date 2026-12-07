"""Retention of the event logs: 12 months, and no unsalted IP fingerprint left behind.

Locking: every writer of these logs goes through `locked_append`, and the purge
takes the same lock. The lock is `fcntl.flock` on a sidecar `<log>.lock` file, not
on the log itself: the purge swaps the log with `os.replace`, which changes its
inode, so a lock held on the old inode would not exclude a writer on the new one.
flock is per open file description, so it also excludes threads of one process.
"""

import fcntl
import json
import logging
import os
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import config as cfg

logger = logging.getLogger("trust_layer.retention")

RETENTION_DAYS = 365
LEGACY_IP_HASH_LEN = 12  # old unsalted 12-char digest; salted fingerprints are 32 long
LOCK_TIMEOUT_SECONDS = 30.0


@contextmanager
def _locked(path: Path, timeout: float = LOCK_TIMEOUT_SECONDS):
    """Exclusive lock shared by writers and the purge; fails after `timeout` seconds."""
    import time

    lock_path = Path(str(path) + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"lock timeout on {lock_path.name}") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextmanager
def locked_open_append(path):
    """Open a log for append under the shared lock (for writers emitting several lines)."""
    path = Path(path)
    with _locked(path):
        with open(path, "a") as f:
            yield f


def locked_append(path, text: str) -> None:
    """Append text (one or more complete lines) to a log under the shared lock.

    Raises OSError (TimeoutError is one) like a plain open() would: callers keep
    their existing best-effort handling.
    """
    path = Path(path)
    with _locked(path):
        with open(path, "a") as f:
            f.write(text)


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts


def _prune_one(path: Path, cutoff: datetime) -> dict:
    stats = {"removed": 0, "fields_erased": 0, "unreadable": 0}
    if not path.exists():
        return stats
    with _locked(path):
        try:
            src = open(path)
        except FileNotFoundError:
            return stats
        tmp_fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
        try:
            with src, os.fdopen(tmp_fd, "w") as out:
                for line in src:
                    raw = line.rstrip("\n")
                    if not raw.strip():
                        out.write(line)
                        continue
                    try:
                        rec = json.loads(raw)
                        ts = _parse_ts(rec.get("ts")) if isinstance(rec, dict) else None
                    except ValueError:
                        rec, ts = None, None
                    if ts is None:
                        # Unreadable or no usable ts: keep as is, count it.
                        stats["unreadable"] += 1
                        out.write(line if line.endswith("\n") else line + "\n")
                        continue
                    if ts < cutoff:
                        stats["removed"] += 1
                        continue
                    legacy = [
                        k for k in ("client_ip_hash", "ip_hash")
                        if isinstance(rec.get(k), str) and len(rec[k]) == LEGACY_IP_HASH_LEN
                    ]
                    if legacy:
                        for k in legacy:
                            del rec[k]
                        stats["fields_erased"] += len(legacy)
                        out.write(json.dumps(rec) + "\n")
                    else:
                        out.write(line if line.endswith("\n") else line + "\n")
                out.flush()
                os.fsync(out.fileno())
            try:
                os.chmod(tmp_name, path.stat().st_mode & 0o777)
            except OSError:
                pass
            os.replace(tmp_name, path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    return stats


def prune_event_logs(now: datetime | None = None) -> dict:
    """Prune the four event logs; returns per-file counts. Logs counts only, never content."""
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    cutoff = now - timedelta(days=RETENTION_DAYS)
    # Read the paths at call time: tests (and app.py) may rebind them.
    logs = {
        "conversion_events": cfg.CONVERSION_EVENTS_LOG,
        "funnel_events": cfg.FUNNEL_EVENTS_LOG,
        "proof_access": cfg.PROOF_ACCESS_LOG,
        "mcp_scan_pings": cfg.MCP_SCAN_PINGS_LOG,
    }
    result = {}
    for name, path in logs.items():
        try:
            stats = _prune_one(Path(path), cutoff)
        except Exception as e:  # one log failing must not skip the others
            logger.error("Retention prune failed for %s: %s", name, type(e).__name__)
            result[name] = {"error": type(e).__name__}
            continue
        result[name] = stats
        logger.info("Retention %s: %d lines removed, %d fields erased, %d unreadable kept",
                    name, stats["removed"], stats["fields_erased"], stats["unreadable"])
    return result
