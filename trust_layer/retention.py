"""Retention of the event logs: 12 months, and no clear-text identifier left behind.

Rules applied by the purge (declared once, as module constants below):
- a line whose `ts` is older than 365 days is dropped (a naive `ts` counts as UTC);
- a line with no readable `ts` is kept as is and counted as unreadable;
- on every kept line, legacy clear-text fields are erased: the raw `ip` field (any
  string), a 12-character `client_ip_hash` / `ip_hash` (old unsalted digest; salted
  ones are 32 long), and an `email_hash` ending in `***` (old format: the first
  characters of the address). Each erasure is counted in `fields_erased`.

Locking: every writer of these logs goes through `locked_append`, and the purge
takes the same lock, but only briefly. The lock is `fcntl.flock` on a sidecar
`<log>.lock` file, not on the log itself: the purge swaps the log with `os.replace`,
which changes its inode, so a lock held on the old inode would not exclude a writer
on the new one. flock is per open file description, so it also excludes threads of
one process. The purge filters the bulk of the file without the lock, then takes it
only to copy the lines appended meanwhile and swap; with nothing to change it never
takes it and never replaces the file.
"""

import contextlib
import fcntl
import json
import logging
import os
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import config as cfg

logger = logging.getLogger("trust_layer.retention")

RETENTION_DAYS = 365
LEGACY_IP_HASH_LEN = 12  # old unsalted 12-char digest; salted fingerprints are 32 long
LEGACY_IP_HASH_FIELDS = ("client_ip_hash", "ip_hash")  # erased when LEGACY_IP_HASH_LEN long
LEGACY_RAW_FIELDS = ("ip",)  # raw address written by an old writer: erased whenever a string
LEGACY_EMAIL_FIELD = "email_hash"  # old format "<3 chars of the e-mail>***": erased
LEGACY_EMAIL_SUFFIX = "***"
LOCK_TIMEOUT_SECONDS = 30.0
FILE_ENCODING = "utf-8"
FILE_ERRORS = "surrogateescape"  # an invalid byte must not block the purge of a file


@contextmanager
def _locked(path: Path, timeout: float = LOCK_TIMEOUT_SECONDS):
    """Exclusive lock shared by writers and the purge; fails after `timeout` seconds."""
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
    with _locked(path), open(path, "a") as f:
        yield f


def locked_append(path, text: str) -> None:
    """Append text (one or more complete lines) to a log under the shared lock.

    Raises OSError (TimeoutError is one) like a plain open() would: callers keep
    their existing best-effort handling.
    """
    path = Path(path)
    with _locked(path), open(path, "a") as f:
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


def _erase_legacy_fields(rec: dict) -> int:
    """Delete every legacy clear-text field from `rec` in place; returns how many."""
    doomed = [k for k in LEGACY_RAW_FIELDS if isinstance(rec.get(k), str)]
    doomed += [
        k for k in LEGACY_IP_HASH_FIELDS
        if isinstance(rec.get(k), str) and len(rec[k]) == LEGACY_IP_HASH_LEN
    ]
    value = rec.get(LEGACY_EMAIL_FIELD)
    if isinstance(value, str) and value.endswith(LEGACY_EMAIL_SUFFIX):
        doomed.append(LEGACY_EMAIL_FIELD)
    for k in doomed:
        del rec[k]
    return len(doomed)


def _rewrite_line(line: str, cutoff: datetime, stats: dict) -> str | None:
    """Decide one log line: None drops it, otherwise the text to write (newline-terminated)."""
    raw = line.rstrip("\n")
    if not raw.strip():
        return line
    try:
        rec = json.loads(raw)
        ts = _parse_ts(rec.get("ts")) if isinstance(rec, dict) else None
    except (ValueError, RecursionError):
        ts = None
    if ts is None:
        # Unreadable or no usable ts: keep as is, count it.
        stats["unreadable"] += 1
        return line if line.endswith("\n") else line + "\n"
    if ts < cutoff:
        stats["removed"] += 1
        return None
    erased = _erase_legacy_fields(rec)
    if erased:
        stats["fields_erased"] += erased
        return json.dumps(rec) + "\n"
    return line if line.endswith("\n") else line + "\n"


def _copy_filtered(src, out, cutoff: datetime, stats: dict, limit: int | None) -> tuple[bool, int]:
    """Filter complete lines of `src` (from its position, up to `limit` bytes) into `out`.

    Returns (changed, bytes consumed). A trailing line without newline is left
    unconsumed when `limit` cuts the read: a writer may be mid-append there.
    """
    changed = False
    consumed = 0
    while limit is None or consumed < limit:
        raw = src.readline() if limit is None else src.readline(limit - consumed)
        if not raw:
            break
        if limit is not None and not raw.endswith(b"\n"):
            break
        consumed += len(raw)
        line = raw.decode(FILE_ENCODING, FILE_ERRORS)
        new = _rewrite_line(line, cutoff, stats)
        if new != line:
            changed = True
        if new is not None:
            out.write(new.encode(FILE_ENCODING, FILE_ERRORS))
    return changed, consumed


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _prune_one(path: Path, cutoff: datetime) -> dict:
    """Prune one log in two passes so the shared lock is held only for the short tail.

    Pass 1 (no lock): filter the bytes present at the start into a temp file. If
    nothing changed and nothing was appended since, drop the temp file and stop.
    Pass 2 (lock): filter what writers appended meanwhile, fsync, swap, fsync the dir.
    """
    stats = {"removed": 0, "fields_erased": 0, "unreadable": 0}
    try:
        src = open(path, "rb")  # noqa: SIM115 - closed by the `with src` below
    except FileNotFoundError:
        return stats
    try:
        tmp_fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    except BaseException:
        src.close()
        raise
    try:
        with src, os.fdopen(tmp_fd, "wb") as out:
            st = os.fstat(src.fileno())
            changed, consumed = _copy_filtered(src, out, cutoff, stats, st.st_size)
            if not changed and consumed == st.st_size:
                out.close()
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name)
                return stats
            with _locked(path):
                src.seek(consumed)
                _copy_filtered(src, out, cutoff, stats, None)
                out.flush()
                os.fsync(out.fileno())
                os.chmod(tmp_name, st.st_mode & 0o777)
                os.replace(tmp_name, path)
                _fsync_dir(path.parent)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    return stats


def prune_event_logs(now: datetime | None = None) -> dict:
    """Prune the four event logs; returns per-file counts. Logs counts only, never content."""
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    cutoff = now - timedelta(days=RETENTION_DAYS)
    # Read the paths at call time: only the tests rebind `cfg`'s log paths.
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
