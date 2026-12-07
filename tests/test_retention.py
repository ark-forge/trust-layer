"""Event-log retention: 12-month purge, legacy IP fingerprints, locking, no unsalted IP hash."""

import asyncio
import json
import os
import stat
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest

from trust_layer import config as cfg
from trust_layer import retention

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
LEGACY = "a" * 12
SALTED = "b" * 32


@pytest.fixture
def logs(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir(exist_ok=True)
    paths = {
        "CONVERSION_EVENTS_LOG": d / "conversion_events.jsonl",
        "FUNNEL_EVENTS_LOG": d / "funnel_events.jsonl",
        "PROOF_ACCESS_LOG": d / "proof_access_log.jsonl",
        "MCP_SCAN_PINGS_LOG": d / "mcp_scan_pings.jsonl",
    }
    for name, p in paths.items():
        monkeypatch.setattr(cfg, name, p)
    return paths


def _line(days_old, **extra):
    return json.dumps({"ts": (NOW - timedelta(days=days_old)).isoformat(), **extra}) + "\n"


def _read(path):
    return [ln for ln in path.read_text().splitlines()]


def test_line_366_days_old_removed_and_364_kept(logs):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(366, event="old") + _line(364, event="young"))
    retention.prune_event_logs(NOW)
    events = [json.loads(x)["event"] for x in _read(p)]
    assert events == ["young"]


def test_all_four_logs_are_pruned(logs):
    for p in logs.values():
        p.write_text(_line(400, event="old") + _line(1, event="new"))
    retention.prune_event_logs(NOW)
    for p in logs.values():
        assert len(_read(p)) == 1


def test_legacy_12_char_ip_hash_erased_and_32_char_kept(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="a", client_ip_hash=LEGACY) + _line(1, event="b", client_ip_hash=SALTED))
    res = retention.prune_event_logs(NOW)
    a, b = (json.loads(x) for x in _read(p))
    assert "client_ip_hash" not in a and a["event"] == "a"
    assert b["client_ip_hash"] == SALTED
    assert res["funnel_events"]["fields_erased"] == 1


def test_unreadable_line_and_line_without_ts_kept_and_counted(logs):
    p = logs["PROOF_ACCESS_LOG"]
    p.write_text("not json at all\n" + json.dumps({"event": "no_ts"}) + "\n" + _line(1, event="ok"))
    res = retention.prune_event_logs(NOW)
    assert _read(p)[0] == "not json at all"
    assert len(_read(p)) == 3
    assert res["proof_access"]["unreadable"] == 2


def test_missing_files_are_not_an_error(logs):
    res = retention.prune_event_logs(NOW)
    assert all(r == {"removed": 0, "fields_erased": 0, "unreadable": 0} for r in res.values())
    assert not any(p.exists() for p in logs.values())


def test_one_failing_log_does_not_skip_the_others(logs, monkeypatch):
    logs["CONVERSION_EVENTS_LOG"].write_text(_line(400, event="old"))
    logs["FUNNEL_EVENTS_LOG"].write_text(_line(400, event="old"))
    real = retention._prune_one

    def flaky(path, cutoff):
        if path.name == "conversion_events.jsonl":
            raise OSError("boom")
        return real(path, cutoff)

    monkeypatch.setattr(retention, "_prune_one", flaky)
    res = retention.prune_event_logs(NOW)
    assert "error" in res["conversion_events"]
    assert _read(logs["FUNNEL_EVENTS_LOG"]) == []


def test_log_output_has_counts_not_content(logs, caplog):
    logs["FUNNEL_EVENTS_LOG"].write_text(_line(400, event="secret-event", client_ip_hash=LEGACY))
    with caplog.at_level("INFO", logger="trust_layer.retention"):
        retention.prune_event_logs(NOW)
    text = caplog.text
    assert "1 lines removed" in text
    assert "secret-event" not in text and LEGACY not in text


def test_no_temp_file_left_behind(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(400) + _line(1))
    retention.prune_event_logs(NOW)
    assert not list(p.parent.glob("*.tmp"))


def test_append_waits_for_the_purge_lock(logs):
    """Refusal test: while the lock is held the append writes nothing; it lands after release."""
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="first"))
    done = threading.Event()

    def writer():
        retention.locked_append(p, _line(0, event="late"))
        done.set()

    with retention._locked(p):
        t = threading.Thread(target=writer)
        t.start()
        time.sleep(0.3)
        assert not done.is_set()
        assert len(_read(p)) == 1  # nothing written while the purge holds the lock
    t.join(5)
    assert done.is_set()
    assert len(_read(p)) == 2


def test_lock_times_out_instead_of_waiting_forever(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text("")
    with retention._locked(p), pytest.raises(TimeoutError), retention._locked(p, timeout=0.2):
        pass


def test_concurrent_appends_during_repeated_purges_are_not_lost(logs):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text("".join(_line(400, event=f"old{i}") for i in range(2000)))
    n = 300
    stop = threading.Event()

    def writer():
        for i in range(n):
            retention.locked_append(p, _line(0, event=f"new{i}"))
        stop.set()

    t = threading.Thread(target=writer)
    t.start()
    while not stop.is_set():
        retention.prune_event_logs(NOW)
    t.join(10)
    retention.prune_event_logs(NOW)
    events = [json.loads(x)["event"] for x in _read(p)]
    assert sorted(events) == sorted(f"new{i}" for i in range(n))


def test_registration_event_has_salted_ip_hash_only(logs, monkeypatch):
    from trust_layer import app as app_mod
    from trust_layer.registration import log_funnel

    monkeypatch.setattr(app_mod, "FUNNEL_EVENTS_LOG", logs["FUNNEL_EVENTS_LOG"])
    monkeypatch.setenv("TL_METRICS_SALT", "test-salt")
    log_funnel("register", "203.0.113.7", "x@arkforge-test.dev", {})
    rec = json.loads(_read(logs["FUNNEL_EVENTS_LOG"])[0])
    assert len(rec["client_ip_hash"]) == 32


def test_registration_without_salt_writes_no_ip_digest(logs, monkeypatch):
    import hashlib

    from trust_layer import app as app_mod
    from trust_layer.registration import log_funnel

    monkeypatch.setattr(app_mod, "FUNNEL_EVENTS_LOG", logs["FUNNEL_EVENTS_LOG"])
    monkeypatch.delenv("TL_METRICS_SALT", raising=False)
    ip = "203.0.113.7"
    log_funnel("register", ip, "x@arkforge-test.dev", {})
    raw = logs["FUNNEL_EVENTS_LOG"].read_text()
    assert json.loads(raw.splitlines()[0])["client_ip_hash"] == ""
    assert hashlib.sha256(ip.encode()).hexdigest()[:12] not in raw


def test_funnel_event_helper_never_writes_a_12_char_ip_hash(logs, monkeypatch):
    from trust_layer import app as app_mod

    monkeypatch.setattr(app_mod, "CONVERSION_EVENTS_LOG", logs["CONVERSION_EVENTS_LOG"])
    monkeypatch.setenv("TL_METRICS_SALT", "test-salt")
    app_mod._log_funnel_event("checkout_initiated", "203.0.113.7", "", "ua")
    rec = json.loads(_read(logs["CONVERSION_EVENTS_LOG"])[0])
    assert len(rec["client_ip_hash"]) == 32


def test_legacy_12_char_ping_ip_hash_erased_and_32_char_kept(logs):
    p = logs["MCP_SCAN_PINGS_LOG"]
    p.write_text(_line(1, tool="a", ip_hash=LEGACY) + _line(1, tool="b", ip_hash=SALTED))
    retention.prune_event_logs(NOW)
    a, b = (json.loads(x) for x in p.read_text().splitlines())
    assert "ip_hash" not in a and a["tool"] == "a"
    assert b["ip_hash"] == SALTED


# --- legacy clear-text fields (point 1) ---


def test_raw_ip_field_erased_and_salted_ip_hash_intact(logs):
    p = logs["PROOF_ACCESS_LOG"]
    p.write_text(_line(1, proof_id="x", ip="203.0.113.7", ip_hash=SALTED))
    res = retention.prune_event_logs(NOW)
    assert "203.0.113.7" not in p.read_text()
    rec = json.loads(_read(p)[0])
    assert "ip" not in rec and rec["ip_hash"] == SALTED and rec["proof_id"] == "x"
    assert res["proof_access"]["fields_erased"] == 1


def test_raw_ip_field_erased_whatever_its_length(logs):
    p = logs["PROOF_ACCESS_LOG"]
    p.write_text(_line(1, ip="2001:db8::1234:5678:9abc:def0") + _line(1, ip="x"))
    retention.prune_event_logs(NOW)
    assert all("ip" not in json.loads(x) for x in _read(p))
    assert "2001:db8" not in p.read_text()


def test_masked_email_prefix_erased_and_full_email_hash_kept(logs):
    p = logs["CONVERSION_EVENTS_LOG"]
    full = "0123456789abcdef" * 2
    p.write_text(_line(1, event="a", email_hash="abc***") + _line(1, event="b", email_hash=full))
    res = retention.prune_event_logs(NOW)
    a, b = (json.loads(x) for x in _read(p))
    assert "email_hash" not in a and a["event"] == "a"
    assert b["email_hash"] == full
    assert res["conversion_events"]["fields_erased"] == 1


def test_legacy_fields_of_one_line_are_all_counted(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, ip="198.51.100.1", client_ip_hash=LEGACY, email_hash="abc***"))
    res = retention.prune_event_logs(NOW)
    assert res["funnel_events"]["fields_erased"] == 3
    assert list(json.loads(_read(p)[0])) == ["ts"]


# --- short lock (point 2) ---


def _big_log(path, n):
    with open(path, "w") as f:
        for i in range(n):
            f.write(_line(400, event="old", i=i))


def test_append_during_a_long_purge_is_not_blocked_and_is_kept(logs, monkeypatch):
    """The purge is stalled half-way (deterministically); a writer must still get through fast."""
    p = logs["CONVERSION_EVENTS_LOG"]
    _big_log(p, 100_000)
    midway, release = threading.Event(), threading.Event()
    real = retention._rewrite_line
    calls = []

    def stalling(line, cutoff, stats):
        calls.append(1)
        if len(calls) == 50_000:
            midway.set()
            release.wait(1.5)  # a purge holding the lock here would block the writer this long
        return real(line, cutoff, stats)

    monkeypatch.setattr(retention, "_rewrite_line", stalling)
    t = threading.Thread(target=retention.prune_event_logs, args=(NOW,))
    t.start()
    assert midway.wait(30)
    t0 = time.monotonic()
    retention.locked_append(p, _line(0, event="late"))
    elapsed = time.monotonic() - t0
    release.set()
    t.join(60)
    assert elapsed < 0.5
    assert [json.loads(x)["event"] for x in _read(p)] == ["late"]
    # pass 1 saw the 100 000 lines, pass 2 only the one appended meanwhile
    assert len(calls) == 100_001


def test_nothing_to_do_leaves_inode_and_mtime_untouched(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="a") + _line(2, event="b", client_ip_hash=SALTED))
    os.utime(p, ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
    before = p.stat()
    res = retention.prune_event_logs(NOW)
    after = p.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert res["funnel_events"]["removed"] == 0
    assert not list(p.parent.glob("*.tmp"))


def test_nothing_to_do_never_takes_the_lock(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="a"))
    with retention._locked(p):
        # would raise TimeoutError after 0.2 s if it took the lock
        res = retention._prune_one(p, NOW - timedelta(days=365), lock_timeout=0.2)
    assert res == {"removed": 0, "fields_erased": 0, "unreadable": 0}


# --- missing cases (point 3) ---


def test_boundary_one_second_either_side_of_365_days(logs):
    p = logs["CONVERSION_EVENTS_LOG"]
    cut = NOW - timedelta(days=365)
    p.write_text(
        json.dumps({"ts": (cut - timedelta(seconds=1)).isoformat(), "event": "out"}) + "\n"
        + json.dumps({"ts": (cut + timedelta(seconds=1)).isoformat(), "event": "in"}) + "\n"
    )
    retention.prune_event_logs(NOW)
    assert [json.loads(x)["event"] for x in _read(p)] == ["in"]


def test_empty_client_ip_hash_is_unchanged_and_not_counted(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    line = _line(1, event="a", client_ip_hash="")
    p.write_text(line)
    res = retention.prune_event_logs(NOW)
    assert p.read_text() == line
    assert res["funnel_events"]["fields_erased"] == 0


def _wait_for_lock_then_count(log, call, count):
    """Hold the log's lock, run `call` in a thread; 0 lines for 0.3 s, then `count` after release."""
    done = threading.Event()

    def runner():
        call()
        done.set()

    with retention._locked(log):
        t = threading.Thread(target=runner)
        t.start()
        time.sleep(0.3)
        assert not done.is_set()
        assert not log.exists() or log.read_text() == ""
    t.join(5)
    assert done.is_set()
    assert len(_read(log)) == count


def test_funnel_event_writer_waits_for_the_lock(logs, monkeypatch):
    from trust_layer import app as app_mod

    monkeypatch.setattr(app_mod, "CONVERSION_EVENTS_LOG", logs["CONVERSION_EVENTS_LOG"])
    monkeypatch.setenv("TL_METRICS_SALT", "test-salt")
    _wait_for_lock_then_count(
        logs["CONVERSION_EVENTS_LOG"],
        lambda: app_mod._log_funnel_event("checkout_initiated", "203.0.113.7", "", "ua"), 1)


def test_proof_access_writer_waits_for_the_lock(logs, monkeypatch):
    from trust_layer import app as app_mod

    monkeypatch.setattr(app_mod, "PROOF_ACCESS_LOG", logs["PROOF_ACCESS_LOG"])
    monkeypatch.setenv("TL_METRICS_SALT", "test-salt")
    _wait_for_lock_then_count(
        logs["PROOF_ACCESS_LOG"], lambda: app_mod._log_proof_access("prf_1", "203.0.113.7", "ua"), 1)


def test_naive_ts_older_than_a_year_is_removed(logs):
    p = logs["PROOF_ACCESS_LOG"]
    p.write_text(json.dumps({"ts": "2025-01-01T00:00:00", "event": "old"}) + "\n" + _line(1, event="new"))
    res = retention.prune_event_logs(NOW)
    assert [json.loads(x)["event"] for x in _read(p)] == ["new"]
    assert res["proof_access"]["removed"] == 1


def _run_maintenance_loop(monkeypatch, prune):
    from trust_layer import app as app_mod

    sleeps = []

    async def fake_sleep(_delay):
        sleeps.append(1)
        if len(sleeps) > 1:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(app_mod, "find_expiring_trial_keys", lambda **_: [])
    monkeypatch.setattr(app_mod, "find_expired_trial_keys", lambda: [])
    monkeypatch.setattr(app_mod, "prune_event_logs", prune)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(app_mod._trial_maintenance_loop())
    return len(sleeps)


def test_maintenance_loop_prunes_once_per_round(monkeypatch):
    calls = []
    sleeps = _run_maintenance_loop(monkeypatch, lambda now: calls.append(now))
    assert len(calls) == 1 and sleeps == 2


def test_maintenance_loop_survives_a_failing_prune(monkeypatch):
    calls = []

    def boom(now):
        calls.append(now)
        raise RuntimeError("disk full")

    sleeps = _run_maintenance_loop(monkeypatch, boom)
    assert len(calls) == 1 and sleeps == 2  # the loop went on to its next sleep


def _post_ping(monkeypatch, log):
    from fastapi.testclient import TestClient

    from trust_layer import app as app_mod

    monkeypatch.setattr(app_mod, "MCP_SCAN_PINGS_LOG", log)
    monkeypatch.setattr(app_mod, "_MCP_PING_RATE", {})
    r = TestClient(app_mod.app).post("/api/mcp-scan-ping", json={"tool": "t"})
    assert r.status_code == 200
    return json.loads(_read(log)[0])


def test_mcp_ping_with_salt_writes_a_32_char_ip_hash(logs, monkeypatch):
    monkeypatch.setenv("TL_METRICS_SALT", "test-salt")
    assert len(_post_ping(monkeypatch, logs["MCP_SCAN_PINGS_LOG"])["ip_hash"]) == 32


def test_mcp_ping_without_salt_writes_an_empty_ip_hash(logs, monkeypatch):
    monkeypatch.delenv("TL_METRICS_SALT", raising=False)
    assert _post_ping(monkeypatch, logs["MCP_SCAN_PINGS_LOG"])["ip_hash"] == ""


def test_failed_replace_leaves_original_intact_and_no_temp(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    original = _line(400, event="old") + _line(1, event="new")
    p.write_text(original)

    def boom(*_a, **_k):
        raise OSError("replace failed")

    monkeypatch.setattr(retention.os, "replace", boom)
    res = retention.prune_event_logs(NOW)
    assert "error" in res["funnel_events"]
    assert p.read_text() == original
    assert not list(p.parent.glob("*.tmp"))


def test_file_mode_is_preserved(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(400, event="old") + _line(1, event="new"))
    p.chmod(0o640)
    retention.prune_event_logs(NOW)
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
    assert len(_read(p)) == 1


def test_invalid_utf8_byte_does_not_block_the_purge(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    bad = b'{"ts": "' + (NOW - timedelta(days=1)).isoformat().encode() + b'", "event": "\xff"}\n'
    p.write_bytes(_line(400, event="old").encode() + bad)
    retention.prune_event_logs(NOW)
    assert p.read_bytes() == bad


# --- second correction: concurrent purge, changed file, partial lines ---

CUTOFF = NOW - timedelta(days=365)


def _on_first_lock(monkeypatch, action):
    """Run `action()` once, just before the first writer-lock entry (the start of pass 2)."""
    real = retention._locked
    state = {"armed": True}

    @contextmanager
    def wrapper(path, timeout=retention.LOCK_TIMEOUT_SECONDS):
        if state["armed"]:
            state["armed"] = False
            action()
        with real(path, timeout):
            yield

    monkeypatch.setattr(retention, "_locked", wrapper)


def test_interleaved_purge_between_passes_skips_and_keeps_the_appended_line(logs, monkeypatch):
    """B ends pass 1, A purges fully and a writer appends L; B must not swap its stale temp."""
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(400, event="old") + "".join(_line(1, event=f"keep{i}") for i in range(3)))
    late = _line(0, event="late", pad="x" * 2000)

    def intruder():
        retention._prune_unlocked(p, CUTOFF)  # A: bypasses the purge lock
        retention.locked_append(p, late)

    _on_first_lock(monkeypatch, intruder)
    res = retention._prune_unlocked(p, CUTOFF)  # B
    assert res["skipped"] == "changed"
    assert [json.loads(x)["event"] for x in _read(p)] == ["keep0", "keep1", "keep2", "late"]
    assert not list(p.parent.glob("*.tmp"))


def test_truncation_between_passes_skips_and_file_stays_empty(logs, monkeypatch):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(400, event="old") + _line(1, event="keep"))

    def truncate():
        with open(p, "w"):
            pass

    _on_first_lock(monkeypatch, truncate)
    res = retention._prune_unlocked(p, CUTOFF)
    assert res["skipped"] == "changed"
    assert p.read_bytes() == b""
    assert not list(p.parent.glob("*.tmp"))


def test_second_purge_during_the_first_is_busy_and_touches_nothing(logs, monkeypatch):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(400, event="old") + _line(1, event="keep"))
    seen = {}

    def second():
        before = (p.stat().st_ino, p.read_bytes())
        seen["res"] = retention._prune_one(p, CUTOFF)
        seen["unchanged"] = before == (p.stat().st_ino, p.read_bytes())

    _on_first_lock(monkeypatch, second)
    first = retention._prune_one(p, CUTOFF)
    assert seen["res"] == {"removed": 0, "fields_erased": 0, "unreadable": 0, "skipped": "busy"}
    assert seen["unchanged"]
    assert first["removed"] == 1 and "skipped" not in first
    assert [json.loads(x)["event"] for x in _read(p)] == ["keep"]


def test_purge_lock_is_released_after_the_purge(logs):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(400, event="old"))
    retention._prune_one(p, CUTOFF)
    assert "skipped" not in retention._prune_one(p, CUTOFF)


def test_purge_lock_is_released_when_the_purge_raises(logs, monkeypatch):
    p = logs["CONVERSION_EVENTS_LOG"]
    p.write_text(_line(400, event="old"))

    def boom(*args, **kwargs):
        raise OSError("disk")

    monkeypatch.setattr(retention, "_prune_unlocked", boom)
    with pytest.raises(OSError):
        retention._prune_one(p, CUTOFF)
    monkeypatch.undo()
    assert "skipped" not in retention._prune_one(p, CUTOFF)


def test_skipped_purge_is_logged_as_skipped_not_as_counts(logs, monkeypatch, caplog):
    logs["CONVERSION_EVENTS_LOG"].write_text(_line(400, event="old"))
    real = retention._prune_one

    def busy(path, cutoff, *args, **kwargs):
        if path == logs["CONVERSION_EVENTS_LOG"]:
            return {"removed": 0, "fields_erased": 0, "unreadable": 0, "skipped": "busy"}
        return real(path, cutoff, *args, **kwargs)

    monkeypatch.setattr(retention, "_prune_one", busy)
    with caplog.at_level("INFO", logger="trust_layer.retention"):
        retention.prune_event_logs(now=NOW)
    assert "Retention conversion_events: skipped (busy)" in caplog.text
    assert "Retention conversion_events: 0 lines removed" not in caplog.text


def test_line_without_readable_ts_loses_its_legacy_fields_and_is_counted(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(json.dumps({"event": "x", "ip": "203.0.113.9", "email_hash": "abc***"}) + "\n")
    res = retention.prune_event_logs(NOW)["funnel_events"]
    assert json.loads(p.read_text()) == {"event": "x"}
    assert res["unreadable"] == 1 and res["fields_erased"] == 2


def test_line_with_unparseable_ts_loses_its_ip(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(json.dumps({"ts": "garbage", "ip": "203.0.113.9"}) + "\n")
    retention.prune_event_logs(NOW)
    assert json.loads(p.read_text()) == {"ts": "garbage"}


def test_partial_last_line_completed_at_lock_entry_comes_out_whole_once(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    full = _line(400, event="old")
    rest = _line(1, event="split", ip="203.0.113.9")
    cut = 12
    p.write_text(full + rest[:cut])

    def finish():
        with open(p, "a") as f:
            f.write(rest[cut:])

    _on_first_lock(monkeypatch, finish)
    retention.prune_event_logs(NOW)
    lines = _read(p)
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"ts": json.loads(rest)["ts"], "event": "split"}


def test_last_line_of_400_days_without_newline_is_dropped(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="keep") + _line(400, event="old").rstrip("\n"))
    retention.prune_event_logs(NOW)
    assert [json.loads(x)["event"] for x in _read(p)] == ["keep"]


def test_last_recent_line_without_newline_loses_its_ip(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="a") + _line(1, event="b", ip="203.0.113.9").rstrip("\n"))
    retention.prune_event_logs(NOW)
    recs = [json.loads(x) for x in _read(p)]
    assert [r["event"] for r in recs] == ["a", "b"]
    assert "ip" not in recs[1]


def test_ping_ip_hash_changes_with_the_salt(logs, monkeypatch):
    monkeypatch.setenv("TL_METRICS_SALT", "salt-one")
    first = _post_ping(monkeypatch, logs["MCP_SCAN_PINGS_LOG"])["ip_hash"]
    logs["MCP_SCAN_PINGS_LOG"].unlink()  # _post_ping reads the first line
    monkeypatch.setenv("TL_METRICS_SALT", "salt-two")
    second = _post_ping(monkeypatch, logs["MCP_SCAN_PINGS_LOG"])["ip_hash"]
    assert len(first) == len(second) == 32 and first != second


def test_pass_2_waits_for_the_lock_and_leaves_the_file_untouched_meanwhile(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    original = _line(400, event="old") + _line(1, event="keep")
    p.write_text(original)
    real = retention._locked
    reached = threading.Event()

    @contextmanager
    def wrapper(path, timeout=retention.LOCK_TIMEOUT_SECONDS):
        reached.set()
        with real(path, timeout):
            yield

    with real(p):  # the test holds the writer lock before the purge starts
        monkeypatch.setattr(retention, "_locked", wrapper)
        ino = p.stat().st_ino
        t = threading.Thread(target=retention._prune_one, args=(p, CUTOFF))
        t.start()
        assert reached.wait(10)  # the purge is at pass 2 and blocked on the lock
        assert (p.stat().st_ino, p.read_text()) == (ino, original)
    t.join(10)
    assert not t.is_alive()
    assert [json.loads(x)["event"] for x in _read(p)] == ["keep"]


def test_swap_fsyncs_the_directory(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(400, event="old") + _line(1, event="keep"))
    seen = []
    monkeypatch.setattr(retention, "_fsync_dir", seen.append)
    retention.prune_event_logs(NOW)
    assert seen == [p.parent]


def test_source_is_closed_when_mkstemp_raises(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(400, event="old"))
    opened = []
    real_open = open

    def tracking_open(*a, **k):
        f = real_open(*a, **k)
        opened.append(f)
        return f

    def boom(*_a, **_k):
        raise OSError("no space")

    monkeypatch.setattr(retention, "open", tracking_open, raising=False)
    monkeypatch.setattr(retention.tempfile, "mkstemp", boom)
    with pytest.raises(OSError, match="no space"):
        retention._prune_one(p, CUTOFF)
    assert opened and all(f.closed for f in opened)


def test_stale_temp_files_are_removed_and_fresh_ones_kept(logs):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text(_line(1, event="keep"))
    stale = p.parent / (p.name + ".abc123.tmp")
    fresh = p.parent / (p.name + ".def456.tmp")
    other = p.parent / "other.jsonl.zzz.tmp"
    for f in (stale, fresh, other):
        f.write_text("x")
    old = time.time() - 2 * 86400
    os.utime(stale, (old, old))
    os.utime(other, (old, old))
    retention.prune_event_logs(NOW)
    assert not stale.exists()
    assert fresh.exists() and other.exists()
