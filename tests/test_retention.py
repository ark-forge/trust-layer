"""Event-log retention: 12-month purge, legacy IP fingerprints, locking, no unsalted IP hash."""

import json
import threading
import time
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


def test_lock_times_out_instead_of_waiting_forever(logs, monkeypatch):
    p = logs["FUNNEL_EVENTS_LOG"]
    p.write_text("")
    with retention._locked(p):
        with pytest.raises(TimeoutError):
            with retention._locked(p, timeout=0.2):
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
