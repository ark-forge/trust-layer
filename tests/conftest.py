"""Shared fixtures for trust layer tests."""

import os
import tempfile
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

# Set test environment before importing anything
_tmpdir = tempfile.mkdtemp(prefix="trust_layer_test_")
os.environ["SETTINGS_ENV_PATH"] = "/dev/null"


@pytest.fixture(autouse=True)
def _isolate_data(tmp_path, monkeypatch):
    """Isolate all data paths to tmp_path for each test."""
    import trust_layer.config as cfg

    monkeypatch.setattr(cfg, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(cfg, "PROOFS_DIR", tmp_path / "proofs")
    monkeypatch.setattr(cfg, "API_KEYS_FILE", tmp_path / "data" / "api_keys.json")
    monkeypatch.setattr(cfg, "RATE_LIMITS_FILE", tmp_path / "data" / "rate_limits.json")
    monkeypatch.setattr(cfg, "IDEMPOTENCY_DIR", tmp_path / "data" / "idempotency")
    monkeypatch.setattr(cfg, "AGENTS_DIR", tmp_path / "data" / "agents")
    monkeypatch.setattr(cfg, "SERVICES_DIR", tmp_path / "data" / "services")
    monkeypatch.setattr(cfg, "BACKGROUND_TASKS_LOG", tmp_path / "data" / "background_tasks_log.jsonl")
    monkeypatch.setattr(cfg, "PROOF_ACCESS_LOG", tmp_path / "data" / "proof_access_log.jsonl")
    monkeypatch.setattr(cfg, "TRUST_LAYER_BASE_URL", "https://test.arkforge.fr")

    for d in ["data", "proofs", "data/idempotency", "data/agents", "data/services"]:
        (tmp_path / d).mkdir(parents=True, exist_ok=True)

    # Generate a test signing key for Ed25519 signature tests
    from trust_layer.crypto import generate_keypair, load_signing_key
    test_key_path = tmp_path / ".signing_key.pem"
    test_pubkey = generate_keypair(test_key_path)
    test_privkey = load_signing_key(test_key_path)
    monkeypatch.setattr(cfg, "_SIGNING_KEY", test_privkey)
    monkeypatch.setattr(cfg, "ARKFORGE_PUBLIC_KEY", test_pubkey)

    # Also patch the module-level imports in keys, rate_limit, proofs, proxy
    import trust_layer.keys as keys_mod
    import trust_layer.proofs as proofs_mod
    import trust_layer.proxy as proxy_mod
    import trust_layer.rate_limit as rl_mod

    monkeypatch.setattr(keys_mod, "API_KEYS_FILE", tmp_path / "data" / "api_keys.json")
    monkeypatch.setattr(rl_mod, "RATE_LIMITS_FILE", tmp_path / "data" / "rate_limits.json")
    monkeypatch.setattr(proofs_mod, "PROOFS_DIR", tmp_path / "proofs")
    monkeypatch.setattr(proxy_mod, "IDEMPOTENCY_DIR", tmp_path / "data" / "idempotency")
    monkeypatch.setattr(proxy_mod, "AGENTS_DIR", tmp_path / "data" / "agents")
    monkeypatch.setattr(proxy_mod, "SERVICES_DIR", tmp_path / "data" / "services")
    monkeypatch.setattr(proxy_mod, "TRUST_LAYER_BASE_URL", "https://test.arkforge.fr")
    monkeypatch.setattr(proxy_mod, "BACKGROUND_TASKS_LOG", tmp_path / "data" / "background_tasks_log.jsonl")

    # Batch anchoring — isolate the pending batch state and the batch records
    import trust_layer.batch_anchor as batch_mod
    monkeypatch.setattr(batch_mod, "BATCHES_DIR", tmp_path / "data" / "batches")
    monkeypatch.setattr(batch_mod, "PENDING_FILE", tmp_path / "data" / "batches" / "pending.json")
    monkeypatch.setattr(batch_mod, "CLOSING_DIR", tmp_path / "data" / "batches" / "closing")
    monkeypatch.setattr(batch_mod, "PROOFS_DIR", tmp_path / "proofs")

    # Patch credits module
    import trust_layer.credits as credits_mod
    monkeypatch.setattr(credits_mod, "API_KEYS_FILE", tmp_path / "data" / "api_keys.json")
    monkeypatch.setattr(credits_mod, "CREDIT_TRANSACTIONS_LOG", tmp_path / "data" / "credit_transactions.jsonl")

    import trust_layer.app as app_mod
    monkeypatch.setattr(app_mod, "TRUST_LAYER_BASE_URL", "https://test.arkforge.fr")
    monkeypatch.setattr(app_mod, "PROOF_ACCESS_LOG", tmp_path / "data" / "proof_access_log.jsonl")
    monkeypatch.setattr(app_mod, "WEBHOOK_IDEMPOTENCY_FILE", tmp_path / "data" / "webhook_idempotency.jsonl")
    monkeypatch.setattr(app_mod, "FUNNEL_EVENTS_LOG", tmp_path / "data" / "funnel_events.jsonl")
    monkeypatch.setattr(app_mod, "CONVERSION_EVENTS_LOG", tmp_path / "data" / "conversion_events.jsonl")

    # DNS rebinding mock — prevent real DNS resolution in proxy tests
    monkeypatch.setattr(proxy_mod, "_check_no_private_dns", AsyncMock(return_value=None))

    # MX validation mock — skip real DNS lookups in tests
    monkeypatch.setattr(app_mod, "_verify_mx", lambda domain: True)

    # Rekor — isolate to prevent real network calls in tests
    import trust_layer.rekor as rekor_mod
    monkeypatch.setattr(rekor_mod, "REKOR_URL", "https://rekor.test.internal")

    # Redis isolation — force fallback JSON pour tous les tests existants.
    # Les tests Redis-spécifiques mockent get_redis() explicitement.
    import trust_layer.redis_client as redis_mod
    monkeypatch.setattr(redis_mod, "_redis_client", None)
    monkeypatch.setattr(redis_mod, "_redis_checked", True)

    # Free-mode guards fail closed without Redis (free writes refused): give every
    # test a private fake Redis for the guard and metrics modules. Tests of the
    # Redis-down case patch get_redis() to None explicitly.
    import fakeredis

    import trust_layer.free_tier_guard as guard_mod
    import trust_layer.usage_metrics as metrics_mod
    _guard_redis = fakeredis.FakeRedis(server=fakeredis.FakeServer(), decode_responses=True)
    monkeypatch.setattr(guard_mod, "get_redis", lambda: _guard_redis)
    monkeypatch.setattr(metrics_mod, "get_redis", lambda: _guard_redis)

    # Email isolation — la vault charge smtp.password dans os.environ même si
    # SETTINGS_ENV_PATH=/dev/null. On neutralise _send_email au niveau du module
    # pour éviter tout envoi SMTP réel (Resend) pendant les tests.
    import trust_layer.email_notify as email_mod
    monkeypatch.setattr(email_mod, "_send_email", lambda *a, **kw: None)

    # send_admin_alert opens SMTP_SSL itself: no test may reach a mail server.
    def _no_smtp(*args, **kwargs):
        raise OSError("SMTP disabled in tests")
    monkeypatch.setattr(email_mod.smtplib, "SMTP_SSL", _no_smtp)

    # Paid plans default to on in tests; production sets the flag to false (routes answer 410).
    monkeypatch.delenv("TL_PAID_PLANS_ENABLED", raising=False)

    # --- Feature routers: assess + compliance ---
    monkeypatch.setattr(cfg, "MCP_BASELINES_DIR", tmp_path / "data" / "mcp_baselines")
    monkeypatch.setattr(cfg, "ASSESSMENTS_DIR", tmp_path / "data" / "assessments")
    monkeypatch.setattr(cfg, "PROOF_INDEX_FILE", tmp_path / "data" / "proof_index.jsonl")
    for _feat_dir in ["data/mcp_baselines", "data/assessments"]:
        (tmp_path / _feat_dir).mkdir(parents=True, exist_ok=True)

    import trust_layer.mcp_assess as assess_mod
    monkeypatch.setattr(assess_mod, "MCP_BASELINES_DIR", tmp_path / "data" / "mcp_baselines")
    monkeypatch.setattr(assess_mod, "ASSESSMENTS_DIR", tmp_path / "data" / "assessments")

    import trust_layer.routers.assess as assess_router_mod
    monkeypatch.setattr(assess_router_mod, "SCAN_EVENTS_LOG", tmp_path / "data" / "scan_events.jsonl")
    monkeypatch.setattr(assess_router_mod, "FUNNEL_EVENTS_LOG", tmp_path / "data" / "funnel_events.jsonl")

    import trust_layer.proof_index as pidx_mod
    monkeypatch.setattr(pidx_mod, "PROOF_INDEX_FILE", tmp_path / "data" / "proof_index.jsonl")
    # Reset proof_index singleton so each test gets a fresh File backend pointing to tmp_path
    monkeypatch.setattr(pidx_mod, "_index_backend", None)
    monkeypatch.setattr(pidx_mod, "_index_checked", False)


@pytest.fixture
def test_api_key(tmp_path):
    """Create a test API key and return (key, key_info)."""
    from trust_layer.keys import create_api_key
    key = create_api_key("cus_test123", "ref_test123", "test@example.com", test_mode=True)
    return key


@pytest.fixture
def mock_stripe_provider():
    """Return a mock payment provider that always succeeds."""
    from trust_layer.payments.base import ChargeResult
    provider = AsyncMock()
    provider.charge.return_value = ChargeResult(
        provider="stripe",
        transaction_id="pi_test_123456",
        amount=0.50,
        currency="eur",
        status="succeeded",
        receipt_url="https://pay.stripe.com/receipts/test",
    )
    provider.find_payment_method.return_value = "pm_test_123"
    return provider


@pytest.fixture
def client():
    """FastAPI test client."""
    from trust_layer.app import app
    return TestClient(app)


@pytest.fixture
def mailbox(monkeypatch):
    """Capture every mail handed to _send_email as {"to", "subject", "body"}."""
    import trust_layer.email_notify as email_mod
    sent: list[dict] = []
    monkeypatch.setattr(
        email_mod, "_send_email",
        lambda to, subject, body: sent.append({"to": to, "subject": subject, "body": body}),
    )
    return sent


@pytest.fixture
def signup_key(mailbox):
    """Return a callable that registers an address, confirms it from the mail, and returns the key.

    Needs TL_METRICS_SALT set and a Redis (the autouse fixture provides a fake one).
    """
    import re

    def _signup(client, email, path="/v1/keys/free-signup", headers=None, **extra):
        before = len(mailbox)
        r = client.post(path, json={"email": email, **extra}, headers=headers or {})
        assert r.status_code == 202, r.text
        mails = mailbox[before:]
        assert len(mails) == 1
        token = re.search(r"#token=([A-Za-z0-9_\-]+)", mails[0]["body"]).group(1)
        before = len(mailbox)
        c = client.post("/v1/register/confirm", json={"token": token}, headers=headers or {})
        assert c.status_code == 200, c.text
        key_mail = mailbox[before:]
        assert len(key_mail) == 1
        return re.search(r"Your API key: (\S+)", key_mail[0]["body"]).group(1)

    return _signup
