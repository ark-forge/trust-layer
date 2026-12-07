"""Tests for visitor attribution (is_external classification; /v1/track/event is removed)."""

import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client():
    from trust_layer.app import app
    return TestClient(app)


def _read_conversion_events(tmp_path) -> list:
    log = tmp_path / "data" / "conversion_events.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


class TestClassifyVisitor:
    def test_internal_ip_shareholder(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("90.105.196.22", "", "Mozilla/5.0")
        assert result["is_external"] is False
        assert result["source_type"] == "internal"

    def test_internal_ip_server(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("57.131.27.61", "", "Mozilla/5.0")
        assert result["is_external"] is False
        assert result["source_type"] == "internal"

    def test_internal_ip_localhost(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("127.0.0.1", "", "Mozilla/5.0")
        assert result["is_external"] is False
        assert result["source_type"] == "internal"

    def test_bot_user_agent_curl(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("8.8.8.8", "", "curl/7.88.1")
        assert result["is_external"] is False
        assert result["source_type"] == "bot"

    def test_bot_user_agent_python_requests(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("8.8.8.8", "", "python-requests/2.31.0")
        assert result["is_external"] is False
        assert result["source_type"] == "bot"

    def test_bot_user_agent_spider(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("8.8.8.8", "", "Googlebot/2.1")
        assert result["is_external"] is False
        assert result["source_type"] == "bot"

    def test_external_with_google_referer(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("203.0.113.5", "https://www.google.com/search?q=trust+layer", "Mozilla/5.0")
        assert result["is_external"] is True
        assert result["source_type"] == "organic"
        assert result["referer_domain"] == "www.google.com"

    def test_external_direct_no_referer(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("203.0.113.5", "", "Mozilla/5.0")
        assert result["is_external"] is True
        assert result["source_type"] == "direct"

    def test_external_with_internal_referer(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("203.0.113.5", "https://arkforge.tech/en/pricing.html", "Mozilla/5.0")
        assert result["is_external"] is True
        assert result["source_type"] == "direct"

    def test_internal_ip_takes_precedence_over_external_referer(self):
        from trust_layer.app import _classify_visitor
        result = _classify_visitor("90.105.196.22", "https://www.google.com/", "Mozilla/5.0")
        assert result["is_external"] is False
        assert result["source_type"] == "internal"


class TestTrackEventRemoved:
    def test_track_event_route_is_gone_and_writes_nothing(self, client, tmp_path):
        resp = client.post(
            "/v1/track/event",
            json={"event": "pricing_page_view"},
            headers={"x-real-ip": "203.0.113.42"},
        )
        assert resp.status_code in (404, 405)
        assert _read_conversion_events(tmp_path) == []


class TestIsExternalGuardForcesTestMode:
    """Verify that non-external visitors (internal IP, bot) are forced to test mode in checkout endpoints."""

    def test_setup_internal_ip_forces_test_mode(self, client, monkeypatch):
        from unittest.mock import MagicMock, patch

        import trust_layer.app as app_mod
        monkeypatch.setattr(app_mod, "STRIPE_TEST_KEY", "sk_test_fake")
        monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID_TEST", "price_test_pro")

        mock_customer = MagicMock()
        mock_customer.id = "cus_test_internal"
        mock_list = MagicMock()
        mock_list.data = []
        mock_session = MagicMock()
        mock_session.url = "https://checkout.stripe.com/pay/cs_test"
        mock_session.id = "cs_test"

        with patch("stripe.Customer.list", return_value=mock_list), \
             patch("stripe.Customer.create", return_value=mock_customer) as mock_create, \
             patch("stripe.checkout.Session.create", return_value=mock_session) as mock_checkout:
            r = client.post("/v1/keys/setup", json={
                "email": "real-user@gmail.com",
            }, headers={"x-real-ip": "57.131.27.61"})

        assert r.status_code == 200
        assert mock_create.call_args.kwargs["api_key"] == "sk_test_fake"
        assert mock_checkout.call_args.kwargs["metadata"]["stripe_mode"] == "test"

    def test_setup_bot_ua_keeps_live_mode(self, client, monkeypatch):
        """Bot-like UAs (python-requests, curl) should NOT be forced to test mode —
        real SDK users would be silently blocked from paying. Rate-limiting protects against abuse."""
        from unittest.mock import MagicMock, patch

        import trust_layer.app as app_mod
        monkeypatch.setattr(app_mod, "STRIPE_TEST_KEY", "sk_test_fake")
        monkeypatch.setattr(app_mod, "STRIPE_LIVE_KEY", "sk_live_fake")
        monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID", "price_live_pro")
        monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID_TEST", "price_test_pro")

        mock_customer = MagicMock()
        mock_customer.id = "cus_live_sdk"
        mock_list = MagicMock()
        mock_list.data = []
        mock_session = MagicMock()
        mock_session.url = "https://checkout.stripe.com/pay/cs_live"
        mock_session.id = "cs_live"

        with patch("stripe.Customer.list", return_value=mock_list), \
             patch("stripe.Customer.create", return_value=mock_customer) as mock_create, \
             patch("stripe.checkout.Session.create", return_value=mock_session) as mock_checkout:
            r = client.post("/v1/keys/setup", json={
                "email": "real-user@gmail.com",
            }, headers={"user-agent": "python-requests/2.31.0", "x-real-ip": "8.8.8.8"})

        assert r.status_code == 200
        assert mock_create.call_args.kwargs["api_key"] == "sk_live_fake"
        assert mock_checkout.call_args.kwargs["metadata"]["stripe_mode"] == "live"

    def test_trial_bot_ua_keeps_live_mode(self, client, monkeypatch):
        """Same bot-UA live-mode behavior must hold for /v1/keys/trial."""
        from unittest.mock import MagicMock, patch

        import trust_layer.app as app_mod
        monkeypatch.setattr(app_mod, "STRIPE_TEST_KEY", "sk_test_fake")
        monkeypatch.setattr(app_mod, "STRIPE_LIVE_KEY", "sk_live_fake")
        monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID", "price_live_pro")
        monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID_TEST", "price_test_pro")

        mock_customer = MagicMock()
        mock_customer.id = "cus_live_trial"
        mock_list = MagicMock()
        mock_list.data = []
        mock_session = MagicMock()
        mock_session.url = "https://checkout.stripe.com/pay/cs_live_trial"
        mock_session.id = "cs_live_trial"

        with patch("trust_layer.app.find_active_trial_by_email", return_value=None), \
             patch("trust_layer.app.create_trial_key", return_value="tl_trial_fake"), \
             patch("trust_layer.keys.load_api_keys", return_value={"tl_trial_fake": {"trial_ends": "2026-06-01"}}), \
             patch("stripe.Customer.list", return_value=mock_list), \
             patch("stripe.Customer.create", return_value=mock_customer) as mock_create, \
             patch("stripe.checkout.Session.create", return_value=mock_session) as mock_checkout:
            r = client.post("/v1/keys/trial", json={
                "email": "sdk-user@company.com",
            }, headers={"user-agent": "python-requests/2.31.0", "x-real-ip": "8.8.8.8"})

        assert r.status_code == 200
        assert mock_create.call_args.kwargs["api_key"] == "sk_live_fake"
        assert mock_checkout.call_args.kwargs["metadata"]["stripe_mode"] == "live"
