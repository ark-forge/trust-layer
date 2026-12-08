"""The API no longer sells Scanner Pro (it is sold on mcp.arkforge.tech).

/v1/keys/setup and /v1/keys/trial refuse product=scanner before any effect; the Stripe webhook
acknowledges and ignores scanner_* checkout sessions like any foreign session.
"""

from unittest.mock import MagicMock, patch

import pytest

HEADERS = {"user-agent": "Mozilla/5.0", "x-real-ip": "8.8.8.8"}
REFUSAL = "Scanner Pro is no longer sold here: see https://mcp.arkforge.tech/en/pricing.html"


@pytest.fixture
def stripe_test_mode(monkeypatch):
    import trust_layer.app as app_mod
    monkeypatch.setattr(app_mod, "_SETUP_RATE", {})
    monkeypatch.setattr(app_mod, "_SETUP_RATE_EMAIL", {})
    monkeypatch.setattr(app_mod, "STRIPE_TEST_KEY", "sk_test_fake")
    monkeypatch.setattr(app_mod, "STRIPE_PRO_PRICE_ID_TEST", "price_test_pro")


def _stripe_mocks():
    customers = MagicMock()
    customers.data = []
    customer = MagicMock()
    customer.id = "cus_fake"
    session = MagicMock()
    session.url = "https://checkout.stripe.com/pay/cs_fake"
    session.id = "cs_fake"
    return (
        patch("stripe.Customer.list", return_value=customers),
        patch("stripe.Customer.create", return_value=customer),
        patch("stripe.checkout.Session.create", return_value=session),
    )


@pytest.mark.parametrize("product", ["scanner", "SCANNER"])
def test_setup_rejects_scanner_product(client, stripe_test_mode, product):
    lst, create, checkout = _stripe_mocks()
    with lst as m_list, create as m_create, checkout as m_checkout:
        r = client.post("/v1/keys/setup", json={
            "email": "buyer@company.com", "product": product, "mode": "test",
        }, headers=HEADERS)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_request"
    assert r.json()["error"]["message"] == REFUSAL
    m_checkout.assert_not_called()
    m_create.assert_not_called()
    m_list.assert_not_called()


def test_setup_scanner_refusal_does_not_consume_rate_limit(client, stripe_test_mode):
    import trust_layer.app as app_mod
    for _ in range(5):
        r = client.post("/v1/keys/setup", json={
            "email": "buyer@company.com", "product": "scanner", "mode": "test",
        }, headers=HEADERS)
        assert r.status_code == 400
    assert app_mod._SETUP_RATE == {}
    assert app_mod._SETUP_RATE_EMAIL == {}


@pytest.mark.parametrize("product", ["scanner", "Scanner"])
def test_trial_rejects_scanner_product(client, stripe_test_mode, product):
    from trust_layer.keys import load_api_keys
    lst, create, checkout = _stripe_mocks()
    with lst as m_list, create as m_create, checkout as m_checkout, \
         patch("trust_layer.app.send_trial_welcome_email") as m_mail:
        r = client.post("/v1/keys/trial", json={
            "email": "trialist@company.com", "product": product,
        }, headers=HEADERS)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_request"
    assert r.json()["error"]["message"] == REFUSAL
    assert not any(v.get("email") == "trialist@company.com" for v in load_api_keys().values())
    m_list.assert_not_called()
    m_create.assert_not_called()
    m_checkout.assert_not_called()
    m_mail.assert_not_called()


def test_trial_trust_layer_still_creates_key(client, stripe_test_mode):
    from trust_layer.keys import load_api_keys
    lst, create, checkout = _stripe_mocks()
    with lst, create, checkout, patch("trust_layer.app.send_trial_welcome_email") as m_mail:
        r = client.post("/v1/keys/trial", json={
            "email": "trialist@company.com", "product": "trust_layer", "mode": "test",
        }, headers=HEADERS)
    assert r.status_code == 200
    assert any(v.get("email") == "trialist@company.com" for v in load_api_keys().values())
    m_mail.assert_called_once()


def test_setup_unknown_product_falls_back_to_trust_layer(client, stripe_test_mode):
    lst, create, checkout = _stripe_mocks()
    with lst, create, checkout as m_checkout:
        r = client.post("/v1/keys/setup", json={
            "email": "buyer@company.com", "product": "foo", "mode": "test",
        }, headers=HEADERS)
    assert r.status_code == 200
    kwargs = m_checkout.call_args.kwargs
    assert kwargs["metadata"]["product"] == "trust_layer_pro_subscription"
    assert kwargs["line_items"][0]["price"] == "price_test_pro"


def _scanner_session():
    return {
        "id": "cs_test_scanner_001",
        "customer": "cus_scanner_pro_test",
        "customer_details": {"email": "scanner_pro@test.com"},
        "payment_intent": None,
        "subscription": "sub_scanner_pro_001",
        "payment_status": "paid",
        "metadata": {
            "product": "scanner_pro_subscription",
            "email": "scanner_pro@test.com",
            "plan": "pro",
        },
    }


def _keys_of(email):
    from trust_layer.keys import load_api_keys
    return [k for k, v in load_api_keys().items() if v.get("email") == email]


def test_webhook_ignores_scanner_session(client, monkeypatch):
    import trust_layer.app as app_mod
    monkeypatch.setattr(app_mod, "STRIPE_WEBHOOK_SECRET_TEST", "whsec_test_fake")
    mock_event = MagicMock()
    mock_event.id = "evt_test_scanner_ignored_001"
    mock_event.type = "checkout.session.completed"
    mock_event.livemode = False
    mock_event.data.object.to_dict.return_value = _scanner_session()

    with patch("trust_layer.app.send_welcome_email") as m_free, \
         patch("trust_layer.app.send_welcome_email_pro") as m_pro, \
         patch("stripe.Webhook.construct_event", return_value=mock_event):
        r = client.post("/v1/webhooks/stripe", json={"id": "evt_test_scanner_ignored_001"},
                        headers={"Content-Type": "application/json"})

    assert r.status_code == 200
    assert r.json()["received"] is True
    assert _keys_of("scanner_pro@test.com") == []
    m_free.assert_not_called()
    m_pro.assert_not_called()


def test_process_stripe_event_direct_ignores_scanner_session(client):
    import trust_layer.app as app_mod
    with patch("trust_layer.app.send_welcome_email") as m_free, \
         patch("trust_layer.app.send_welcome_email_pro") as m_pro:
        app_mod._process_stripe_event("checkout.session.completed", _scanner_session(), True, "evt_direct_001")
    assert _keys_of("scanner_pro@test.com") == []
    m_free.assert_not_called()
    m_pro.assert_not_called()


def test_trial_scanner_refusal_does_not_consume_rate_limit(client, stripe_test_mode):
    import trust_layer.app as app_mod
    for _ in range(5):
        r = client.post("/v1/keys/trial", json={
            "email": "trialist@company.com", "product": "scanner",
        }, headers=HEADERS)
        assert r.status_code == 400
    assert app_mod._SETUP_RATE == {}
    assert app_mod._SETUP_RATE_EMAIL == {}


def test_process_stripe_event_ignores_scanner_session_before_any_stripe_call(client):
    import trust_layer.app as app_mod
    session = _scanner_session()
    session["customer_details"] = {}
    del session["metadata"]["email"]
    with patch("stripe.Customer.retrieve") as m_retrieve:
        app_mod._process_stripe_event("checkout.session.completed", session, True, "evt_direct_002")
    m_retrieve.assert_not_called()
