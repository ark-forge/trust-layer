# ArkForge Trust Layer

**Cryptographic proof of what your agent executed.** Every API call through ArkForge produces an immutable, signed, timestamped receipt — verifiable by anyone, forever.

Not a log. Not a trace. A proof.

```bash
# One curl. Instant. No card required.
curl -X POST https://trust.arkforge.tech/v1/keys/free-signup \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com"}'
# → 202 {"status": "pending_confirmation"}  (confirm your address from the email; the key is sent by email only)
```

[![Live](https://img.shields.io/badge/live-arkforge.tech-green)](https://trust.arkforge.tech/v1/health)
[![Free Tier](https://img.shields.io/badge/Free_Tier-500_proofs%2Fmo-green)](https://arkforge.tech/en/pro-signup.html?utm_source=github&utm_medium=readme&utm_campaign=trust_layer)
[![Spec](https://img.shields.io/badge/proof--spec-open-blue)](https://github.com/ark-forge/proof-spec)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

---

## Why ArkForge

When an agent calls an API, pays a provider, or executes a task on your behalf — what proof do you have?

Internal logs are mutable. Your agent can rewrite them. Your provider can deny delivery. In regulated environments (AI Act, DORA, NIS2), "the system said so" is not evidence.

ArkForge certifies the exact request sent, the exact response received, the payment made, and the exact moment it happened — bound in a cryptographic chain hash, signed with Ed25519, timestamped via RFC 3161, and anchored in Sigstore Rekor. **No field can be altered after the fact without breaking the proof.**

### Why not just use CloudTrail / a SIEM?

Cloud audit logs (CloudTrail, Azure Monitor, etc.) are controlled by the same party that generated the event. They prove nothing to a third party. A SIEM aggregates your own logs — it doesn't produce independent evidence.

ArkForge is a **neutral proxy**: it sits between your agent and any upstream API, records the exchange from the outside, signs it with its own key, and registers it in a public append-only log. Neither party controls the proof.

---

## How it works

```
Agent  →  POST /v1/proxy  →  ArkForge  →  Upstream API
                                ↓
                  Per-field commitments
                  → Merkle chain hash
                     Ed25519 signature
                     RFC 3161 timestamp    ⎫ once per batch,
                     Sigstore Rekor anchor ⎭ on the batch root
                                ↓
                     Immutable proof JSON + public HTML page
```

**One call, three witnesses — two of them independent of ArkForge:**

| Witness | What it proves | Independent of ArkForge? |
|---------|---------------|--------------------------|
| Ed25519 Signature | The proof was issued by ArkForge | **No** — ArkForge is the signer |
| RFC 3161 Timestamp | The anchored hash existed at the claimed time | **Yes** — a third-party TSA signs it |
| Sigstore Rekor | The anchored hash is in a public append-only log | **Yes** — OpenSSF operates the log |

Only the last two are evidence against the issuer. Verify all three with
[`scripts/verify_proof.py`](scripts/verify_proof.py) (Python 3 + openssl, no other
dependency); see [Verify a proof](docs/user-guide.md#verify-a-proof) for the manual steps.

Proofs are anchored **per batch**: chain hashes accumulate for up to 100 proofs or 10 minutes,
and one timestamp plus one Rekor entry cover the batch's Merkle root. Each proof carries its
own inclusion proof down from that root, so it verifies on its own. Until its batch closes a
proof has no external anchor and says so — `batch_anchor.status: "pending"`.

See a live proof: [example transaction](https://trust.arkforge.tech/v1/proof/prf_20260303_161853_4d0904)

---

## Get started in 60 seconds

### Step 1 — Free API key (no card)

```bash
curl -X POST https://trust.arkforge.tech/v1/keys/free-signup \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com"}'
# → 202 {"status": "pending_confirmation"}  (confirm your address from the email; the key is sent by email only)
```

### Step 2 — Make a certified API call

```bash
curl -X POST https://trust.arkforge.tech/v1/proxy \
  -H "X-Api-Key: mcp_free_xxxx..." \
  -H "Content-Type: application/json" \
  -d '{
    "target": "https://api.example.com/v1/run",
    "payload": {"task": "analyze", "text": "hello"}
  }'
```

ArkForge forwards your request, fingerprints the exchange (SHA-256), signs it (Ed25519), and returns the result with a proof.

### Step 3 — Verify

```bash
curl https://trust.arkforge.tech/v1/proof/prf_20260227_110211_a27069
```

Or open it in a browser — every proof has a public HTML verification page with a color-coded badge.

---

## Use cases

### Machine payments (MPP / x402 / agentic billing)

Protocols like Stripe MPP, x402, and ACP let agents pay autonomously for services. ArkForge adds the missing layer: **who authorized the payment, and how to prove it**.

When an agent charges a card or transfers stablecoins autonomously, "the agent did it" is not a compliance answer. PSD2, AML, and the EU AI Act require a verifiable authorization chain — which agent version, which prompt was active, which principal approved the spend. ArkForge certifies that chain at the moment of execution, before the payment settles.

```
Agent → authorize payment decision → ArkForge certifies (agent version + prompt hash + decision)
                                          ↓
                              Stripe MPP / x402 / ACP → provider
                                          ↓
                              Proof: authorization + payment receipt + timestamp (tamper-proof)
```

### Agent paying a provider

An autonomous agent calls a third-party API and pays for the service. ArkForge certifies the transaction: the exact request, the exact response, the payment evidence, and the timestamp — all bound in one cryptographic proof. The provider cannot deny delivery. The agent cannot deny the request.

```
Agent → POST /v1/proxy (with payment receipt URL) → ArkForge → Provider API
                                                          ↓
                                             Proof: request + response + receipt hash + timestamp
```

### MCP tool call certification

[Model Context Protocol (MCP)](https://modelcontextprotocol.io) is becoming the standard for connecting AI agents to tools and external services. Every `tools/call` is a real-world action — but MCP has no built-in auditability. ArkForge fills that gap.

Route your MCP server's outbound calls through the Trust Layer proxy. Each tool call produces a signed, timestamped receipt — an **Agent Action Receipt (AAR)** — independently verifiable by your client, your auditor, or a regulator.

```
Claude / agent
     │ tools/call
     ▼
MCP Server  →  POST /v1/proxy  →  ArkForge  →  External API / service
                                      ↓
                         AAR: tool_name + args + result
                              + Ed25519 signature
                              + RFC 3161 timestamp
                              + Sigstore Rekor anchor
```

**What this gives you:**
- Proof that tool X was called with args Y and returned Z — not just a log entry
- Non-repudiation: the MCP server cannot later deny a call, the downstream service cannot deny delivery
- Portable receipts your client can verify without trusting your infrastructure

**One env var, zero SDK change:**

```bash
# Before: MCP server calls external APIs directly
EXTERNAL_API_URL=https://api.example.com

# After: route through Trust Layer
EXTERNAL_API_URL=https://trust.arkforge.tech/v1/proxy
ARKFORGE_API_KEY=mcp_pro_xxx...
ARKFORGE_TARGET=https://api.example.com
```

**Directly relevant to:** OWASP Top 10 for Agentic Applications 2026 (signed audit logs per tool call), EU AI Act Article 12 (logging for high-risk AI), DORA Article 11.

### Human auditing an agent

A team deploys an agent in production. The agent routes its LLM and API calls through ArkForge. The team gets a verifiable audit trail: which model, which exact prompt, what response, at what time, at what cost. Unlike internal logs, these proofs are signed and anchored — they cannot be altered after the fact.

```
Human client hires agent → agent routes all calls through ArkForge
                                         ↓
                            Immutable audit trail: model + prompt + response + timestamp + cost
                                         ↓
                            Human verifies: "here is exactly what my agent did"
```

**Directly relevant to:** DORA (Article 11 — ICT incident management), NIS2 (Article 21 — traceability), EU AI Act (Article 12 — logging obligations for high-risk AI systems).

---

## Features

### Core
- **Execution certification** — every API call produces a cryptographic proof of what was sent, received, and when. Immutable after creation.
- **Chain hash** — SHA-256 binding of request, response, payment, timestamp, buyer, and seller. Public formula, independently recomputable.
- **Ed25519 signature** — every proof signed by ArkForge's private key. Public key at `GET /v1/pubkey` and as a W3C DID Document at `GET /.well-known/did.json` (`did:web:trust.arkforge.tech`).
- **RFC 3161 timestamps** — certified via a pool of trusted timestamp authorities. First success wins; provider recorded per proof.
- **Sigstore Rekor** — chain hash registered in the Linux Foundation's append-only public transparency log.
- **Open proof spec** — deterministic format with test vectors. Any third party can verify a proof without ArkForge's code. [ark-forge/proof-spec](https://github.com/ark-forge/proof-spec)

### Payment evidence (Mode B)
- Attach a Stripe receipt URL to any proxy call. ArkForge fetches it directly from Stripe, hashes the raw content (SHA-256), and binds it to the proof. The receipt hash is what counts — it holds even if field parsing fails.
- **ArkForge does not intermediate this payment.** The proof records what it observed at the PSP.

### Agent identity
- Optional `X-Agent-Identity` / `X-Agent-Version` headers stored in every proof.
- Identity mismatch across calls is flagged: `identity_consistent: false`.
- Reputation score (0–100) computed deterministically from proof history. No ML, no reviews. [Formula](#reputation-score).

### Compliance reports
Generate framework-mapped compliance evidence from your certified proofs:

| Framework | Identifier | Scope |
|-----------|------------|-------|
| EU AI Act (Regulation 2024/1689) | `eu_ai_act` | Articles 9, 10, 13, 14, 17, 22 |
| ISO/IEC 42001:2023 | `iso_42001` | Clauses 6.1, 8.2, 8.4, 9.1, 9.2, 10.1 |
| NIST AI RMF 1.0 | `nist_ai_rmf` | GOVERN 1.1, MAP 1.1/5.2, MEASURE 1.1/2.5, MANAGE 1.3/4.1 |
| SOC 2 Readiness | `soc2_readiness` | CC6.1, CC6.7, CC7.2, PI1.1, PI1.2, A1.1 |

```bash
curl -X POST https://trust.arkforge.tech/v1/compliance-report \
  -H "X-Api-Key: mcp_xxx..." \
  -d '{"framework": "nist_ai_rmf", "date_from": "2026-01-01", "date_to": "2026-03-31"}'
```

> **SOC 2 note:** `soc2_readiness` produces readiness evidence, not a formal SOC 2 audit opinion. A Type II report requires an independent CPA firm accredited by the AICPA.

### Triptyque de la Preuve
Every transaction carries the ArkForge mark at three levels:

| Level | Where | For whom |
|-------|-------|----------|
| **Digital Stamp** | `_arkforge_attestation` in JSON body | Machines / agent-to-agent |
| **Ghost Stamp** | `X-ArkForge-*` response headers | API gateways, middleware, monitoring |
| **Visual Stamp** | Public HTML proof page with color badge | Humans, auditors, regulators |

---

## Plans

| Plan | Price | Monthly quota | Overage (opt-in) | TSA |
|------|-------|--------------|-----------------|-----|
| **Free** | Free | 500 proofs | Not available | FreeTSA → DigiCert → Sectigo |
| **Pro** | €29/month | 5,000 proofs | €0.01/proof (cap €5–€100) | FreeTSA → DigiCert → Sectigo |
| **Enterprise** | €149/month | 50,000 proofs | €0.005/proof (cap €5–€100) | FreeTSA → DigiCert → Sectigo |
| **Platform** | €599/month | 500,000 proofs | €0.002/proof (cap €5–€100) | **DigiCert → Sectigo** (FreeTSA skipped) |

API key prefix auto-selects plan, rate limits, and billing mode (`mcp_free_*` / `mcp_pro_*` / `mcp_ent_*` / `mcp_plat_*`). Overage billing is **disabled by default** — opt in explicitly at `POST /v1/keys/overage`.

Platform plan is designed for platforms and AI integrators embedding Trust Layer in their own products. It routes timestamps through DigiCert directly (WebTrust-certified, enterprise-grade) to handle burst workloads reliably.

For custom requirements (eIDAS-qualified timestamps, on-premise deployment): [contact@arkforge.tech](mailto:contact@arkforge.tech)

---

## API reference

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/v1/health` | Health check |
| `GET` | `/v1/pricing` | Plans and limits |
| `POST` | `/v1/proxy` | Certified proxy call |
| `POST` | `/v1/keys/free-signup` | Request a free API key (202, key sent by email after confirmation) |
| `POST` | `/v1/keys/setup` | Subscribe to Pro, Enterprise, or Platform (Stripe Checkout) |
| `POST` | `/v1/keys/portal` | Open Stripe Billing Portal |
| `POST` | `/v1/keys/overage` | Enable/disable overage billing |
| `GET` | `/v1/usage` | Usage stats and credit balance |
| `GET` | `/v1/proof/{proof_id}` | Retrieve proof (JSON or HTML) — includes `agent_identity`, `agent_identity_verified`, `did_resolution_status`, and `seller`; `buyer_fingerprint` omitted |
| `GET` | `/v1/proof/{proof_id}/full` | Full proof with payment details — API key + owner required |
| `GET` | `/v/{proof_id}` | Short URL — redirect to proof |
| `GET` | `/v1/proof/{proof_id}/tsr` | Download RFC 3161 timestamp file |
| `POST` | `/v1/credits/buy` | Buy prepaid overage credits |
| `GET` | `/v1/pubkey` | ArkForge's Ed25519 public key |
| `GET` | `/.well-known/did.json` | W3C DID Document (`did:web:trust.arkforge.tech`) |
| `GET` | `/v1/agent/{agent_id}/reputation` | Agent reputation score (0–100) |

### POST /v1/proxy — request body

```json
{
  "target": "https://api.example.com/endpoint",
  "method": "POST",
  "payload": {"task": "analyze"},
  "description": "optional label for the proof",

  // Optional: attach external payment evidence (Mode B)
  "provider_payment": {
    "type": "stripe",
    "receipt_url": "https://pay.stripe.com/receipts/payment/CAcaFwo..."
  },

  // Optional: forward headers to the target API
  "extra_headers": {
    "Authorization": "Bearer token",
    "Accept": "application/json"
  }
}
```

**Optional request headers:**

| Header | Description |
|--------|-------------|
| `X-Agent-Identity` | Agent's self-declared name |
| `X-Agent-Version` | Agent's version string |

### Proxy limits

| Limit | Value |
|-------|-------|
| Target protocol | HTTPS only |
| Payload format | JSON only |
| Response timeout | 120 seconds |
| Response hashed | 1 MB max (truncated) |
| `extra_headers` | Max 10, max 4096 chars per value |
| Monthly quota | 500 / 5,000 / 50,000 (Free / Pro / Enterprise) |

---

## Chain hash algorithm (spec 3.0)

The chain hash is the Merkle root of one commitment per chain field:

```
commitment(field) = SHA256(field_name || 0x00 || nonce || canonical_json(value))

fields: request_hash, response_hash, transaction_id, timestamp,
        buyer_fingerprint, seller
        [+ upstream_timestamp]      // if present in proof
        [+ receipt_content_hash]    // if provider_payment present

chain_hash = RFC 6962 Merkle root of those commitments, fields in sorted order
             leaf: SHA256(0x00 || commitment)
             node: SHA256(0x01 || left || right)
```

Each field gets its own fresh 32-byte nonce, drawn per proof. Canonical JSON is
`json.dumps(value, sort_keys=True, separators=(",", ":"))`.

This is what makes the chain hash verifiable by a third party: the public proof publishes
every commitment, so the anchored hash is recomputable without the transaction id or the
buyer fingerprint ever being exposed.

Those two are the only chain fields the public proof hides. The others are served in clear
next to their commitment: `hashes.request`, `hashes.response`, `timestamp`, `seller`,
`upstream_timestamp`, `receipt_content_hash`, and the identity block, which spec 3.1 opens
publicly. Two consequences:

- **`hashes.request` and `hashes.response` hide nothing from someone who can guess the
  input.** Each is the SHA-256 of the canonical JSON of the request (target, method, payload)
  or of the response body. When that input is predictable, such as a GET on a known URL or a
  yes/no answer, anyone can confirm it by hashing candidates, and two proofs of the same call
  carry the same value.
- **A third party cannot tie those clear values to the anchor.** Only the identity block's
  nonces are public, so a reader of the public proof cannot check that the `hashes.request`
  shown is the one that was committed. The proof owner can, and can prove it to anyone.

The proof owner can open any single field to a counterparty by handing over that field's
`(nonce, value)` pair. See [selective disclosure](docs/user-guide.md#selective-disclosure).

Proofs issued before spec 3.0 keep their own algorithm (concatenation up to 1.1, canonical
JSON of the values for 1.2 and 2.1); `spec_version` says which applies.

### Verify any proof in one command

```bash
curl -s https://trust.arkforge.tech/v1/proof/prf_... > proof.json

# the chain hash is the Merkle root of the published commitments — no field value needed
python3 - <<'PY'
import hashlib, json
p = json.load(open("proof.json"))
c = p["commitments"]
leaves = [hashlib.sha256(b"\x00" + bytes.fromhex(c[f].replace("sha256:", ""))).digest()
          for f in sorted(c)]
def mth(ls):
    if len(ls) == 1: return ls[0]
    k = 1
    while k * 2 < len(ls): k *= 2
    return hashlib.sha256(b"\x01" + mth(ls[:k]) + mth(ls[k:])).digest()
print("VERIFIED" if mth(leaves).hex() == p["hashes"]["chain"].replace("sha256:", "")
      else "TAMPERED")
PY
```

That only proves self-consistency. For the two witnesses ArkForge cannot forge — the RFC 3161
timestamp and the Sigstore Rekor entry on the batch root — run
[`scripts/verify_proof.py`](scripts/verify_proof.py).

**Current ArkForge public key:**
```
ed25519:ZLlGE0eN0eTNUE9vaK1tStf6AuoFUWqJBvqx7QgxfEY
```

---

## Reputation Score

Every agent gets a deterministic reputation score (0–100) based on proof history alone. No ML, no manual reviews.

```
score = floor(success_rate × confidence) − penalties
```

| Volume | Confidence |
|--------|-----------|
| 0–1 proofs | 0.60 (provisional) |
| 2–4 proofs | 0.75 |
| 5–19 proofs | 0.85 |
| 20+ proofs | 1.00 |

**Penalty:** −15 if the agent changed its declared `X-Agent-Identity` across calls.

The score is signed with ArkForge's Ed25519 key. Cached 1 hour, recomputed lazily.

```bash
curl https://trust.arkforge.tech/v1/agent/{agent_id}/reputation
```

---

## Self-hosting

> Self-hosted instances provide cryptographic integrity but carry no independent third-party attestation. For proofs verifiable by external parties, use the hosted service at [arkforge.tech/trust](https://arkforge.tech/trust?utm_source=github_readme&utm_medium=referral).

```bash
git clone https://github.com/ark-forge/trust-layer.git
cd trust-layer
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[test]"

cp .env.example .env
# Configure STRIPE_LIVE_SECRET_KEY, RESEND API key, etc.

uvicorn trust_layer.app:app --host 127.0.0.1 --port 8100
pytest tests/ -v
```

### Key environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `TRUST_LAYER_BASE_URL` | Yes | Public base URL (e.g. `https://trust.arkforge.tech`) |
| `STRIPE_LIVE_SECRET_KEY` | Yes | Stripe live secret key |
| `STRIPE_TL_WEBHOOK_SECRET` | Yes | Stripe webhook signing secret |
| `REDIS_URL` | No | Redis for atomic rate limiting (falls back to file lock if absent) |
| `KEYS_FERNET_KEY` | No | AES-128 key for `api_keys.json` encryption at rest |
| `TSA_PRIMARY_URL` | No | Override primary TSA endpoint (e.g. inject a QTSP endpoint for eIDAS compliance) |

Full variable reference: see `.env.example`.

### Production setup

**nginx:**
```nginx
location /trust/ {
    proxy_pass http://127.0.0.1:8100/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

**systemd:**
```ini
[Service]
User=arkforge
WorkingDirectory=/opt/trust-layer
EnvironmentFile=/opt/trust-layer/.env
ExecStart=/opt/trust-layer/.venv/bin/uvicorn trust_layer.app:app \
  --host 127.0.0.1 --port 8100 --workers 4
Restart=always
```

> Uvicorn **must** bind to `127.0.0.1`, not `0.0.0.0`. Verify: `ss -tlnp | grep 8100`

### Signing key

Auto-generated at `.signing_key.pem` on first run. **Back it up — losing it means existing proofs cannot be signature-verified.**

```bash
chmod 600 .signing_key.pem .env
```

---

## Security

- **SSRF protection** — private IP ranges, loopback, link-local, cloud IMDS (`169.254.x.x`) all blocked before DNS resolution. DNS rebinding guard re-checks resolved addresses.
- **Receipt fetching** — only whitelisted PSP domains (Stripe), HTTPS only, 500 KB max, 10s timeout.
- **Encryption at rest** — `api_keys.json` encrypted with AES-128 (Fernet). Proof files contain only SHA-256 hashes, never payload content.
- **Security smoke test** — 55 checks covering auth bypass, SSRF vectors, path traversal, webhook replay, input validation: `python3 scripts/security_smoke_test.py --url https://trust.arkforge.tech --key mcp_free_xxx`
- **CVE scanning** — `pip-audit` after any dependency update.

---

## Error codes

| Code | HTTP | Description |
|------|------|-------------|
| `invalid_api_key` | 401 | Missing, invalid, or inactive API key |
| `invalid_target` | 400 | Target is not HTTPS, or resolves to a private range |
| `invalid_request` | 400 | Missing field, invalid JSON, or malformed input |
| `invalid_plan` | 403 | Operation not available on this plan |
| `rate_limited` | 429 | Monthly quota exceeded (enable overage or wait for next month) |
| `overage_cap_reached` | 429 | Monthly overage cap reached |
| `insufficient_credits` | 402 | Credit balance too low — recharge at `/v1/credits/buy` |
| `proxy_timeout` | 504 | Upstream timed out (proof still issued) |
| `service_error` | 502 | Upstream returned an error (proof still issued) |
| `not_found` | 404 | Proof or resource not found |
| `internal_error` | 500 | Internal server error |

---

## Ecosystem

| Component | Description | Repo |
|-----------|-------------|------|
| **Trust Layer** | This repo — certifying proxy, billing, proof chain | [ark-forge/trust-layer](https://github.com/ark-forge/trust-layer) |
| **Proof Spec** | Open specification + test vectors | [ark-forge/proof-spec](https://github.com/ark-forge/proof-spec) |
| **MCP EU AI Act** | Compliance scanner — first service sold through ArkForge | [ark-forge/mcp-eu-ai-act](https://github.com/ark-forge/mcp-eu-ai-act) |
| **Agent Client** | Autonomous buyer — proof-of-concept non-human customer | [ark-forge/arkforge-agent-client](https://github.com/ark-forge/arkforge-agent-client) |
| **CEO CRM** | Contact lifecycle tracking (signup → active → dormant → reengaged) — feeds the autonomous CEO agent's cognitive loop. Postgres-backed, silent JSON fallback. | Internal |

### Listed in

- [TensorBlock/awesome-mcp-servers](https://github.com/TensorBlock/awesome-mcp-servers) — Security category (PR #184, merged March 2026)
- [OWASP Top 10 for LLM Applications](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/issues/802) — Contributing to Execution Integrity for Agentic AI

---

## Roadmap

See **[ROADMAP.md](ROADMAP.md)** — current focus: third-party provider onboarding (Phase 2), multi-PSP payment orchestration (Phase 3).

---

## Live deployment

[https://trust.arkforge.tech/v1/health](https://trust.arkforge.tech/v1/health)

Event logs (conversion, funnel, proof access, MCP scan pings) are purged daily to 12 months by
`trust_layer/retention.py`. Never rotate them with `copytruncate`: rotate by rename, taking `<log>.lock`.

## License

MIT — see [LICENSE](LICENSE).
