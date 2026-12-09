# shepherd

**Security without identification.** An identity-less (zero-knowledge) IAM, software firewall, API rate limiter, block-key generator, magic-link issuer and enhancing reverse-proxy gateway — one single-binary Go service built **exclusively with the standard library**.

MIT License · [Azzurro Technology Inc.](https://github.com/azzurrotech) · [github.com/azzurrotech/shepherd](https://github.com/azzurrotech/shepherd)

---

## What shepherd is

shepherd protects services at the edge **without ever knowing who you are**. There are no user accounts, no passwords, no PII and no identity database. Access is granted by *capabilities* — self-contained, HMAC-signed tokens that verify themselves against a server secret. The only thing shepherd persists about a key is an opaque random id (for bookkeeping/revocation), never the token itself.

```
            ┌────────────────────────── shepherd (single Go binary, stdlib only) ──────────────────────────┐
 client ──► │  request logger → security headers → firewall (IP/CIDR) → rate limiter (token bucket)        │
            │        │                                                                                    │
            │        ├─ /            card-based responsive dashboard (Go templates + vanilla JS)          │
            │        ├─ /api/v1/*    management API (bearer `shep.*` keys, admin scope)                  │
            │        ├─ /magic       single-use magic-link consumer (302 redirect)                       │
            │        ├─ /openapi.json  OpenAPI 3.0 contract                                              │
            │        └─ <prefix>/…   enhancing reverse-proxy gateway → upstream                         │
            └────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Feature set

| # | Component | What it does |
|---|-----------|--------------|
| 1 | **Identity-less (zero-knowledge) IAM** | `shep.<payload>.<hmac-sha256>` capability tokens with scopes (`admin`) and optional expiry. Verification is signature + expiry + revocation-list only; the server stores no key material and no identity. |
| 2 | **Software firewall** | Ordered IP/CIDR allow/deny rules evaluated per request (first match wins, configurable default). IPv4 + IPv6. |
| 3 | **API rate limiter** | Per-client token bucket (`requests_per_minute` sustained, `burst` capacity), keyed by peer IP or by access key. Returns `429` + `Retry-After`. |
| 4 | **Block-key generator** | Issue capability keys with scopes/TTL from the dashboard or API; **block** (revoke) or forget them by opaque id at any time. |
| 5 | **Magic-link issuer** | Single-use, expiring, HMAC-signed redirect URLs (`/magic?…`). Forgery-proof signature binds token+path+expiry; replay returns `410 Gone`. Open-redirect-safe path validation. |
| 6 | **Enhancing reverse-proxy gateway** | Prefix-routed `httputil.ReverseProxy` with injected `X-Request-Id`, `X-Forwarded-For/Proto`, bounded timeouts, JSON upstream-error responses and `X-Shepherd-Route` tagging. |
| 7 | **Card-based responsive dashboard** | Dependency-free UI (Go templates + hand-written CSS/JS) embedded in the binary: status, firewall, keys, magic links, gateway routes and docs cards. |
| 8 | **Declarative security configuration** | One strict JSON format (`shepherd.json`) drives *every* control; unknown fields are rejected. `shepherd --init` auto-generates a safe baseline plus a bootstrap admin key. |
| 9 | **OpenAPI contract** | OpenAPI 3.0 document at [openapi/openapi.json](openapi/openapi.json), served live at `/openapi.json`, MIT licensed. |
| 10 | **Security hardening** | Constant-time signature comparison, `crypto/rand` entropy, security headers (CSP, nosniff, DENY framing, referrer policy, optional HSTS), 1 MiB body limit, strict JSON decoding, redacted request logs, no CORS (same-origin only). See [SECURITY.md](SECURITY.md). |

## Quickstart

```sh
# build (Go ≥ 1.24, standard library only — no third-party modules)
go build -o shepherd .

# auto-generate configuration + bootstrap admin key
./shepherd --init          # writes shepherd.json (mode 0600), prints the key once

# run
./shepherd                 # → http://localhost:8080
```

Open <http://localhost:8080>, paste the bootstrap key into the **Access** card, and start generating keys, magic links and routes.

## Hosting

### Arch Linux / Ubuntu (from source)

```sh
# Arch: sudo pacman -S golang    |    Ubuntu: sudo apt install golang-go
git clone https://github.com/azzurrotech/shepherd.git && cd shepherd
go build -o bin/shepherd . && go test ./...
sudo useradd -r -s /usr/sbin/nologin shepherd
sudo mkdir -p /opt/shepherd /etc/shepherd
sudo cp bin/shepherd /opt/shepherd/
sudo cp systemd/shepherd.service /etc/systemd/system/   # adjust paths if needed
sudo systemctl daemon-reload && sudo systemctl enable --now shepherd
```

> `--init` must be run as the service user (or beforehand) so `/etc/shepherd/shepherd.json` is owned by `shepherd` with mode `0600`.

### Docker

```sh
docker build -t azzurrotech/shepherd .
# generate a config once, then:
docker run --rm -p 8080:8080 \
  -v "$(pwd)/shepherd.json":/app/shepherd.json:ro \
  azzurrotech/shepherd
```

The runtime image is `distroless/static` (no shell, non-root). State is in-memory by design; the config volume is read-only.

## Configuration format (`shepherd.json`)

A single strict JSON document — **this is the automatic configuration surface**: every security control below is expressed here, validated at boot, and unknown fields are rejected. `shepherd --init` generates it automatically; [shepherd.example.json](shepherd.example.json) shows a populated example.

| Field | Type / values | Default | Meaning |
|-------|---------------|---------|---------|
| `listen` | `host:port` | `":8080"` | Bind address. |
| `secret` | string ≥ 32 chars (base64url, 256-bit) | generated by `--init` | HMAC secret for keys & magic links. Never transmitted; file is written `0600`. |
| `firewall.default_action` | `allow` \| `deny` | `allow` | Verdict when no rule matches. |
| `firewall.rules[]` | `{action, network, comment?}` | `[]` | Ordered IP/CIDR rules; first match wins. |
| `rate_limit.requests_per_minute` | int ≥ 1 | `120` | Sustained tokens/minute per client. |
| `rate_limit.burst` | int ≥ 1 | `30` | Bucket capacity. |
| `rate_limit.keyed_by` | `ip` \| `key` | `ip` | Bucket identity: peer IP or bearer token. |
| `keys.default_ttl_hours` | int ≥ 1 | `72` | Default key lifetime when the API omits one. |
| `magic_links.ttl_seconds` | int ≥ 30 | `900` | Default magic-link lifetime. |
| `proxy_routes[]` | `{prefix, target}` | `[]` | Gateway routes; prefix must be `/…/`, target an http(s) URL. Reserved prefixes (`/api/`, `/static/`, `/magic`, `/openapi`, `/healthz`) are rejected. |
| `security_headers.strict_transport_security` | bool | `false` | Emit HSTS (enable only behind TLS). |
| `security_headers.content_security_policy` | CSP string | `default-src 'self'; frame-ancestors 'none'` | Response CSP for the dashboard. |

## API overview

Full contract: [openapi/openapi.json](openapi/openapi.json) (live at `/openapi.json`).

| Method & path | Auth | Purpose |
|---------------|------|---------|
| `GET /healthz` | — | Liveness. |
| `GET /openapi.json` | — | OpenAPI document. |
| `GET /magic?…` | — | Consume a magic link (302; 410 after use/expiry). |
| `GET /api/v1/status` | admin | Live status: keys, links, limiter, firewall, routes. |
| `POST /api/v1/keys` | admin | Generate a key `{scopes?, ttl_hours?, no_expiry?}` → 201 with the one-time token. |
| `GET /api/v1/keys` | admin | List key bookkeeping (ids, scopes, expiry, block state). |
| `POST /api/v1/keys/{id}/block` | admin | Revoke a key by opaque id. |
| `DELETE /api/v1/keys/{id}` | admin | Forget bookkeeping for an id. |
| `POST /api/v1/magic-links` | admin | Issue `{path, ttl_seconds?}` → 201 with the one-time URL. |
| `GET /api/v1/magic-links` | admin | List issued links (newest first). |

All `/api/v1` endpoints require `Authorization: Bearer shep.…` with the `admin` scope. JSON bodies are limited to 1 MiB and strictly decoded.

## Testing

Unit tests use only the standard library `testing` package (`go test`, `httptest`) — no external test frameworks:

```sh
go test ./...     # or: make test
```

Coverage includes: config parsing/validation/round-trip, key issue/verify/tamper/expiry/block/forget, firewall rule ordering & CIDR/IPv6 matching, token-bucket burst/refill, magic-link single-use/expiry/forgery/open-redirect rejection, and end-to-end HTTP behaviour (auth 401/403, 429 rate limiting, firewall 403, gateway proxying, security headers, secret-free logging).

## Project layout

```
main.go                  CLI: --init, -config, -tls-cert/-tls-key, -openapi, --version
internal/config/         strict JSON configuration format + validation
internal/authkeys/       zero-knowledge capability keys (issue/verify/block)
internal/firewall/       IP/CIDR firewall
internal/ratelimit/      per-client token-bucket limiter
internal/magiclink/      single-use magic-link issuer/consumer
internal/gateway/        enhancing reverse-proxy gateway
internal/server/         HTTP wiring: middleware chain + JSON API
internal/ui/             embedded card-based dashboard (templates + static)
openapi/openapi.json     OpenAPI 3.0 contract (served at /openapi.json)
systemd/shepherd.service hardened unit for Arch/Ubuntu
Dockerfile               multi-stage build → distroless runtime
```

## License

MIT — Copyright (c) 2026 Azzurro Technology Inc. See [LICENSE](LICENSE).
