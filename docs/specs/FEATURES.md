# Feature Specifications (`REQ-XXX`) — `simply_ip_exporter`

Normative black-box functional and security requirements for `simply_ip_exporter`. Every active `REQ-XXX` identifier must be covered by tagged automated black-box tests (`tests_blackbox/`) and enforced by `scripts/verify_req_traceability.sh`.

---

## 1. Service Health, Authentication & Request Safety

### REQ-001 Unauthenticated Liveness and Readiness Probes
The HTTP service shall expose `GET /health` and `GET /healthz` returning HTTP `200 OK` with `{"status":"ok","service":"simply_ip_exporter"}`, and `GET /ready` and `GET /readyz` returning HTTP `200 OK` with `{"status":"ready"}` without authentication.

```gherkin
Given the daemon is started and connected to its configuration DB with Master pinned
When an unauthenticated caller requests GET /health, GET /healthz, GET /ready, and GET /readyz
Then /health and /healthz return HTTP 200 with status="ok" and service="simply_ip_exporter"
And /ready and /readyz return HTTP 200 with status="ready"
```

### REQ-002 Canonical Authentication, Anti-Replay, Bound-IPs & Strict JSON Parsing
All `/api/*` admin routes shall enforce `CANONICAL_V1` HMAC-SHA256 signatures (`<METHOD>\n<PATH_AND_QUERY>\n<TIMESTAMP>\n<RAW_BODY>`), reject missing keys, stale timestamps, and replayed signatures with `401 Unauthorized`, enforce per-key `bound_ips` behind `TRUSTED_PROXIES` with `403 Forbidden`, and reject unknown JSON fields (`#[serde(deny_unknown_fields)]`) with `400 Bad Request` / `422 Unprocessable Entity`.

```gherkin
Given a signed Master request using CANONICAL_V1 headers
When a caller omits signatures, sends a stale X-Timestamp, or replays a previously accepted signature
Then the server rejects the request with HTTP 401
When a key restricted to bound_ips="127.0.0.1/32" receives a request via TRUSTED_PROXIES with X-Forwarded-For: 198.51.100.10
Then the server rejects the request with HTTP 403
When an authenticated request sends an unknown JSON field in POST /api/keys
Then the server rejects the payload with HTTP 400 or 422
```

---

## 2. RBAC Hierarchy, API Keys & Vault Group Scoping

### REQ-003 Master Immutability & Two-Tier RBAC Scoping
The unique bootstrapped Master key shall refuse modification of its `name` / privileges, rotation, secret rotation, and deletion (`403 Forbidden` while allowing `bound_ips` edits), forbid setting `is_master` via the API, and enforce non-Master privilege boundaries on admin-only key, settings, and audit routes (`403 Forbidden`).

```gherkin
Given the bootstrapped Master key and a Daughter key
When Master attempts PUT rename, rotate, rotate-secret, or DELETE on itself
Then every lifecycle/rename action fails with HTTP 403 while PUT bound_ips succeeds
When a Daughter key calls GET /api/keys, GET /api/settings, or GET /api/audit-logs
Then the server refuses with HTTP 403 Forbidden
```

### REQ-004 API Key Lifecycle & Transactional Ownership Reassignment
Master callers shall list (`GET /api/keys`), create (`POST /api/keys` returning flattened `{id, api_key, signing_secret, ...}`), update (`PUT /api/keys/{id}`), rotate keys (`POST /api/keys/{id}/rotate`) and secrets (`POST /api/keys/{id}/rotate-secret`) invalidating old credentials immediately, and enforce `409 Conflict` owned-endpoint inventory on `DELETE /api/keys/{id}` unless `?reassign_to=<key_id>` is supplied.

```gherkin
Given an authenticated Master key managing a Daughter key owning an endpoint
When Master updates the Daughter key, rotates its credentials, and deletes it without ?reassign_to
Then old credentials return 401 immediately and bare DELETE returns 409 Conflict listing owned endpoints
When Master deletes the Daughter key with ?reassign_to=<master_id>
Then deletion succeeds and endpoint ownership moves transactionally to the target key
```

### REQ-005 Vault Group Discovery & Per-Key Group Permissions
Master callers shall discover upstream Vault groups (`GET /api/vault-groups`) and grant/list/revoke per-key Vault group access (`POST /api/keys/{id}/groups`, `GET /api/keys/{id}/groups`, `DELETE /api/keys/{id}/groups/{permission_id}`), while Daughter keys inspect their own grants via `GET /api/keys/{self_id}/groups` and are refused (`403 Forbidden`) on `GET /api/vault-groups` or when attempting to create/update an endpoint targeting an ungranted group.

```gherkin
Given upstream Vault groups Main_Ban and Extra_Ban
When Master grants only Main_Ban to a Daughter key
Then GET /api/keys/{daughter_id}/groups for Daughter lists only Main_Ban while GET /api/vault-groups is forbidden (403)
And Daughter attempting POST /api/endpoints targeting Extra_Ban is rejected with HTTP 403
```

---

## 3. Endpoints, Public Tokenized Feeds, Aggregation & Resilience

### REQ-006 Endpoint CRUD, Ownership Isolation & Reassignment
Authorized keys shall create (`POST /api/endpoints` returning `token_secret` and `feed_path`), list (`GET /api/endpoints`), update (`PUT /api/endpoints/{id}`), and delete (`DELETE /api/endpoints/{id}`) endpoints, isolate Daughter keys from modifying/deleting another owner's endpoints (`403` / `404`), and support Master ownership transfer (`PUT /api/endpoints/{id}/owner`).

```gherkin
Given two Daughter keys authorized on the same Vault group
When Daughter A creates an endpoint via POST /api/endpoints
Then Daughter B cannot update or delete Daughter A's endpoint
And Master can reassign endpoint ownership via PUT /api/endpoints/{id}/owner
```

### REQ-007 Public Tokenized Feed Serving & Contiguous CIDR Aggregation
Unauthenticated `GET /feed/v1/{token_secret}/list.txt` requests shall return `text/plain` sorted aggregated entries (e.g. contiguous/overlapping IPv4 CIDRs merged by `ipnet::IpNet::aggregate`), while unknown or invalid tokens return `404 Not Found` and every API-key auth header is ignored cleanly.

```gherkin
Given an endpoint synced with contiguous/overlapping CIDRs from Vault (e.g. 203.0.113.0/25 and 203.0.113.128/25 -> 203.0.113.0/24)
When an unauthenticated client fetches GET /feed/v1/{token_secret}/list.txt
Then HTTP 200 text/plain returns the aggregated CIDR list
And GET /feed/v1/unknown-token/list.txt returns HTTP 404
```

### REQ-008 Feed Filtering (`RFC 1918`, `Bogons`, `Loopback`) & Live Hot-Reload
Each endpoint's `filter_rfc1918`, `filter_bogons`, and `filter_loopback` booleans shall filter matching addresses out of `GET /feed/v1/{token_secret}/list.txt`, and toggling filters via `PUT /api/endpoints/{id}` shall apply on the next feed fetch without restarting the daemon.

```gherkin
Given an endpoint initially created with filter_rfc1918=true and filter_bogons=true
When GET /feed/v1/{token_secret}/list.txt is fetched
Then RFC1918 and bogon records are excluded while valid public IPs remain
When PUT /api/endpoints/{id} flips filter_rfc1918=false
Then the very next GET /feed/v1/{token_secret}/list.txt includes the RFC1918 record without daemon restart
```

### REQ-009 Feed Conditional `ETag`/`304` & Client `bound_ips` Enforcement
Public feed responses shall include a strong `ETag` header and return `304 Not Modified` when `If-None-Match` matches; when `bound_ips` is configured on an endpoint, requests from disallowed forwarded IPs (behind `TRUSTED_PROXIES`) shall fail with `403 Forbidden`.

```gherkin
Given an endpoint restricted to bound_ips="127.0.0.1/32,10.10.0.0/16"
When a client in range sends GET /feed/v1/{token_secret}/list.txt
Then HTTP 200 returns an ETag and repeating with If-None-Match yields HTTP 304 Not Modified
When a trusted proxy forwards X-Forwarded-For: 198.51.100.77 outside bound_ips
Then GET /feed/v1/{token_secret}/list.txt returns HTTP 403 Forbidden
```

### REQ-010 Differential Tombstone Sync & Vault-Outage Cache Resilience
Background/triggered sync shall propagate Vault soft-deletes (`since=<ts>&include_deleted=true`, `is_deleted=true`) out of the feed cache, and keep serving the last-known-good cached feed when `simply_ip_vault` becomes unreachable.

```gherkin
Given a populated endpoint cache served from Vault
When Vault soft-deletes a record with is_deleted=true on differential sync
Then the removed IP disappears cleanly from GET /feed/v1/{token_secret}/list.txt
When Vault subsequently goes offline
Then GET /feed/v1/{token_secret}/list.txt continues serving HTTP 200 with the cached IPs
```

---

## 4. Master Observability & Audit Trail

### REQ-011 Master Runtime Settings Introspection
Master callers (`GET /api/settings`) shall retrieve non-secret runtime metadata (Vault URL/config flags, TTL defaults, cache metrics, encryption status) without exposing signing secrets or `EXPORTER_ENCRYPTION_KEY`, whereas Daughter keys receive `403 Forbidden`.

```gherkin
Given authenticated Master and Daughter keys
When Master calls GET /api/settings
Then HTTP 200 returns settings JSON without secret keys
When Daughter calls GET /api/settings
Then HTTP 403 Forbidden is returned
```

### REQ-012 Master Audit Log Trail & Queries
Master callers (`GET /api/audit-logs`) shall query immutable administrative audit events with filters/pagination (`action`, `limit`, `offset`, `since`, `until`), whereas Daughter keys receive `403 Forbidden`.

```gherkin
Given key and endpoint mutations performed against the API
When Master queries GET /api/audit-logs?limit=25
Then matching attributed audit entries are returned
When Daughter queries GET /api/audit-logs
Then HTTP 403 Forbidden is returned
```

---

## 5. Admin WebUI (Breeze Dark Parity)

### REQ-013 Admin WebUI Login, Reverse-Proxy Subpath Signing, Role Tabs & `.identity-pill`
The Vanilla HTML/CSS/JS SPA at `/` shall sign requests with `CANONICAL_V1`, display `#login-error` on bad credentials, support `#login-api-base` path overrides, render `#current-key-tier` using `.identity-pill` (`identity-pill-master` / `identity-pill-daughter` + `.identity-pill-dot` + `.identity-pill-name`), and keep Master-only tabs (`#keys-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`) hidden for Daughter keys.

```gherkin
Given the Admin SPA loaded at / in headless Chromium
When invalid credentials submit #login-form
Then #login-error displays visibly without uncaught page errors
When a Daughter key logs in vs Master
Then Master-only tabs remain hidden for Daughter and visible for Master
And #current-key-tier renders with class .identity-pill
```

### REQ-014 Breeze Dark Elevated Surfaces, Opacity-Only `fadeIn` & Responsive Layout
`.login-card` and `.modal-card` shall use Breeze Dark elevated surface `#383e45` with `#565b63` borders, `@keyframes fadeIn` shall animate opacity only (no `transform`), `.container` shall span up to `min(2400px, 96vw)`, and desktop (`1440x900`) and mobile (`390x844`) viewports shall produce zero console errors and zero horizontal overflow.

```gherkin
Given an authenticated Master session in headless Chromium
When CSS rules and computed styles on .login-card, .modal-card, and .container are inspected across 1440x900 and 390x844
Then elevated cards use rgb(56, 62, 69) and border rgb(86, 91, 99)
And @keyframes fadeIn animates opacity without transform
And document.documentElement.scrollWidth <= window.innerWidth with zero console/page errors
```
