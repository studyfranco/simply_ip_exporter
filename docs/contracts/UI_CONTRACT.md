# UI Contract — `simply_ip_exporter`

Normative specification for the Breeze Dark Vanilla HTML/CSS/JS SPA served from `static/`.
Implements `REQ-012`, `REQ-013`, and `REQ-014` from [../specs/FEATURES.md](../specs/FEATURES.md).

## 1. Visual System (KDE Plasma Breeze Dark Parity)

- **Elevated surfaces:**
  - `.login-card` and `.modal-card` render Breeze Dark elevated surface `#383e45` (`rgb(56, 62, 69)`) with `1px solid #565b63` (`rgb(86, 91, 99)`) borders.
  - `@keyframes fadeIn` animates `opacity` only (`from { opacity: 0; } to { opacity: 1; }`) with no `transform` shift so modal centering stays stable.
- **Wide responsive layout:**
  - `.container` expands up to `max-width: min(2400px, 96vw)` so the 8-column Endpoints table breathes on desktop monitors while mobile viewports (`390x844`) maintain zero horizontal overflow (`document.documentElement.scrollWidth <= window.innerWidth`).
- **Header Identity Pill (`#current-key-tier`):**
  - Rendered as `<span id="current-key-tier" class="identity-pill">` plus `.identity-pill-master`, `.identity-pill-parent`, or `.identity-pill-daughter`.
  - Contains `.identity-pill-dot`, uppercase role label (`MASTER` / `PARENT` / `DAUGHTER`), and `.identity-pill-name` (`me.name`), built strictly with DOM APIs (`createElement`, `textContent`, `replaceChildren`).

## 2. Subpath Safety & Reverse-Proxy Signing

- Requests stay relative to the current page so reverse proxies mounting the dashboard under a subpath (e.g. `/ip_exporter/`) work seamlessly, while `#login-api-base` lets operators override the server-seen pathname prefix signed by `CANONICAL_V1`.
- `static/app.js` must parse cleanly with zero syntax errors under `oxc_parser`, reference zero external CDNs/fonts/SVG data URIs, and never serialize `is_master` into key payloads.

## 3. Required DOM IDs (`static/index.html`)

- **Login & Header:** `#login-screen`, `#login-form`, `#login-api-key`, `#login-signing-secret`, `#login-api-base`, `#login-error`, `#dashboard`, `#top-bar`, `#header-actions`, `#current-key-tier`, `#refresh-btn`, `#logout-btn`, `#toast-container`.
- **Tabs & Role Scoping:** `.tab-btn[data-tab="endpoints"]`, `#keys-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn`, `#tab-endpoints`, `#tab-keys`, `#tab-settings`, `#tab-audit` (`#keys-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn` hidden for Daughter keys without key management, visible for Master).
- **Tables & Controls:** `#endpoints-body`, `#open-create-endpoint`, `#keys-card`, `#keys-body`, `#btn-open-create-key`, `#select-all-keys`, `#delete-selected-keys`, `#settings-grid`, `#audit-card`, `#audit-body`, `#audit-action-filter`, `#audit-action-options`, `#audit-ip-filter`, `#audit-key-filter`, `#audit-since-filter`, `#audit-until-filter`, `#audit-search-btn`, `#audit-clear-btn`, `#audit-btn-prev`, `#audit-btn-next`.
- **Modals:** `#create-key-modal`, `#key-form`, `#create-endpoint-modal`, `#endpoint-form`, `#edit-endpoint-modal`, `#edit-endpoint-form`, `#secret-reveal-modal`, `#minted-key-box`, `#reassign-dialog`.

## 4. Operator Flows & Error State Handling

- **Endpoint Deletion Flow (`REQ-013`):**
  - Trigger: Operator clicks `[data-delete-endpoint]` button in `#endpoints-body` and confirms `confirm('Delete this endpoint?')`.
  - Request: `DELETE /api/endpoints/{id}` via `apiCall('DELETE', ...)`.
  - Success state: Reloads `#endpoints-body` via `await loadEndpoints()`.
  - Error state: `await apiCall(...)` and `await loadEndpoints()` execute inside `try/catch`; on `HTTP 403`, `404`, `500`, or transport failure, catch handler renders a visible non-blocking error toast in `#toast-container` via `showToast(err.message || 'Failed to delete endpoint', 'error')` with no unhandled promise rejection.
- **Audit Logs Filter Flow (`REQ-012`, `REQ-014`):**
  - Master-only `#tab-audit` exposes `#audit-action-filter` (linked to `datalist#audit-action-options`), `#audit-ip-filter`, `#audit-key-filter`, `#audit-since-filter`, `#audit-until-filter`, `#audit-search-btn`, and `#audit-clear-btn`.
  - `#audit-action-options` lists exact server-emitted `GET /api/audit-logs` action names including `KEY_GROUP_GRANT` and `KEY_GROUP_REVOKE` (never unemitted `VAULT_GROUP_*` names).

## 5. HTML Escaping & Accessibility Contract (`REQ-012`, `REQ-013`, `REQ-014`)

- **Attribute-Safe Escaping (`escapeHtml` in `static/app.js`):**
  - Returns `''` for `null`/`undefined` and escapes all 5 HTML/attribute characters: `&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`, `"` -> `&quot;`, `'` -> `&#39;` so dynamic strings (`ep.name`, `ep.vault_groups`, `k.name`, `g.name`, `entry.*`, IDs, URLs) remain inert inside both element text and double/single-quoted attributes (`title="..."`, `data-group-name="..."`, `value="..."`, `data-copy="..."`).
- **Accessible Audit Filter Labels (`static/index.html`):**
  - `#audit-action-filter`, `#audit-ip-filter`, and `#audit-key-filter` each carry a descriptive non-empty `aria-label` (`aria-label="Filter by action"`, `aria-label="Filter by client IP"`, `aria-label="Filter by API key"`).
