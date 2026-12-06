# Documentation Index — `simply_ip_exporter`

All durable repository documentation lives under `docs/` (only `README.md` and `AGENT.MD` stay at the repository root; zero working/scratch `.md` files are committed in Git).

## Quick Orientation by Role

| Role | Start with | Purpose |
| :--- | :--- | :--- |
| **Operators & Users** | [README.md](../README.md) · [specs/GOALS.md](specs/GOALS.md) · [../.agents/skills/use-ip-exporter/SKILL.md](../.agents/skills/use-ip-exporter/SKILL.md) | Overview, DMZ feed exporter mission, network boundaries, and API/CLI skill |
| **Planner / Spec Auditor** | [specs/FEATURES.md](specs/FEATURES.md) · [specs/GOALS.md](specs/GOALS.md) | Active `REQ-XXX` requirement catalog, Gherkin acceptance scenarios, and isolation boundaries |
| **Backend Architects & Devs** | [../AGENT.MD](../AGENT.MD) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) · [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) · [architecture/FILE_MAP.MD](architecture/FILE_MAP.MD) | Rust/Axum/sync architecture, endpoint contracts, RBAC model, and module map |
| **Database Engineers** | [contracts/SCHEMA.MD](contracts/SCHEMA.MD) · [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) | SQL-agnostic SeaORM migrations, configuration tables, indexes, and master uniqueness constraints |
| **Frontend Architects & Devs** | [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) | Breeze Dark theme, header `.identity-pill`, DOM IDs, subpath safety, and responsiveness |
| **QA / Black-Box Verifiers** | [specs/FEATURES.md](specs/FEATURES.md) · [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) · [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) | Black-box `REQ-XXX` verification inputs (`tests_blackbox/`, `scripts/verify_req_traceability.sh`) |

## Complete `docs/` Inventory

- [specs/GOALS.md](specs/GOALS.md) — Core mission, DMZ isolation boundary (`isolate` vs `ext`), and security invariants.
- [specs/FEATURES.md](specs/FEATURES.md) — Normative STDD `REQ-001`..`REQ-014` specification and Gherkin acceptance scenarios.
- [contracts/API_REFERENCE.md](contracts/API_REFERENCE.md) — Exhaustive HTTP API contract, `CANONICAL_V1` signing, feed route, and error envelopes.
- [contracts/SCHEMA.MD](contracts/SCHEMA.MD) — Database schema, SeaORM entities, migrations, and indexes.
- [contracts/RBAC_MODEL.md](contracts/RBAC_MODEL.md) — Normative RBAC reference model (`Master`, `Parent`, `Daughter` capabilities).
- [contracts/UI_CONTRACT.md](contracts/UI_CONTRACT.md) — Breeze Dark Vanilla HTML/CSS/JS SPA contract, DOM IDs, and viewport/accessibility invariants.
- [architecture/FILE_MAP.MD](architecture/FILE_MAP.MD) — Module-by-module source map and ownership boundaries.
