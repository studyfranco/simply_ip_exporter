//! Liveness and readiness probes. Neither requires authentication: the callers are container
//! orchestrators and load balancers, none of which can compute an HMAC over a rolling timestamp.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use sea_orm::{EntityTrait, QuerySelect};
use serde_json::json;
use uuid::Uuid;

use crate::entities::api_key;
use crate::entities::prelude::ApiKey;
use crate::state::AppState;

/// `GET /health` / `/healthz` — liveness. Always `200`, and never touches the database.
pub async fn health_check() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "simply_ip_exporter" }))
}

/// `GET /ready` / `/readyz` — readiness. `200` only when the database answers and the Master
/// identity is pinned; `503` otherwise.
///
/// The database check is an ordinary `SeaORM` query (`AGENT.MD` forbids raw SQL outside `src/db.rs`
/// and migrations) — a bounded `limit(1)` key probe against `api_keys` rather than a full-table
/// `count()` or raw `SELECT 1`, which proves the connection and the schema are both usable without
/// depending on the table holding any rows.
pub async fn readiness_check(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = ApiKey::find()
        .select_only()
        .column(api_key::Column::Id)
        .limit(1)
        .into_tuple::<Uuid>()
        .one(&state.db)
        .await
        .is_ok();
    let master_pinned = state.master_pin.get().is_some();

    if db_ok && master_pinned {
        (StatusCode::OK, Json(json!({ "status": "ready" })))
    } else {
        tracing::warn!(db_ok, master_pinned, "Readiness check failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready" })),
        )
    }
}
