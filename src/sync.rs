//! Background sync worker implementing the hybrid refresh protocol: differential sync on TTL
//! expiration, and a full unconstrained resync every 24 hours to clear orphaned records.

use std::time::Duration;

use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait};

use crate::cache::VaultRecord;
use crate::entities::{endpoint, prelude::Endpoint};
use crate::state::AppState;
use crate::vault_client::VaultApiRecord;

/// How often every endpoint gets a full, unconstrained resync, per `AGENT.MD`.
pub const FULL_SYNC_INTERVAL: Duration = Duration::from_hours(24);

/// How often the worker wakes to check whether any endpoint is due for a sync.
const TICK_INTERVAL: Duration = Duration::from_secs(15);

/// Wall-clock ceiling on the boot sync ([`run_boot_sync`]) before startup proceeds regardless.
///
/// The boot pass is sequential and each endpoint's fetch can take up to `vault_client`'s own 60s
/// request timeout, so an unreachable Vault plus a handful of endpoints would otherwise hold the
/// HTTP listener closed for minutes. To an orchestrator that is indistinguishable from a failed
/// start: Docker's `HEALTHCHECK` and Kubernetes' probes cannot even open a connection while the
/// listener is unbound, so they escalate to a restart, and the next boot stalls identically — the
/// crash loop `AGENT.MD` requires this daemon never to enter. Capping the wait converts that into a
/// bounded delay after which the service starts serving (initially from an empty or partial cache)
/// while the background worker keeps retrying.
const BOOT_SYNC_BUDGET: Duration = Duration::from_secs(30);

fn map_records(records: Vec<VaultApiRecord>) -> Vec<VaultRecord> {
    records
        .into_iter()
        .map(|r| VaultRecord {
            target_address: r.target_address,
            last_seen_at: r.last_seen_at,
            is_deleted: r.is_deleted,
        })
        .collect()
}

/// Runs one full synchronization pass over every endpoint **before** the HTTP listener opens, so
/// the first caller to fetch a feed is served real data rather than an empty cache.
///
/// # Why this exists when the worker already syncs immediately
///
/// [`spawn_sync_worker`] does not sleep before its first pass — it syncs, *then* waits a tick. But
/// it does that on a **spawned task**, concurrently with `axum::serve`, so the listener starts
/// accepting traffic while that first pass is still in flight. Any feed fetched inside that window
/// is answered from a cache that has not been populated yet: a `200` with an empty body, which a
/// consumer like pfBlockerNG cannot distinguish from "the list is legitimately empty" and will
/// happily install as an empty alias. Awaiting one pass here closes that window; the worker is
/// spawned afterwards and its own immediate pass finds nothing due (this pass just set
/// `last_full_sync_at` and `last_synced_at`), so nothing is fetched twice.
///
/// # Never fatal, always bounded
///
/// Every failure inside the pass is already logged-and-swallowed per endpoint by [`sync_endpoint`],
/// so an unreachable Vault costs warnings rather than a failed boot. The whole pass is additionally
/// capped at [`BOOT_SYNC_BUDGET`]: without that ceiling a Vault that accepts connections but never
/// answers would keep the listener closed for `endpoints × 15s`, which an orchestrator reads as a
/// failed start and restarts — a boot loop, which is strictly worse than serving a cold cache while
/// the background worker catches up.
pub async fn run_boot_sync(state: &AppState) {
    if state.vault_client.is_none() {
        tracing::info!(
            "Skipping the startup sync: simply_ip_vault is not configured. Feeds will be empty \
             until VAULT_BASE_URL/VAULT_API_KEY/VAULT_SIGNING_SECRET are set."
        );
        return;
    }

    tracing::info!("Running the startup sync before opening the HTTP listener...");
    let started = std::time::Instant::now();

    if let Err(e) = tokio::time::timeout(BOOT_SYNC_BUDGET, sync_all_endpoints(state)).await {
        tracing::warn!(
            "Startup sync did not finish within {}s ({e}). Starting anyway and serving whatever is \
             already cached — the background sync worker continues from here, so no restart is \
             needed. Check that simply_ip_vault is reachable.",
            BOOT_SYNC_BUDGET.as_secs()
        );
    } else {
        tracing::info!(
            "Startup sync finished in {:?}; the cache is populated before the first request.",
            started.elapsed()
        );
    }
}

/// Spawns the background sync loop, returning its join handle for graceful shutdown.
///
/// The loop syncs first and sleeps second, so an endpoint created while the process is running is
/// picked up on the next tick rather than a tick plus a full interval later.
#[must_use]
pub fn spawn_sync_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            sync_all_endpoints(&state).await;
            tokio::time::sleep(TICK_INTERVAL).await;
        }
    })
}

async fn sync_all_endpoints(state: &AppState) {
    let Some(client) = state.vault_client.clone() else {
        return;
    };

    let endpoints = match Endpoint::find().all(&state.db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("Could not list endpoints for sync: {e}");
            return;
        }
    };

    for ep in endpoints {
        sync_endpoint(state, &client, ep).await;
    }
}

async fn sync_endpoint(
    state: &AppState,
    client: &crate::vault_client::VaultClient,
    ep: endpoint::Model,
) {
    match crate::groups::verify_endpoint_group_permissions(state, &ep).await {
        Ok(crate::groups::EndpointGroupAuth::AllAuthorized(_)) => {}
        Ok(
            crate::groups::EndpointGroupAuth::PartiallyAuthorized(_)
            | crate::groups::EndpointGroupAuth::Denied,
        ) => {
            state.ip_cache.evict(ep.id).await;
            tracing::warn!(
                endpoint = %ep.id,
                "Skipping sync and evicting cache: endpoint owner lacks Vault group permissions."
            );
            return;
        }
        Err(e) => {
            tracing::warn!(
                endpoint = %ep.id,
                "Skipping sync cycle: failed checking endpoint owner permissions ({e})."
            );
            return;
        }
    }

    let full_due = state
        .ip_cache
        .full_sync_due(ep.id, FULL_SYNC_INTERVAL)
        .await;

    if full_due {
        match client.fetch_ips(&ep.vault_groups, None).await {
            Ok(records) => {
                let Some(latest_ep) = confirm_sync_still_valid(state, &ep).await else {
                    return;
                };
                let id = latest_ep.id;
                state.ip_cache.apply_full(id, &map_records(records)).await;
                mark_synced(state, latest_ep).await;
                tracing::info!(endpoint = %id, "Full sync completed");
            }
            Err(e) => {
                tracing::warn!(
                    endpoint = %ep.id,
                    "Full sync against simply_ip_vault failed: {e}. Continuing to serve the \
                     existing in-memory cache."
                );
            }
        }
        return;
    }

    let due = match ep.last_synced_at {
        None => true,
        Some(last) => {
            crate::timestamps::now_utc() - last
                >= time::Duration::seconds(i64::from(ep.ttl_seconds.max(1)))
        }
    };
    if !due {
        return;
    }

    match client.fetch_ips(&ep.vault_groups, ep.last_synced_at).await {
        Ok(records) => {
            let Some(latest_ep) = confirm_sync_still_valid(state, &ep).await else {
                return;
            };
            state
                .ip_cache
                .apply_diff(latest_ep.id, &map_records(records))
                .await;
            mark_synced(state, latest_ep).await;
        }
        Err(e) => {
            tracing::warn!(
                endpoint = %ep.id,
                "Differential sync against simply_ip_vault failed: {e}. Continuing to serve the \
                 existing in-memory cache."
            );
        }
    }
}

/// Re-checks DB existence, `vault_groups` equality, and owner permissions after a potentially long
/// Vault HTTP fetch so concurrent deletion, group edits, or grant revocations cannot be
/// overwritten with stale data.
async fn confirm_sync_still_valid(
    state: &AppState,
    pre_fetch: &endpoint::Model,
) -> Option<endpoint::Model> {
    let latest = match Endpoint::find_by_id(pre_fetch.id).one(&state.db).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            state.ip_cache.evict(pre_fetch.id).await;
            tracing::info!(
                endpoint = %pre_fetch.id,
                "Skipping sync apply: endpoint was deleted during Vault fetch"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(
                endpoint = %pre_fetch.id,
                "Skipping sync apply: could not re-verify endpoint state ({e})"
            );
            return None;
        }
    };

    if latest.vault_groups != pre_fetch.vault_groups {
        tracing::info!(
            endpoint = %latest.id,
            "Skipping stale sync apply: vault_groups changed during Vault fetch"
        );
        return None;
    }

    match crate::groups::verify_endpoint_group_permissions(state, &latest).await {
        Ok(crate::groups::EndpointGroupAuth::AllAuthorized(_)) => Some(latest),
        Ok(
            crate::groups::EndpointGroupAuth::PartiallyAuthorized(_)
            | crate::groups::EndpointGroupAuth::Denied,
        ) => {
            state.ip_cache.evict(latest.id).await;
            tracing::warn!(
                endpoint = %latest.id,
                "Skipping sync apply and evicting cache: owner lost Vault group permissions during fetch"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                endpoint = %latest.id,
                "Skipping sync apply: failed re-checking owner permissions ({e})"
            );
            None
        }
    }
}

async fn mark_synced(state: &AppState, ep: endpoint::Model) {
    let id = ep.id;
    let mut active: endpoint::ActiveModel = ep.into();
    active.last_synced_at = Set(Some(crate::timestamps::now_utc()));
    if let Err(e) = active.update(&state.db).await {
        tracing::warn!(endpoint = %id, "Could not persist last_synced_at: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_records_preserves_deletion_state() {
        let raw = vec![VaultApiRecord {
            target_address: "10.0.0.1/32".to_owned(),
            last_seen_at: crate::timestamps::now_utc(),
            is_deleted: true,
        }];
        let mapped = map_records(raw);
        assert!(mapped[0].is_deleted);
    }

    // ── Resilience across the Vault error spectrum ──────────────────────────
    //
    // AGENT.MD: "If simply_ip_vault is offline, log a warning and keep serving the current
    // in-memory cache to public callers." These tests exercise `sync_endpoint` directly (it is
    // private, but this module's own test suite can see it) against a real mock Vault server for
    // every point on that spectrum: authenticated-but-rejected (401/403), server-side failure
    // (500), and total connection failure — asserting each leaves a pre-populated cache exactly as
    // it was, with no panic, and does not falsely advance `last_synced_at`.

    use sea_orm::{ActiveModelTrait, ActiveValue::Set, Database, DatabaseConnection};
    use uuid::Uuid;

    use crate::config::RuntimeConfig;
    use crate::crypto::SecretCipher;

    async fn test_db() -> DatabaseConnection {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite always opens");
        crate::migration::run(&db).await.expect("migrations apply");
        db
    }

    fn test_state(db: &DatabaseConnection, vault_base_url: String) -> AppState {
        let config = RuntimeConfig {
            vault_base_url: Some(vault_base_url),
            vault_api_key: Some("key".to_owned()),
            vault_signing_secret: Some("secret".to_owned()),
            ..RuntimeConfig::default()
        };
        AppState::new(
            db.clone(),
            std::sync::Arc::new(config),
            std::sync::Arc::new(SecretCipher::Plaintext),
        )
    }

    /// Ensures a Master `api_keys` row exists and returns its UUID for endpoint ownership.
    async fn ensure_test_master_id(db: &DatabaseConnection) -> Uuid {
        use sea_orm::{ColumnTrait, QueryFilter};
        if let Some(existing) = crate::entities::prelude::ApiKey::find()
            .filter(crate::entities::api_key::Column::IsMaster.eq(true))
            .one(db)
            .await
            .expect("query succeeds")
        {
            return existing.id;
        }
        let id = Uuid::new_v4();
        let now = crate::timestamps::now_utc();
        crate::entities::api_key::ActiveModel {
            id: Set(id),
            name: Set("Test Master".to_owned()),
            prefix: Set("tmaster1".to_owned()),
            key_hash: Set(Uuid::new_v4().simple().to_string()),
            signing_secret: Set(None),
            bound_ips: Set(None),
            is_master: Set(true),
            can_manage_keys: Set(true),
            parent_key_id: Set(None),
            owner_key_id: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .expect("insert succeeds");
        id
    }

    /// Inserts a real `endpoints` row (so `mark_synced`'s `UPDATE` has something to affect) and
    /// returns the model `sync_endpoint` expects.
    async fn insert_test_endpoint(
        db: &DatabaseConnection,
        last_synced_at: Option<time::PrimitiveDateTime>,
    ) -> endpoint::Model {
        let master_id = ensure_test_master_id(db).await;
        let now = crate::timestamps::now_utc();
        let model = endpoint::ActiveModel {
            id: Set(Uuid::new_v4()),
            owner_key_id: Set(Some(master_id)),
            name: Set("Resilience Test".to_owned()),
            description: Set(None),
            token_secret: Set(Uuid::new_v4().simple().to_string()),
            vault_groups: Set("g1".to_owned()),
            max_age_seconds: Set(0),
            ttl_seconds: Set(1),
            bound_ips: Set(None),
            filter_rfc1918: Set(false),
            filter_bogons: Set(false),
            filter_loopback: Set(false),
            last_synced_at: Set(last_synced_at),
            created_at: Set(now),
            updated_at: Set(now),
        };
        model.insert(db).await.expect("insert succeeds")
    }

    async fn spawn_mock_vault(
        status: axum::http::StatusCode,
        body: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::{Router, routing::get};

        let app = Router::new().route(
            "/api/ips",
            get(move || {
                let body = body.clone();
                async move { (status, axum::Json(body)) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind always succeeds");
        let addr = listener
            .local_addr()
            .expect("a bound listener has a local address");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    fn seed_record(addr: &str) -> crate::cache::VaultRecord {
        crate::cache::VaultRecord {
            target_address: addr.to_owned(),
            last_seen_at: crate::timestamps::now_utc(),
            is_deleted: false,
        }
    }

    // ── The 24h full resync: drift resolution ───────────────────────────────

    /// The whole point of the 24h full pass: it *replaces* the cache rather than merging into it,
    /// so records that drifted out of sync — anything a differential pass could never learn about —
    /// are flushed.
    ///
    /// A differential sync can only ever add what Vault reports as changed and remove what Vault
    /// reports as a tombstone. A record deleted from Vault without a tombstone the exporter ever
    /// saw (a hard delete, a group reassignment, a tombstone that fell outside a `since` window
    /// during an outage) would otherwise sit in the cache forever, published to firewalls long after
    /// Vault stopped listing it. `cache::apply_full`'s `records.clear()` is what bounds that drift
    /// at 24 hours, and this test pins it at the sync layer rather than only at the cache layer.
    #[tokio::test]
    async fn a_full_sync_replaces_the_cache_and_purges_records_vault_no_longer_lists() {
        let (url, _server) = spawn_mock_vault(
            axum::http::StatusCode::OK,
            serde_json::json!([
                {"target_address": "203.0.113.10/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false},
                {"target_address": "203.0.113.11/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
            ]),
        )
        .await;
        let db = test_db().await;
        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");
        let ep = insert_test_endpoint(&db, None).await;

        // Stale state a differential pass could never clean up: one record Vault still has, and two
        // orphans it does not — the drift this pass exists to resolve.
        state
            .ip_cache
            .apply_diff(
                ep.id,
                &[
                    seed_record("203.0.113.10/32"),
                    seed_record("198.51.100.99/32"),
                    seed_record("192.0.2.50/32"),
                ],
            )
            .await;
        assert_eq!(
            state.ip_cache.snapshot(ep.id).await.len(),
            3,
            "precondition: three cached"
        );

        // `last_full_sync_at` is still None (only apply_diff ran), so this endpoint is due a full
        // pass — exactly the state a process is in 24h after its last one.
        assert!(
            state
                .ip_cache
                .full_sync_due(ep.id, FULL_SYNC_INTERVAL)
                .await
        );
        sync_endpoint(&state, &client, ep.clone()).await;

        let mut cached: Vec<String> = state
            .ip_cache
            .snapshot(ep.id)
            .await
            .iter()
            .map(ToString::to_string)
            .collect();
        cached.sort();
        assert_eq!(
            cached,
            vec!["203.0.113.10/32".to_owned(), "203.0.113.11/32".to_owned()],
            "the cache must equal Vault's canonical state exactly — the survivor kept, the new one \
             added, and both orphans purged"
        );
        assert!(
            !state
                .ip_cache
                .full_sync_due(ep.id, FULL_SYNC_INTERVAL)
                .await,
            "and the 24h clock restarts, so the next tick does a differential pass instead"
        );
    }

    // ── Startup sync ────────────────────────────────────────────────────────

    /// The property the boot sync exists for: an endpoint already in the database is synced during
    /// startup, so the cache holds real records *before* `axum::serve` is ever reached — not one
    /// tick later, and not racing the listener from a spawned task.
    #[tokio::test]
    async fn the_boot_sync_populates_the_cache_for_endpoints_already_in_the_database() {
        let (url, _server) = spawn_mock_vault(
            axum::http::StatusCode::OK,
            serde_json::json!([
                {"target_address": "203.0.113.7/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false},
                {"target_address": "198.51.100.9/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
            ]),
        )
        .await;
        let db = test_db().await;
        let state = test_state(&db, url);
        let ep = insert_test_endpoint(&db, None).await;

        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0],
            "precondition: nothing is cached before the boot sync runs"
        );

        run_boot_sync(&state).await;

        let cached = state.ip_cache.snapshot(ep.id).await;
        assert_eq!(
            cached.len(),
            2,
            "the boot sync must have fetched and cached both records"
        );
    }

    /// The resilience contract at boot: Vault being unreachable must leave the process able to
    /// continue starting. `run_boot_sync` returns normally (there is no error to propagate and
    /// nothing to panic on), leaving the cache empty for the worker to fill in later.
    #[tokio::test]
    async fn the_boot_sync_returns_normally_when_vault_is_unreachable() {
        // Bind then immediately drop, so the port is genuinely closed — a deterministic
        // ECONNREFUSED without depending on a specific port staying free.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind always succeeds");
        let addr = listener
            .local_addr()
            .expect("a bound listener has a local address");
        drop(listener);

        let db = test_db().await;
        let state = test_state(&db, format!("http://{addr}"));
        let ep = insert_test_endpoint(&db, None).await;

        run_boot_sync(&state).await;

        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0],
            "an unreachable Vault leaves the cache empty rather than failing the boot"
        );
    }

    /// With no Vault configured the boot sync is a no-op that must not stall startup — the
    /// zero-configuration path a first run takes before any Vault credentials are set.
    #[tokio::test]
    async fn the_boot_sync_is_a_no_op_without_a_configured_vault() {
        let db = test_db().await;
        let config = RuntimeConfig::default();
        let state = AppState::new(
            db.clone(),
            std::sync::Arc::new(config),
            std::sync::Arc::new(SecretCipher::Plaintext),
        );
        let ep = insert_test_endpoint(&db, None).await;

        // Also asserts it returns promptly: `BOOT_SYNC_BUDGET` is 30s, so a no-op that somehow
        // waited on the timeout would blow this margin by orders of magnitude.
        let started = std::time::Instant::now();
        run_boot_sync(&state).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the unconfigured path must return at once"
        );
        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0]
        );
    }

    /// The boot sync must not re-fetch what it just fetched: after it runs, the background worker's
    /// own immediate first pass finds nothing due (`last_full_sync_at` and `last_synced_at` were
    /// both just set) and issues no further requests. Counted at the mock, since a duplicate full
    /// sync would be invisible in the cache contents.
    #[tokio::test]
    async fn the_worker_does_not_repeat_the_work_the_boot_sync_just_did() {
        use axum::{Router, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_for_handler = std::sync::Arc::clone(&hits);
        let app = Router::new().route(
            "/api/ips",
            get(move || {
                let hits = std::sync::Arc::clone(&hits_for_handler);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!([
                        {"target_address": "203.0.113.7/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
                    ]))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind always succeeds");
        let addr = listener
            .local_addr()
            .expect("a bound listener has a local address");
        let _server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = test_db().await;
        let state = test_state(&db, format!("http://{addr}"));
        // ttl_seconds is 1 in the fixture, so this endpoint would become due again a second later;
        // the assertion below runs well inside that, isolating "the worker's first pass" from
        // "a legitimately due later sync".
        let _ep = insert_test_endpoint(&db, None).await;

        run_boot_sync(&state).await;
        let after_boot = hits.load(Ordering::SeqCst);
        assert_eq!(
            after_boot, 1,
            "the boot sync fetches each endpoint exactly once"
        );

        // Exactly what `spawn_sync_worker` does before its first sleep.
        sync_all_endpoints(&state).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            after_boot,
            "the worker's immediate first pass must find nothing due and re-fetch nothing"
        );
    }

    /// A full sync (never-synced endpoint) against an unauthorized Vault must not panic and must
    /// leave the cache empty rather than in some partially-applied state.
    #[tokio::test]
    async fn full_sync_against_401_does_not_panic_and_leaves_an_empty_cache_empty() {
        let (url, _server) = spawn_mock_vault(
            axum::http::StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "bad key"}),
        )
        .await;
        let db = test_db().await;
        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");
        let ep = insert_test_endpoint(&db, None).await;

        sync_endpoint(&state, &client, ep.clone()).await;

        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0]
        );
    }

    /// The core resilience property: a cache already holding data from a prior successful sync
    /// must survive a subsequent 401/403/500/connection-failure untouched, byte for byte.
    async fn assert_differential_sync_failure_preserves_the_cache(
        status: Option<axum::http::StatusCode>,
    ) {
        let (url, _server) = if let Some(status) = status {
            let (url, server) =
                spawn_mock_vault(status, serde_json::json!({"error": "rejected"})).await;
            (url, Some(server))
        } else {
            // `None` selects the connection-failure case: bind to grab a free port, then drop the
            // listener so nothing answers there.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback bind always succeeds");
            let addr = listener
                .local_addr()
                .expect("bound listener has an address");
            drop(listener);
            (format!("http://{addr}"), None)
        };

        let db = test_db().await;
        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");

        // A prior successful full sync populated the cache and marked `last_full_sync_at`, so this
        // call takes the differential branch below rather than attempting another full sync.
        let ep = insert_test_endpoint(
            &db,
            Some(crate::timestamps::now_utc() - time::Duration::hours(1)),
        )
        .await;
        state
            .ip_cache
            .apply_full(
                ep.id,
                &[seed_record("8.8.8.8/32"), seed_record("1.1.1.1/32")],
            )
            .await;
        let before = state.ip_cache.snapshot(ep.id).await;
        assert_eq!(
            before.len(),
            2,
            "the fixture pre-populates two cached records"
        );

        sync_endpoint(&state, &client, ep.clone()).await;

        let after = state.ip_cache.snapshot(ep.id).await;
        assert_eq!(
            after.len(),
            before.len(),
            "the cache must be unchanged after a failed sync"
        );
        let after_set: std::collections::HashSet<_> = after.into_iter().collect();
        let before_set: std::collections::HashSet<_> = before.into_iter().collect();
        assert_eq!(after_set, before_set);

        // `last_synced_at` in the database must not have been falsely advanced by a failed sync —
        // a later differential fetch should still use the true last-successful timestamp as `since`.
        let reloaded = Endpoint::find_by_id(ep.id)
            .one(&state.db)
            .await
            .expect("query succeeds")
            .expect("row exists");
        assert_eq!(reloaded.last_synced_at, ep.last_synced_at);
    }

    #[tokio::test]
    async fn differential_sync_against_401_preserves_the_cache() {
        assert_differential_sync_failure_preserves_the_cache(Some(
            axum::http::StatusCode::UNAUTHORIZED,
        ))
        .await;
    }

    #[tokio::test]
    async fn differential_sync_against_403_preserves_the_cache() {
        assert_differential_sync_failure_preserves_the_cache(Some(
            axum::http::StatusCode::FORBIDDEN,
        ))
        .await;
    }

    #[tokio::test]
    async fn differential_sync_against_500_preserves_the_cache() {
        assert_differential_sync_failure_preserves_the_cache(Some(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        ))
        .await;
    }

    #[tokio::test]
    async fn differential_sync_against_a_total_connection_failure_preserves_the_cache() {
        assert_differential_sync_failure_preserves_the_cache(None).await;
    }

    /// The positive control: without this, the four tests above could all be passing vacuously
    /// (e.g. if `sync_endpoint` silently did nothing at all, ever). A successful differential sync
    /// must actually merge new records in and advance `last_synced_at`.
    #[tokio::test]
    async fn differential_sync_against_a_healthy_vault_actually_updates_the_cache() {
        let (url, _server) = spawn_mock_vault(
            axum::http::StatusCode::OK,
            serde_json::json!([
                {"target_address": "9.9.9.9/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
            ]),
        )
        .await;
        let db = test_db().await;
        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");

        let ep = insert_test_endpoint(
            &db,
            Some(crate::timestamps::now_utc() - time::Duration::hours(1)),
        )
        .await;
        state
            .ip_cache
            .apply_full(ep.id, &[seed_record("8.8.8.8/32")])
            .await;

        sync_endpoint(&state, &client, ep.clone()).await;

        let after = state.ip_cache.snapshot(ep.id).await;
        assert_eq!(
            after.len(),
            2,
            "the new record was merged in alongside the pre-existing one"
        );

        let reloaded = Endpoint::find_by_id(ep.id)
            .one(&state.db)
            .await
            .expect("query succeeds")
            .expect("row exists");
        assert!(
            reloaded.last_synced_at > ep.last_synced_at,
            "a successful sync must advance last_synced_at"
        );
    }

    async fn insert_test_daughter(db: &DatabaseConnection, name: &str, prefix: &str) -> Uuid {
        let daughter_id = Uuid::new_v4();
        let now = crate::timestamps::now_utc();
        crate::entities::api_key::ActiveModel {
            id: Set(daughter_id),
            name: Set(name.to_owned()),
            prefix: Set(prefix.to_owned()),
            key_hash: Set(Uuid::new_v4().simple().to_string()),
            signing_secret: Set(None),
            bound_ips: Set(None),
            is_master: Set(false),
            can_manage_keys: Set(false),
            parent_key_id: Set(None),
            owner_key_id: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .expect("insert daughter succeeds");
        daughter_id
    }

    async fn grant_test_group(db: &DatabaseConnection, api_key_id: Uuid, group_name: &str) {
        crate::entities::vault_group_permission::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(api_key_id),
            vault_group_id: Set(Uuid::new_v4()),
            vault_group_name: Set(group_name.to_owned()),
            created_at: Set(crate::timestamps::now_utc()),
        }
        .insert(db)
        .await
        .expect("insert group grant succeeds");
    }

    async fn insert_test_daughter_endpoint(
        db: &DatabaseConnection,
        owner_id: Uuid,
        name: &str,
        vault_groups: &str,
    ) -> endpoint::Model {
        let now = crate::timestamps::now_utc();
        endpoint::ActiveModel {
            id: Set(Uuid::new_v4()),
            owner_key_id: Set(Some(owner_id)),
            name: Set(name.to_owned()),
            description: Set(None),
            token_secret: Set(Uuid::new_v4().simple().to_string()),
            vault_groups: Set(vault_groups.to_owned()),
            max_age_seconds: Set(0),
            ttl_seconds: Set(1),
            bound_ips: Set(None),
            filter_rfc1918: Set(false),
            filter_bogons: Set(false),
            filter_loopback: Set(false),
            last_synced_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .expect("insert endpoint succeeds")
    }

    async fn spawn_counting_mock_vault(
        records: serde_json::Value,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{Router, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_for_handler = std::sync::Arc::clone(&hits);
        let app = Router::new().route(
            "/api/ips",
            get(move || {
                let hits = std::sync::Arc::clone(&hits_for_handler);
                let records = records.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::Json(records)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind always succeeds");
        let addr = listener
            .local_addr()
            .expect("a bound listener has a local address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), hits, server)
    }

    #[tokio::test]
    async fn sync_skips_and_evicts_cache_when_daughter_permissions_are_revoked() {
        let (url, _server) = spawn_mock_vault(
            axum::http::StatusCode::OK,
            serde_json::json!([{"target_address": "1.2.3.4/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}]),
        )
        .await;
        let db = test_db().await;
        let _master_id = ensure_test_master_id(&db).await;
        let daughter_id = insert_test_daughter(&db, "Scoped Daughter", "sdaught1").await;
        let ep = insert_test_daughter_endpoint(&db, daughter_id, "Revoked Endpoint", "g1").await;

        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");
        state
            .ip_cache
            .apply_full(ep.id, &[seed_record("8.8.8.8/32")])
            .await;

        // No grant in vault_group_permissions -> sync must skip & evict cache immediately.
        sync_endpoint(&state, &client, ep.clone()).await;
        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0]
        );
    }

    #[tokio::test]
    async fn sync_evicts_cache_and_suppresses_vault_calls_when_partially_authorized() {
        use std::sync::atomic::Ordering;

        let (url, hits, _server) = spawn_counting_mock_vault(serde_json::json!([
            {"target_address": "203.0.113.42/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
        ]))
        .await;
        let db = test_db().await;
        let _master_id = ensure_test_master_id(&db).await;
        let daughter_id = insert_test_daughter(&db, "Partial Daughter", "pdaught1").await;
        grant_test_group(&db, daughter_id, "g1").await;
        let ep = insert_test_daughter_endpoint(&db, daughter_id, "Partial Endpoint", "g1,g2").await;

        let state = test_state(&db, url);
        let client = state.vault_client.clone().expect("configured");
        state
            .ip_cache
            .apply_full(ep.id, &[seed_record("203.0.113.10/32")])
            .await;

        // Across consecutive ticks while partially authorized, cache is evicted and Vault is never hit.
        sync_endpoint(&state, &client, ep.clone()).await;
        sync_endpoint(&state, &client, ep.clone()).await;
        assert_eq!(
            state.ip_cache.snapshot(ep.id).await,
            [] as [ipnet::IpNet; 0]
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "PartiallyAuthorized endpoint must not pull Vault repeatedly"
        );
        assert!(
            state
                .ip_cache
                .full_sync_due(ep.id, FULL_SYNC_INTERVAL)
                .await,
            "eviction must leave full_sync_due true for when grants are restored"
        );

        // Restoring the missing g2 grant triggers a clean full resync (one request per group).
        grant_test_group(&db, daughter_id, "g2").await;
        sync_endpoint(&state, &client, ep.clone()).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(state.ip_cache.snapshot(ep.id).await.len(), 1);
    }

    #[tokio::test]
    async fn sync_discards_result_if_endpoint_deleted_or_groups_changed_during_fetch() {
        use axum::{Router, routing::get};
        use sea_orm::IntoActiveModel;
        use std::sync::Arc;
        use tokio::sync::Notify;

        let fetch_started = Arc::new(Notify::new());
        let allow_response = Arc::new(Notify::new());
        let started_tx = Arc::clone(&fetch_started);
        let allow_rx = Arc::clone(&allow_response);

        let app = Router::new().route(
            "/api/ips",
            get(move || {
                let started_tx = Arc::clone(&started_tx);
                let allow_rx = Arc::clone(&allow_rx);
                async move {
                    started_tx.notify_one();
                    allow_rx.notified().await;
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!([
                            {"target_address": "203.0.113.55/32", "last_seen_at": "2026-08-11T10:00:00", "is_deleted": false}
                        ])),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback bind succeeds");
        let addr = listener.local_addr().expect("local addr");
        let _server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = test_db().await;
        let state = test_state(&db, format!("http://{addr}"));
        let client = state.vault_client.clone().expect("configured");

        // Case 1: Endpoint deleted while fetch_ips is in flight.
        let ep_deleted = insert_test_endpoint(&db, None).await;
        let sync_fut = sync_endpoint(&state, &client, ep_deleted.clone());
        let db_clone = db.clone();
        let ep_id = ep_deleted.id;
        let mutator = tokio::spawn(async move {
            fetch_started.notified().await;
            Endpoint::delete_by_id(ep_id)
                .exec(&db_clone)
                .await
                .expect("delete succeeds");
            allow_response.notify_one();
        });
        sync_fut.await;
        mutator.await.expect("mutator finishes");
        assert!(
            state.ip_cache.snapshot(ep_deleted.id).await.is_empty(),
            "deleted endpoint must not leak entries into ip_cache"
        );

        // Case 2: vault_groups mutated while fetch_ips is in flight.
        let ep_changed = insert_test_endpoint(&db, None).await;
        let mut active = ep_changed.clone().into_active_model();
        active.vault_groups = Set("g2".to_owned());
        active.last_synced_at = Set(None);
        active.update(&db).await.expect("update succeeds");
        // Confirm with pre-mutation model: confirm_sync_still_valid must reject stale vault_groups.
        assert!(
            confirm_sync_still_valid(&state, &ep_changed)
                .await
                .is_none(),
            "stale vault_groups must be rejected before applying cache or marking synced"
        );
    }
}
