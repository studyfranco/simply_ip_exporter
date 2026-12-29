//! Normalize legacy SQLite timestamps to upstream `SeaORM` 2.0.4's text format.
//!
//! Upstream `sea-orm` 2.0.4 (`with-time`) binds whole-second `PrimitiveDateTime` values in SQLite
//! as `"YYYY-MM-DD HH:MM:SS.0"` and trims trailing fractional zeros (e.g. `.100` -> `.1`,
//! `.123400` -> `.1234`). Existing rows written before reverting the local `SeaORM` patch used
//! `"YYYY-MM-DD HH:MM:SS"` without `.0` or zero-padded fractions. This migration normalizes all
//! seven `PrimitiveDateTime` columns using portable `sea_query` bulk updates so lexicographical
//! SQLite comparisons and covering indexes remain consistent. No-op on PostgreSQL and MySQL.

use sea_orm::{
    ConnectionTrait, DbBackend, DbErr, ExprTrait,
    sea_query::{BinOper, Expr, Func, IntoIden, IntoTableRef, LikeExpr, Query},
};

use super::runner::{Migration as MigrationStep, SchemaManager};
use crate::entities::{api_key, audit_log, endpoint, vault_group_permission};

/// Migration normalizing legacy SQLite `PrimitiveDateTime` text values.
pub struct Migration;

async fn normalize_column<C, T, Col>(
    manager: &SchemaManager<'_, C>,
    table: T,
    col: Col,
) -> Result<(), DbErr>
where
    C: ConnectionTrait,
    T: IntoTableRef + Copy + Send,
    Col: IntoIden + Copy + Send,
{
    // 1. Append `.0` to legacy 19-char whole-second timestamps without a decimal point.
    let add_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val(".0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::expr(Func::char_length(Expr::col(col))).eq(19))
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("%.%")))
        .to_owned();
    manager.execute(add_dot_zero).await?;

    // 2. Strip trailing fractional zeros to match upstream `SeaORM` 2.0.4 SQLite formatting
    //    (e.g. `.100` -> `.1`, `.123400` -> `.1234`, `.000` -> `.`).
    let trim_zeros = Query::update()
        .table(table)
        .value(
            col,
            Func::cust("RTRIM").args([Expr::col(col), Expr::val("0")]),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.%0")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("____-__-__ __:__:__.0")))
        .to_owned();
    manager.execute(trim_zeros).await?;

    // 3. Ensure `.0` remains if step 2 trimmed an all-zero fraction (`.000` -> `.` -> `.0`).
    let restore_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val("0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.")))
        .to_owned();
    manager.execute(restore_dot_zero).await
}

async fn normalize_all_sqlite_timestamps<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    if manager.get_database_backend() != DbBackend::Sqlite {
        return Ok(());
    }

    normalize_column(manager, api_key::Entity, api_key::Column::CreatedAt).await?;
    normalize_column(manager, api_key::Entity, api_key::Column::UpdatedAt).await?;
    normalize_column(manager, audit_log::Entity, audit_log::Column::Timestamp).await?;
    normalize_column(manager, endpoint::Entity, endpoint::Column::LastSyncedAt).await?;
    normalize_column(manager, endpoint::Entity, endpoint::Column::CreatedAt).await?;
    normalize_column(manager, endpoint::Entity, endpoint::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        vault_group_permission::Entity,
        vault_group_permission::Column::CreatedAt,
    )
    .await?;

    Ok(())
}

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationStep<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        normalize_all_sqlite_timestamps(manager).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration;
    use sea_orm::{ActiveModelTrait, Database, Set};
    use time::{Date, Month, PrimitiveDateTime, Time};
    use uuid::Uuid;

    async fn insert_endpoint_raw(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
        name: &str,
        token: &str,
        last_synced_at: Option<&str>,
        created_at: &str,
        updated_at: &str,
    ) {
        let stmt = Query::insert()
            .into_table(endpoint::Entity)
            .columns([
                endpoint::Column::Id,
                endpoint::Column::Name,
                endpoint::Column::TokenSecret,
                endpoint::Column::VaultGroups,
                endpoint::Column::TtlSeconds,
                endpoint::Column::MaxAgeSeconds,
                endpoint::Column::FilterRfc1918,
                endpoint::Column::FilterBogons,
                endpoint::Column::FilterLoopback,
                endpoint::Column::LastSyncedAt,
                endpoint::Column::CreatedAt,
                endpoint::Column::UpdatedAt,
            ])
            .values_panic([
                id.into(),
                name.into(),
                token.into(),
                "grp".into(),
                60_i32.into(),
                0_i64.into(),
                false.into(),
                false.into(),
                false.into(),
                last_synced_at.into(),
                created_at.into(),
                updated_at.into(),
            ])
            .to_owned();
        db.execute(&stmt).await.unwrap();
    }

    async fn fetch_endpoint_timestamps(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
    ) -> (Option<String>, String, String) {
        let stmt = Query::select()
            .columns([
                endpoint::Column::LastSyncedAt,
                endpoint::Column::CreatedAt,
                endpoint::Column::UpdatedAt,
            ])
            .from(endpoint::Entity)
            .and_where(Expr::col(endpoint::Column::Id).eq(id))
            .to_owned();
        let row = db.query_one(&stmt).await.unwrap().unwrap();
        (
            row.try_get_by_index::<Option<String>>(0).unwrap(),
            row.try_get_by_index::<String>(1).unwrap(),
            row.try_get_by_index::<String>(2).unwrap(),
        )
    }

    #[tokio::test]
    async fn sea_orm_with_time_writes_dot_zero_and_trims_trailing_zeros_in_sqlite() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migration::run(&db).await.unwrap();

        let id = Uuid::new_v4();
        let date = Date::from_calendar_date(2026, Month::November, 22).unwrap();
        let whole = PrimitiveDateTime::new(date, Time::from_hms(1, 2, 3).unwrap());
        let millis = PrimitiveDateTime::new(date, Time::from_hms_milli(1, 2, 3, 100).unwrap());
        let micros = PrimitiveDateTime::new(date, Time::from_hms_micro(1, 2, 3, 123_400).unwrap());

        endpoint::ActiveModel {
            id: Set(id),
            owner_key_id: Set(None),
            name: Set("format-probe".to_owned()),
            description: Set(None),
            token_secret: Set("tok-probe".to_owned()),
            vault_groups: Set("grp".to_owned()),
            ttl_seconds: Set(60),
            max_age_seconds: Set(0),
            bound_ips: Set(None),
            filter_rfc1918: Set(false),
            filter_bogons: Set(false),
            filter_loopback: Set(false),
            last_synced_at: Set(Some(micros)),
            created_at: Set(whole),
            updated_at: Set(millis),
        }
        .insert(&db)
        .await
        .unwrap();

        let (last_synced, created, updated) = fetch_endpoint_timestamps(&db, id).await;
        assert_eq!(created, "2026-11-22 01:02:03.0");
        assert_eq!(updated, "2026-11-22 01:02:03.1");
        assert_eq!(last_synced.as_deref(), Some("2026-11-22 01:02:03.1234"));
    }

    #[tokio::test]
    async fn normalizes_sqlite_timestamps_idempotently_and_preserves_nulls() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migration::run(&db).await.unwrap();

        let id_null = Uuid::new_v4();
        let id_frac = Uuid::new_v4();
        let id_exact = Uuid::new_v4();

        insert_endpoint_raw(
            &db,
            id_null,
            "legacy-whole",
            "tok-1",
            None,
            "2026-11-22 01:02:03",
            "2026-11-22 01:02:03.000",
        )
        .await;
        insert_endpoint_raw(
            &db,
            id_frac,
            "legacy-frac",
            "tok-2",
            Some("2026-11-22 01:02:03.123400"),
            "2026-11-22 01:02:03.100",
            "2026-11-22 01:02:03.0",
        )
        .await;
        insert_endpoint_raw(
            &db,
            id_exact,
            "already-norm",
            "tok-3",
            Some("2026-11-22 01:02:03"),
            "2026-11-22 01:02:03.123456",
            "2026-11-22 01:02:03.0",
        )
        .await;

        let manager = SchemaManager::new(&db);
        // Run twice to prove idempotence.
        Migration.up(&manager).await.unwrap();
        let first = (
            fetch_endpoint_timestamps(&db, id_null).await,
            fetch_endpoint_timestamps(&db, id_frac).await,
            fetch_endpoint_timestamps(&db, id_exact).await,
        );
        Migration.up(&manager).await.unwrap();
        let second = (
            fetch_endpoint_timestamps(&db, id_null).await,
            fetch_endpoint_timestamps(&db, id_frac).await,
            fetch_endpoint_timestamps(&db, id_exact).await,
        );

        assert_eq!(first, second);
        assert_eq!(
            first.0,
            (
                None,
                "2026-11-22 01:02:03.0".to_owned(),
                "2026-11-22 01:02:03.0".to_owned(),
            )
        );
        assert_eq!(
            first.1,
            (
                Some("2026-11-22 01:02:03.1234".to_owned()),
                "2026-11-22 01:02:03.1".to_owned(),
                "2026-11-22 01:02:03.0".to_owned(),
            )
        );
        assert_eq!(
            first.2,
            (
                Some("2026-11-22 01:02:03.0".to_owned()),
                "2026-11-22 01:02:03.123456".to_owned(),
                "2026-11-22 01:02:03.0".to_owned(),
            )
        );
    }
}
