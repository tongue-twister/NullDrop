//! Blind SQLite + per-drop blob file storage (docs/API.md §2).
//!
//! All chunk bytes are stored as opaque octets in `<data_dir>/drops/<db_key>`.
//! The relay never parses or inspects chunk contents.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::config::{RelayConfig, MAX_GRACE_SECS};
use crate::credits::{
    exact_purb_wire_v2, max_units_for_drop_cap, VerifiedCredit, VerifiedEpochKey, CREDIT_UNIT_BYTES,
};
use crate::error::ApiError;
use crate::ids::{ct_eq_db_key, generate_drop_id, DropKey};
use crate::pow::{compute_adaptive_difficulty, decode_nonce_hex, generate_nonce_hex, verify_pow};

pub const MAX_ACTIVE_POW_CHALLENGES: usize = 10_000;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS drops (
    db_key             TEXT PRIMARY KEY,
    state              TEXT NOT NULL CHECK (state IN ('uploading', 'ready', 'claimed')),
    created_at         INTEGER NOT NULL,
    claimed_at         INTEGER,
    expires_at         INTEGER NOT NULL,
    chunk_count        INTEGER NOT NULL DEFAULT 0,
    total_bytes        INTEGER NOT NULL DEFAULT 0,
    max_drop_bytes     INTEGER NOT NULL DEFAULT 0,
    unclaimed_ttl_secs INTEGER NOT NULL DEFAULT 0,
    auth_mode          TEXT NOT NULL DEFAULT 'free',
    credits_attached   INTEGER NOT NULL DEFAULT 0,
    ttl_multiplier     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS chunks (
    db_key  TEXT NOT NULL,
    idx     INTEGER NOT NULL,
    offset  INTEGER NOT NULL,
    len     INTEGER NOT NULL,
    PRIMARY KEY (db_key, idx),
    FOREIGN KEY (db_key) REFERENCES drops(db_key) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS pow_challenges (
    nonce       TEXT PRIMARY KEY,
    difficulty  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS drop_creation_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drop_creation_events_created_at
    ON drop_creation_events(created_at);

CREATE TABLE IF NOT EXISTS used_licenses (
    license_id_hash TEXT PRIMARY KEY,
    used_at         INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    drop_db_key     TEXT
);

CREATE INDEX IF NOT EXISTS idx_used_licenses_expires_at
    ON used_licenses(expires_at);

CREATE TABLE IF NOT EXISTS epoch_keys (
    kid         TEXT PRIMARY KEY,
    pkcs1_der   BLOB NOT NULL,
    spki_sha256 TEXT NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS used_credits (
    nullifier   TEXT PRIMARY KEY,
    used_at     INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_used_credits_expires_at
    ON used_credits(expires_at);

CREATE TABLE IF NOT EXISTS drop_credit_acks (
    db_key      TEXT NOT NULL,
    nullifier   TEXT NOT NULL,
    PRIMARY KEY (db_key, nullifier),
    FOREIGN KEY (db_key) REFERENCES drops(db_key) ON DELETE CASCADE
);
"#;

#[derive(Debug)]
struct DropRow {
    db_key: String,
    state: String,
    created_at: i64,
    claimed_at: Option<i64>,
    expires_at: i64,
    chunk_count: u64,
    total_bytes: u64,
    max_drop_bytes: u64,
    unclaimed_ttl_secs: u64,
    auth_mode: String,
    credits_attached: u32,
    ttl_multiplier: u32,
}

#[derive(Debug, Clone)]
pub struct PinnedEpochKey {
    pub kid: String,
    pub pkcs1_der: Vec<u8>,
    pub spki_sha256: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct AttachCreditsOutcome {
    pub credits_attached: u32,
    pub max_drop_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct LicenseBurn {
    pub id_hash_hex: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct ChunkData {
    pub bytes: Vec<u8>,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct ChunkBatchData {
    pub bytes: Vec<u8>,
    pub expires_at: i64,
    pub actual_count: u32,
}

#[derive(Debug, Clone)]
pub struct ChallengeRecord {
    pub nonce: String,
    pub difficulty: u8,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct CreatedDrop {
    pub raw_drop_id: String,
    pub log_id: String,
}

#[derive(Debug, Clone)]
pub struct ClaimOutcome {
    pub expires_at: i64,
    pub chunk_count: u64,
    pub total_ciphertext_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SweepReport {
    pub drops_deleted: u64,
    pub challenges_deleted: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayStats {
    pub drops_uploading: u64,
    pub drops_ready: u64,
    pub drops_claimed: u64,
    pub total_ciphertext_bytes: u64,
    pub active_pow_challenges: u64,
}

#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
    drops_dir: PathBuf,
    config: RelayConfig,
}

impl Store {
    pub fn open(config: RelayConfig) -> Result<Self, ApiError> {
        fs::create_dir_all(&config.data_dir).map_err(|_| ApiError::Internal)?;
        let drops_dir = config.data_dir.join("drops");
        fs::create_dir_all(&drops_dir).map_err(|_| ApiError::Internal)?;

        let db_path = config.data_dir.join("relay.db");
        let conn = Connection::open(db_path).map_err(|_| ApiError::Internal)?;
        conn.execute_batch(
            "PRAGMA temp_store = MEMORY;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|_| ApiError::Internal)?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|_| ApiError::Internal)?;

        migrate_drops_per_drop_limits(&conn, &config)?;
        cleanup_orphan_blobs(&conn, &drops_dir)?;

        Ok(Self {
            conn: Mutex::new(conn),
            drops_dir,
            config,
        })
    }

    /// Lightweight pre-check used before buffering chunk request bodies into RAM (H-1).
    pub fn check_uploading(
        &self,
        drop_key: &DropKey,
        expected_index: u32,
        now_secs: i64,
    ) -> Result<(), ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let row: Option<DropRow> = {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT db_key, state, created_at, claimed_at, expires_at, chunk_count, total_bytes, max_drop_bytes, unclaimed_ttl_secs, auth_mode, credits_attached, ttl_multiplier
                       FROM drops
                      WHERE db_key = ?1",
                )
                .map_err(|_| ApiError::Internal)?;
            let found = stmt
                .query_row(params![&drop_key.db_key], |r| {
                    Ok(DropRow {
                        db_key: r.get(0)?,
                        state: r.get(1)?,
                        created_at: r.get(2)?,
                        claimed_at: r.get(3)?,
                        expires_at: r.get(4)?,
                        chunk_count: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                        total_bytes: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
                        max_drop_bytes: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
                        unclaimed_ttl_secs: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                        auth_mode: r.get(9)?,
                        credits_attached: u32::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
                        ttl_multiplier: u32::try_from(r.get::<_, i64>(11)?).unwrap_or(1).max(1),
                    })
                })
                .optional()
                .map_err(|_| ApiError::Internal)?;
            match found {
                Some(r) if ct_eq_db_key(&r.db_key, &drop_key.db_key) => Some(r),
                _ => None,
            }
        };

        let Some(row) = row else {
            return Err(ApiError::DropNotFound);
        };

        if now_secs >= row.expires_at {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| ApiError::Internal)?;
            let deleted = tx
                .execute(
                    "DELETE FROM drops WHERE db_key = ?1 AND expires_at <= ?2",
                    params![&row.db_key, now_secs],
                )
                .map_err(|_| ApiError::Internal)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            if deleted == 1 {
                let _ = fs::remove_file(self.blob_path(&row.db_key));
                tracing::info!(
                    event = "drop_expired_deleted",
                    log_id = %drop_key.log_id,
                    bytes = row.total_bytes,
                    ts = now_secs,
                    status = 404u16
                );
            }
            return Err(ApiError::DropNotFound);
        }

        if row.state != "uploading" {
            return Err(ApiError::DropFinalized {
                expires_at: Some(row.expires_at),
            });
        }

        if u64::from(expected_index) != row.chunk_count {
            let expected = u32::try_from(row.chunk_count).unwrap_or(u32::MAX);
            return Err(ApiError::ChunkOutOfOrder {
                expected_index: expected,
            });
        }

        Ok(())
    }

    pub fn drops_dir(&self) -> &Path {
        &self.drops_dir
    }

    pub fn blob_path(&self, db_key: &str) -> PathBuf {
        self.drops_dir.join(db_key)
    }

    pub fn issue_pow_challenge(&self, now_secs: i64) -> Result<ChallengeRecord, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let window_start = now_secs.saturating_sub(60);
        tx.execute(
            "DELETE FROM drop_creation_events WHERE created_at < ?1",
            params![window_start],
        )
        .map_err(|_| ApiError::Internal)?;
        tx.execute(
            "DELETE FROM pow_challenges WHERE expires_at <= ?1",
            params![now_secs],
        )
        .map_err(|_| ApiError::Internal)?;

        let active_challenges: i64 = tx
            .query_row("SELECT COUNT(*) FROM pow_challenges", [], |row| row.get(0))
            .map_err(|_| ApiError::Internal)?;
        if active_challenges >= MAX_ACTIVE_POW_CHALLENGES as i64 {
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Err(ApiError::RateLimited {
                retry_after_secs: 5,
            });
        }

        let window_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM drop_creation_events WHERE created_at >= ?1",
                params![window_start],
                |row| row.get(0),
            )
            .map_err(|_| ApiError::Internal)?;

        let difficulty = compute_adaptive_difficulty(
            self.config.pow_difficulty,
            self.config.pow_adaptive_threshold,
            self.config.pow_max_difficulty,
            u64::try_from(window_count).unwrap_or(0),
        );

        let nonce = generate_nonce_hex()?;
        let expires_at = now_secs.saturating_add(
            i64::try_from(self.config.pow_ttl_secs).map_err(|_| ApiError::Internal)?,
        );

        tx.execute(
            "INSERT INTO pow_challenges (nonce, difficulty, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![&nonce, i64::from(difficulty), now_secs, expires_at],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.commit().map_err(|_| ApiError::Internal)?;

        Ok(ChallengeRecord {
            nonce,
            difficulty,
            expires_at,
        })
    }

    pub fn create_drop(
        &self,
        nonce_hex: &str,
        counter: u64,
        now_secs: i64,
    ) -> Result<CreatedDrop, ApiError> {
        self.create_drop_with_limits(
            nonce_hex,
            counter,
            now_secs,
            self.config.max_drop_bytes,
            self.config.unclaimed_ttl_secs,
            None,
        )
    }

    pub fn create_drop_with_limits(
        &self,
        nonce_hex: &str,
        counter: u64,
        now_secs: i64,
        max_drop_bytes: u64,
        unclaimed_ttl_secs: u64,
        license: Option<&LicenseBurn>,
    ) -> Result<CreatedDrop, ApiError> {
        let nonce_bytes = decode_nonce_hex(nonce_hex)?;

        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let challenge: Option<(i64, i64)> = tx
            .query_row(
                "SELECT difficulty, expires_at FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Internal)?;

        let Some((difficulty_i64, expires_at)) = challenge else {
            return Err(ApiError::PowExpired(
                "pow challenge unknown or already used".to_string(),
            ));
        };

        if expires_at <= now_secs {
            tx.execute(
                "DELETE FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
            )
            .map_err(|_| ApiError::Internal)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Err(ApiError::PowExpired("pow challenge expired".to_string()));
        }

        let difficulty = u8::try_from(difficulty_i64).map_err(|_| ApiError::Internal)?;
        if !verify_pow(&nonce_bytes, counter, difficulty) {
            return Err(ApiError::PowInvalid(
                "pow solution does not meet difficulty".to_string(),
            ));
        }

        let burned = tx
            .execute(
                "DELETE FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
            )
            .map_err(|_| ApiError::Internal)?;
        if burned != 1 {
            return Err(ApiError::PowExpired(
                "pow challenge already used".to_string(),
            ));
        }

        let (raw_drop_id, drop_key) = generate_drop_id()?;
        if let Some(lic) = license {
            burn_license(
                &tx,
                &lic.id_hash_hex,
                now_secs,
                lic.expires_at,
                &drop_key.db_key,
            )?;
        }

        let drop_expires_at = now_secs.saturating_add(
            i64::try_from(self.config.upload_idle_secs).map_err(|_| ApiError::Internal)?,
        );

        let auth_mode = if license.is_some() { "license" } else { "free" };
        tx.execute(
            "INSERT INTO drops (db_key, state, created_at, expires_at, chunk_count, total_bytes, max_drop_bytes, unclaimed_ttl_secs, auth_mode, credits_attached, ttl_multiplier)
             VALUES (?1, 'uploading', ?2, ?3, 0, 0, ?4, ?5, ?6, 0, 1)",
            params![
                &drop_key.db_key,
                now_secs,
                drop_expires_at,
                i64::try_from(max_drop_bytes).map_err(|_| ApiError::Internal)?,
                i64::try_from(unclaimed_ttl_secs).map_err(|_| ApiError::Internal)?,
                auth_mode,
            ],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.execute(
            "INSERT INTO drop_creation_events (created_at) VALUES (?1)",
            params![now_secs],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.commit().map_err(|_| ApiError::Internal)?;

        Ok(CreatedDrop {
            raw_drop_id,
            log_id: drop_key.log_id,
        })
    }

    pub fn get_epoch_key(&self, kid: &str) -> Result<Option<PinnedEpochKey>, ApiError> {
        let conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        conn.query_row(
            "SELECT kid, pkcs1_der, spki_sha256, expires_at FROM epoch_keys WHERE kid = ?1",
            params![kid],
            |r| {
                Ok(PinnedEpochKey {
                    kid: r.get(0)?,
                    pkcs1_der: r.get(1)?,
                    spki_sha256: r.get(2)?,
                    expires_at: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|_| ApiError::Internal)
    }

    pub fn list_epoch_keys(&self) -> Result<Vec<PinnedEpochKey>, ApiError> {
        let conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let mut stmt = conn
            .prepare(
                "SELECT kid, pkcs1_der, spki_sha256, expires_at
                   FROM epoch_keys
                  ORDER BY kid ASC",
            )
            .map_err(|_| ApiError::Internal)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PinnedEpochKey {
                    kid: r.get(0)?,
                    pkcs1_der: r.get(1)?,
                    spki_sha256: r.get(2)?,
                    expires_at: r.get(3)?,
                })
            })
            .map_err(|_| ApiError::Internal)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|_| ApiError::Internal)?);
        }
        Ok(out)
    }

    pub fn delete_epoch_key(&self, kid: &str) -> Result<bool, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;
        let deleted = tx
            .execute("DELETE FROM epoch_keys WHERE kid = ?1", params![kid])
            .map_err(|_| ApiError::Internal)?;
        tx.commit().map_err(|_| ApiError::Internal)?;
        Ok(deleted > 0)
    }

    pub fn count_drop_credit_acks(&self) -> Result<u64, ApiError> {
        let conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM drop_credit_acks", [], |r| r.get(0))
            .map_err(|_| ApiError::Internal)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_drop_with_credits(
        &self,
        nonce_hex: &str,
        counter: u64,
        now_secs: i64,
        max_drop_bytes: u64,
        unclaimed_ttl_secs: u64,
        ttl_multiplier: u32,
        credits: &[VerifiedCredit],
        epoch_key: Option<&VerifiedEpochKey>,
    ) -> Result<CreatedDrop, ApiError> {
        let nonce_bytes = decode_nonce_hex(nonce_hex)?;

        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let challenge: Option<(i64, i64)> = tx
            .query_row(
                "SELECT difficulty, expires_at FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| ApiError::Internal)?;

        let Some((difficulty_i64, expires_at)) = challenge else {
            return Err(ApiError::PowExpired(
                "pow challenge unknown or already used".to_string(),
            ));
        };

        if expires_at <= now_secs {
            tx.execute(
                "DELETE FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
            )
            .map_err(|_| ApiError::Internal)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Err(ApiError::PowExpired("pow challenge expired".to_string()));
        }

        let difficulty = u8::try_from(difficulty_i64).map_err(|_| ApiError::Internal)?;
        if !verify_pow(&nonce_bytes, counter, difficulty) {
            return Err(ApiError::PowInvalid(
                "pow solution does not meet difficulty".to_string(),
            ));
        }

        let burned = tx
            .execute(
                "DELETE FROM pow_challenges WHERE nonce = ?1",
                params![nonce_hex],
            )
            .map_err(|_| ApiError::Internal)?;
        if burned != 1 {
            return Err(ApiError::PowExpired(
                "pow challenge already used".to_string(),
            ));
        }

        if let Some(ek) = epoch_key {
            pin_epoch_key_in_tx(&tx, ek)?;
        }

        for credit in credits {
            burn_credit_in_tx(&tx, &credit.nullifier, now_secs, credit.expires_at)?;
        }

        let (raw_drop_id, drop_key) = generate_drop_id()?;
        let drop_expires_at = now_secs.saturating_add(
            i64::try_from(self.config.upload_idle_secs).map_err(|_| ApiError::Internal)?,
        );
        let credits_attached = i64::try_from(credits.len()).map_err(|_| ApiError::Internal)?;

        tx.execute(
            "INSERT INTO drops (db_key, state, created_at, expires_at, chunk_count, total_bytes, max_drop_bytes, unclaimed_ttl_secs, auth_mode, credits_attached, ttl_multiplier)
             VALUES (?1, 'uploading', ?2, ?3, 0, 0, ?4, ?5, 'credits', ?6, ?7)",
            params![
                &drop_key.db_key,
                now_secs,
                drop_expires_at,
                i64::try_from(max_drop_bytes).map_err(|_| ApiError::Internal)?,
                i64::try_from(unclaimed_ttl_secs).map_err(|_| ApiError::Internal)?,
                credits_attached,
                i64::from(ttl_multiplier.max(1)),
            ],
        )
        .map_err(|_| ApiError::Internal)?;

        for credit in credits {
            tx.execute(
                "INSERT INTO drop_credit_acks (db_key, nullifier) VALUES (?1, ?2)",
                params![&drop_key.db_key, &credit.nullifier],
            )
            .map_err(|_| ApiError::Internal)?;
        }

        tx.execute(
            "INSERT INTO drop_creation_events (created_at) VALUES (?1)",
            params![now_secs],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.commit().map_err(|_| ApiError::Internal)?;

        Ok(CreatedDrop {
            raw_drop_id,
            log_id: drop_key.log_id,
        })
    }

    pub fn attach_credits(
        &self,
        drop_key: &DropKey,
        credits: &[VerifiedCredit],
        epoch_key: Option<&VerifiedEpochKey>,
        now_secs: i64,
    ) -> Result<AttachCreditsOutcome, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
            return Err(ApiError::DropNotFound);
        };

        if now_secs >= row.expires_at {
            delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Err(ApiError::DropNotFound);
        }

        if row.state != "uploading" {
            return Err(ApiError::DropFinalized {
                expires_at: Some(row.expires_at),
            });
        }

        if row.auth_mode != "credits" {
            return Err(ApiError::BadRequest(
                "credits can only be attached to drops created with blind credits".to_string(),
            ));
        }

        if let Some(ek) = epoch_key {
            pin_epoch_key_in_tx(&tx, ek)?;
        }

        // Partition credits into already-ACK'd on THIS drop (idempotent lost-ACK retry)
        // vs brand-new credits to burn.
        let mut new_credits: Vec<&VerifiedCredit> = Vec::with_capacity(credits.len());
        for credit in credits {
            let already_acked: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM drop_credit_acks WHERE db_key = ?1 AND nullifier = ?2",
                    params![&row.db_key, &credit.nullifier],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| ApiError::Internal)?;
            if already_acked.is_none() {
                new_credits.push(credit);
            }
        }

        if new_credits.is_empty() {
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Ok(AttachCreditsOutcome {
                credits_attached: row.credits_attached,
                max_drop_bytes: row.max_drop_bytes,
            });
        }

        let added = u32::try_from(new_credits.len()).map_err(|_| ApiError::CreditLimitExceeded)?;
        let new_credits_attached = row
            .credits_attached
            .checked_add(added)
            .ok_or(ApiError::CreditLimitExceeded)?;
        let ttl_mult = row.ttl_multiplier.max(1);
        let max_credits_for_ttl =
            max_units_for_drop_cap(self.config.licensed_max_drop_bytes).saturating_mul(ttl_mult);
        if new_credits_attached > max_credits_for_ttl {
            return Err(ApiError::CreditLimitExceeded);
        }
        let effective_units = u64::from(new_credits_attached / ttl_mult);
        let new_max_drop_bytes = exact_purb_wire_v2(
            effective_units
                .checked_mul(CREDIT_UNIT_BYTES)
                .ok_or(ApiError::CreditLimitExceeded)?,
        );
        if new_max_drop_bytes > self.config.licensed_max_drop_bytes {
            return Err(ApiError::CreditLimitExceeded);
        }

        for credit in &new_credits {
            burn_credit_in_tx(&tx, &credit.nullifier, now_secs, credit.expires_at)?;
            tx.execute(
                "INSERT INTO drop_credit_acks (db_key, nullifier) VALUES (?1, ?2)",
                params![&row.db_key, &credit.nullifier],
            )
            .map_err(|_| ApiError::Internal)?;
        }

        tx.execute(
            "UPDATE drops SET credits_attached = ?1, max_drop_bytes = ?2 WHERE db_key = ?3",
            params![
                i64::from(new_credits_attached),
                i64::try_from(new_max_drop_bytes).map_err(|_| ApiError::Internal)?,
                &row.db_key,
            ],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.commit().map_err(|_| ApiError::Internal)?;

        Ok(AttachCreditsOutcome {
            credits_attached: new_credits_attached,
            max_drop_bytes: new_max_drop_bytes,
        })
    }

    pub fn put_chunk(
        &self,
        drop_key: &DropKey,
        index: u32,
        bytes: &[u8],
        finalize: bool,
        now_secs: i64,
    ) -> Result<i64, ApiError> {
        let chunk_len = bytes.len() as u64;

        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
            return Err(ApiError::DropNotFound);
        };

        if now_secs >= row.expires_at {
            delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            tracing::info!(
                event = "drop_expired_deleted",
                log_id = %drop_key.log_id,
                bytes = row.total_bytes,
                ts = now_secs,
                status = 404u16
            );
            return Err(ApiError::DropNotFound);
        }

        if row.state != "uploading" {
            return Err(ApiError::DropFinalized {
                expires_at: Some(row.expires_at),
            });
        }

        if u64::from(index) != row.chunk_count {
            let expected_index = u32::try_from(row.chunk_count).unwrap_or(u32::MAX);
            return Err(ApiError::ChunkOutOfOrder { expected_index });
        }

        let max_chunks = row.max_drop_bytes / 65_536 + 4;
        if row.chunk_count >= max_chunks {
            return Err(ApiError::ChunkCountCapReached);
        }

        let new_total = row
            .total_bytes
            .checked_add(chunk_len)
            .ok_or(ApiError::DropTooLarge)?;
        if new_total > row.max_drop_bytes {
            return Err(ApiError::DropTooLarge);
        }

        if self.config.max_total_bytes > 0 {
            let relay_used_i64: i64 = tx
                .query_row("SELECT COALESCE(SUM(total_bytes), 0) FROM drops", [], |r| {
                    r.get(0)
                })
                .map_err(|_| ApiError::Internal)?;
            let relay_used = u64::try_from(relay_used_i64).unwrap_or(0);
            let projected = relay_used
                .checked_add(chunk_len)
                .ok_or(ApiError::StorageFull)?;
            if projected > self.config.max_total_bytes {
                return Err(ApiError::StorageFull);
            }
        }

        let path = self.blob_path(&row.db_key);
        write_chunk_at_offset(&path, row.total_bytes, bytes)?;

        let new_count = row.chunk_count + 1;
        let new_state = if finalize { "ready" } else { "uploading" };
        let new_expires_at = if finalize {
            now_secs.saturating_add(
                i64::try_from(row.unclaimed_ttl_secs).map_err(|_| ApiError::Internal)?,
            )
        } else {
            let idle_exp = now_secs.saturating_add(
                i64::try_from(self.config.upload_idle_secs).map_err(|_| ApiError::Internal)?,
            );
            let max_exp = row.created_at.saturating_add(
                i64::try_from(self.config.max_claim_secs).map_err(|_| ApiError::Internal)?,
            );
            idle_exp.min(max_exp)
        };

        let db_result: Result<(), ApiError> = (|| {
            tx.execute(
                "INSERT INTO chunks (db_key, idx, offset, len) VALUES (?1, ?2, ?3, ?4)",
                params![
                    &row.db_key,
                    i64::from(index),
                    i64::try_from(row.total_bytes).map_err(|_| ApiError::Internal)?,
                    i64::try_from(chunk_len).map_err(|_| ApiError::Internal)?,
                ],
            )
            .map_err(|_| ApiError::Internal)?;

            tx.execute(
                "UPDATE drops SET chunk_count = ?1, total_bytes = ?2, state = ?3, expires_at = ?4 WHERE db_key = ?5",
                params![
                    i64::try_from(new_count).map_err(|_| ApiError::Internal)?,
                    i64::try_from(new_total).map_err(|_| ApiError::Internal)?,
                    new_state,
                    new_expires_at,
                    &row.db_key,
                ],
            )
            .map_err(|_| ApiError::Internal)?;

            if finalize {
                tx.execute(
                    "DELETE FROM drop_credit_acks WHERE db_key = ?1",
                    params![&row.db_key],
                )
                .map_err(|_| ApiError::Internal)?;
            }

            tx.commit().map_err(|_| ApiError::Internal)?;
            Ok(())
        })();

        if let Err(err) = db_result {
            rollback_blob_write(&path, row.total_bytes);
            return Err(err);
        }

        Ok(new_expires_at)
    }

    pub fn put_chunk_batch(
        &self,
        drop_key: &DropKey,
        start: u32,
        chunks: &[&[u8]],
        finalize: bool,
        now_secs: i64,
    ) -> Result<(usize, i64), ApiError> {
        let batch_count = chunks.len() as u64;
        let mut total_batch_bytes: u64 = 0;
        for c in chunks {
            total_batch_bytes = total_batch_bytes
                .checked_add(c.len() as u64)
                .ok_or(ApiError::DropTooLarge)?;
        }

        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
            return Err(ApiError::DropNotFound);
        };

        if now_secs >= row.expires_at {
            delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            tracing::info!(
                event = "drop_expired_deleted",
                log_id = %drop_key.log_id,
                bytes = row.total_bytes,
                ts = now_secs,
                status = 404u16
            );
            return Err(ApiError::DropNotFound);
        }

        if row.state != "uploading" {
            return Err(ApiError::DropFinalized {
                expires_at: Some(row.expires_at),
            });
        }

        if u64::from(start) != row.chunk_count {
            let expected_index = u32::try_from(row.chunk_count).unwrap_or(u32::MAX);
            return Err(ApiError::ChunkOutOfOrder { expected_index });
        }

        let max_chunks = row.max_drop_bytes / 65_536 + 4;
        if row
            .chunk_count
            .checked_add(batch_count)
            .is_none_or(|n| n > max_chunks)
        {
            return Err(ApiError::ChunkCountCapReached);
        }

        let new_total = row
            .total_bytes
            .checked_add(total_batch_bytes)
            .ok_or(ApiError::DropTooLarge)?;
        if new_total > row.max_drop_bytes {
            return Err(ApiError::DropTooLarge);
        }

        if self.config.max_total_bytes > 0 {
            let relay_used_i64: i64 = tx
                .query_row("SELECT COALESCE(SUM(total_bytes), 0) FROM drops", [], |r| {
                    r.get(0)
                })
                .map_err(|_| ApiError::Internal)?;
            let relay_used = u64::try_from(relay_used_i64).unwrap_or(0);
            let projected = relay_used
                .checked_add(total_batch_bytes)
                .ok_or(ApiError::StorageFull)?;
            if projected > self.config.max_total_bytes {
                return Err(ApiError::StorageFull);
            }
        }

        let path = self.blob_path(&row.db_key);
        write_chunks_at_offset(&path, row.total_bytes, chunks)?;

        let new_count = row.chunk_count + batch_count;
        let new_state = if finalize { "ready" } else { "uploading" };
        let new_expires_at = if finalize {
            now_secs.saturating_add(
                i64::try_from(row.unclaimed_ttl_secs).map_err(|_| ApiError::Internal)?,
            )
        } else {
            let idle_exp = now_secs.saturating_add(
                i64::try_from(self.config.upload_idle_secs).map_err(|_| ApiError::Internal)?,
            );
            let max_exp = row.created_at.saturating_add(
                i64::try_from(self.config.max_claim_secs).map_err(|_| ApiError::Internal)?,
            );
            idle_exp.min(max_exp)
        };

        let db_result: Result<(), ApiError> = (|| {
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO chunks (db_key, idx, offset, len) VALUES (?1, ?2, ?3, ?4)",
                    )
                    .map_err(|_| ApiError::Internal)?;
                let mut offset = row.total_bytes;
                for (i, chunk) in chunks.iter().enumerate() {
                    let idx = u64::from(start) + (i as u64);
                    let len = chunk.len() as u64;
                    stmt.execute(params![
                        &row.db_key,
                        i64::try_from(idx).map_err(|_| ApiError::Internal)?,
                        i64::try_from(offset).map_err(|_| ApiError::Internal)?,
                        i64::try_from(len).map_err(|_| ApiError::Internal)?,
                    ])
                    .map_err(|_| ApiError::Internal)?;
                    offset += len;
                }
            }

            tx.execute(
                "UPDATE drops SET chunk_count = ?1, total_bytes = ?2, state = ?3, expires_at = ?4 WHERE db_key = ?5",
                params![
                    i64::try_from(new_count).map_err(|_| ApiError::Internal)?,
                    i64::try_from(new_total).map_err(|_| ApiError::Internal)?,
                    new_state,
                    new_expires_at,
                    &row.db_key,
                ],
            )
            .map_err(|_| ApiError::Internal)?;

            if finalize {
                tx.execute(
                    "DELETE FROM drop_credit_acks WHERE db_key = ?1",
                    params![&row.db_key],
                )
                .map_err(|_| ApiError::Internal)?;
            }

            tx.commit().map_err(|_| ApiError::Internal)?;
            Ok(())
        })();

        if let Err(err) = db_result {
            rollback_blob_write(&path, row.total_bytes);
            return Err(err);
        }

        let total_usize = usize::try_from(total_batch_bytes).map_err(|_| ApiError::Internal)?;
        Ok((total_usize, new_expires_at))
    }

    pub fn claim_drop(&self, drop_key: &DropKey, now_secs: i64) -> Result<ClaimOutcome, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
            return Err(ApiError::DropNotFound);
        };

        if now_secs >= row.expires_at {
            delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
            tx.commit().map_err(|_| ApiError::Internal)?;
            tracing::info!(
                event = "drop_expired_deleted",
                log_id = %drop_key.log_id,
                bytes = row.total_bytes,
                ts = now_secs,
                status = 404u16
            );
            return Err(ApiError::DropNotFound);
        }

        let grace = self
            .config
            .grace_secs
            .min(MAX_GRACE_SECS)
            .min(self.config.max_claim_secs);
        let new_expires_at =
            now_secs.saturating_add(i64::try_from(grace).map_err(|_| ApiError::Internal)?);

        let updated = tx
            .execute(
                "UPDATE drops
                    SET state = 'claimed', claimed_at = ?1, expires_at = ?2
                  WHERE db_key = ?3 AND state = 'ready'",
                params![now_secs, new_expires_at, &row.db_key],
            )
            .map_err(|_| ApiError::Internal)?;

        if updated == 1 {
            tx.commit().map_err(|_| ApiError::Internal)?;
            return Ok(ClaimOutcome {
                expires_at: new_expires_at,
                chunk_count: row.chunk_count,
                total_ciphertext_bytes: row.total_bytes,
            });
        }

        if row.state == "uploading" {
            return Err(ApiError::DropNotReady(
                "drop upload is not finalized".to_string(),
            ));
        }

        Err(ApiError::DropGone)
    }

    pub fn get_chunk(
        &self,
        drop_key: &DropKey,
        index: u32,
        now_secs: i64,
    ) -> Result<ChunkData, ApiError> {
        let (path, offset, len, renewed_expires) = {
            let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| ApiError::Internal)?;

            let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
                return Err(ApiError::DropNotFound);
            };

            if now_secs >= row.expires_at {
                delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
                tx.commit().map_err(|_| ApiError::Internal)?;
                tracing::info!(
                    event = "drop_expired_deleted",
                    log_id = %drop_key.log_id,
                    bytes = row.total_bytes,
                    ts = now_secs,
                    status = 404u16
                );
                return Err(ApiError::DropNotFound);
            }

            if row.state != "claimed" {
                return Err(ApiError::DropNotReady(
                    "drop must be claimed before download".to_string(),
                ));
            }

            let chunk_meta: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT offset, len FROM chunks WHERE db_key = ?1 AND idx = ?2",
                    params![&row.db_key, i64::from(index)],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|_| ApiError::Internal)?;

            let Some((offset_i64, len_i64)) = chunk_meta else {
                return Err(ApiError::ChunkNotFound);
            };

            // Sliding grace renewal capped by claimed_at + max_claim_secs.
            let grace = i64::try_from(self.config.grace_secs.min(MAX_GRACE_SECS))
                .map_err(|_| ApiError::Internal)?;
            let max_claim =
                i64::try_from(self.config.max_claim_secs).map_err(|_| ApiError::Internal)?;
            let claimed_at = row.claimed_at.unwrap_or(row.created_at);
            let new_expires = now_secs.saturating_add(grace);
            let capped = claimed_at.saturating_add(max_claim);
            let renewed_expires = row.expires_at.max(new_expires.min(capped));

            if renewed_expires > row.expires_at {
                tx.execute(
                    "UPDATE drops SET expires_at = ?1 WHERE db_key = ?2",
                    params![renewed_expires, &row.db_key],
                )
                .map_err(|_| ApiError::Internal)?;
                tx.commit().map_err(|_| ApiError::Internal)?;
            }

            let offset = u64::try_from(offset_i64).map_err(|_| ApiError::Internal)?;
            let len = usize::try_from(len_i64).map_err(|_| ApiError::Internal)?;
            let path = self.blob_path(&row.db_key);
            (path, offset, len, renewed_expires)
        };

        // File I/O runs outside the SQLite mutex (append-only blob offsets).
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ApiError::DropNotFound);
            }
            Err(_) => return Err(ApiError::Internal),
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ApiError::Internal)?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf).map_err(|_| ApiError::Internal)?;

        Ok(ChunkData {
            bytes: buf,
            expires_at: renewed_expires,
        })
    }

    pub fn get_chunk_batch(
        &self,
        drop_key: &DropKey,
        start: u32,
        count: u32,
        now_secs: i64,
    ) -> Result<ChunkBatchData, ApiError> {
        let (path, metas, renewed_expires) = {
            let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| ApiError::Internal)?;

            let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
                return Err(ApiError::DropNotFound);
            };

            if now_secs >= row.expires_at {
                delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
                tx.commit().map_err(|_| ApiError::Internal)?;
                tracing::info!(
                    event = "drop_expired_deleted",
                    log_id = %drop_key.log_id,
                    bytes = row.total_bytes,
                    ts = now_secs,
                    status = 404u16
                );
                return Err(ApiError::DropNotFound);
            }

            if row.state != "claimed" {
                return Err(ApiError::DropNotReady(
                    "drop must be claimed before download".to_string(),
                ));
            }

            let start_u64 = u64::from(start);
            if start_u64 >= row.chunk_count {
                return Err(ApiError::ChunkNotFound);
            }

            let actual_count = u64::from(count).min(row.chunk_count - start_u64);
            let end_u64 = start_u64
                .checked_add(actual_count)
                .ok_or(ApiError::Internal)?;

            let metas: Vec<(u64, u64, usize)> = {
                let mut stmt = tx
                    .prepare_cached(
                        "SELECT idx, offset, len FROM chunks
                          WHERE db_key = ?1 AND idx >= ?2 AND idx < ?3
                          ORDER BY idx ASC",
                    )
                    .map_err(|_| ApiError::Internal)?;
                let rows = stmt
                    .query_map(
                        params![
                            &row.db_key,
                            i64::try_from(start_u64).map_err(|_| ApiError::Internal)?,
                            i64::try_from(end_u64).map_err(|_| ApiError::Internal)?,
                        ],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, i64>(2)?,
                            ))
                        },
                    )
                    .map_err(|_| ApiError::Internal)?;
                let mut out = Vec::with_capacity(actual_count as usize);
                for item in rows {
                    let (idx_i64, off_i64, len_i64) = item.map_err(|_| ApiError::Internal)?;
                    let idx = u64::try_from(idx_i64).map_err(|_| ApiError::Internal)?;
                    let off = u64::try_from(off_i64).map_err(|_| ApiError::Internal)?;
                    let len = usize::try_from(len_i64).map_err(|_| ApiError::Internal)?;
                    out.push((idx, off, len));
                }
                out
            };

            if metas.len() as u64 != actual_count {
                return Err(ApiError::Internal);
            }
            for (i, &(idx, _, _)) in metas.iter().enumerate() {
                if idx != start_u64 + (i as u64) {
                    return Err(ApiError::Internal);
                }
            }

            // Sliding grace renewal capped by claimed_at + max_claim_secs.
            let grace = i64::try_from(self.config.grace_secs.min(MAX_GRACE_SECS))
                .map_err(|_| ApiError::Internal)?;
            let max_claim =
                i64::try_from(self.config.max_claim_secs).map_err(|_| ApiError::Internal)?;
            let claimed_at = row.claimed_at.unwrap_or(row.created_at);
            let new_expires = now_secs.saturating_add(grace);
            let capped = claimed_at.saturating_add(max_claim);
            let renewed_expires = row.expires_at.max(new_expires.min(capped));

            if renewed_expires > row.expires_at {
                tx.execute(
                    "UPDATE drops SET expires_at = ?1 WHERE db_key = ?2",
                    params![renewed_expires, &row.db_key],
                )
                .map_err(|_| ApiError::Internal)?;
                tx.commit().map_err(|_| ApiError::Internal)?;
            }

            let path = self.blob_path(&row.db_key);
            (path, metas, renewed_expires)
        };

        let mut total_framed: usize = 0;
        for &(_, _, len) in &metas {
            total_framed = total_framed
                .checked_add(4)
                .and_then(|v| v.checked_add(len))
                .ok_or(ApiError::Internal)?;
        }

        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ApiError::DropNotFound);
            }
            Err(_) => return Err(ApiError::Internal),
        };

        let mut buf = Vec::with_capacity(total_framed);
        let mut cur_pos: Option<u64> = None;
        for &(_, offset, len) in &metas {
            let len_u32 = u32::try_from(len).map_err(|_| ApiError::Internal)?;
            buf.extend_from_slice(&len_u32.to_be_bytes());
            if cur_pos != Some(offset) {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|_| ApiError::Internal)?;
            }
            let start_pos = buf.len();
            buf.resize(start_pos + len, 0);
            file.read_exact(&mut buf[start_pos..start_pos + len])
                .map_err(|_| ApiError::Internal)?;
            cur_pos = Some(offset + (len as u64));
        }

        let actual_count = u32::try_from(metas.len()).map_err(|_| ApiError::Internal)?;
        Ok(ChunkBatchData {
            bytes: buf,
            expires_at: renewed_expires,
            actual_count,
        })
    }

    pub fn delete_drop(&self, drop_key: &DropKey, now_secs: i64) -> Result<u64, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let Some(row) = fetch_drop(&tx, &drop_key.db_key)? else {
            return Err(ApiError::DropNotFound);
        };

        let expired = now_secs >= row.expires_at;
        delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
        tx.commit().map_err(|_| ApiError::Internal)?;

        if expired {
            tracing::info!(
                event = "drop_expired_deleted",
                log_id = %drop_key.log_id,
                bytes = row.total_bytes,
                ts = now_secs,
                status = 404u16
            );
            return Err(ApiError::DropNotFound);
        }

        Ok(row.total_bytes)
    }

    pub fn sweep_expired(&self, now_secs: i64) -> Result<SweepReport, ApiError> {
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;

        let expired_keys: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT db_key FROM drops WHERE expires_at <= ?1")
                .map_err(|_| ApiError::Internal)?;
            let rows = stmt
                .query_map(params![now_secs], |r| r.get::<_, String>(0))
                .map_err(|_| ApiError::Internal)?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|_| ApiError::Internal)?);
            }
            out
        };

        let mut drops_deleted = 0u64;
        for key in &expired_keys {
            let deleted_rows = (|| -> Result<usize, rusqlite::Error> {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let n = tx.execute(
                    "DELETE FROM drops WHERE db_key = ?1 AND expires_at <= ?2",
                    params![key, now_secs],
                )?;
                tx.commit()?;
                Ok(n)
            })();
            match deleted_rows {
                Ok(1) => {
                    drops_deleted += 1;
                    let path = self.blob_path(key);
                    match fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => {
                            tracing::warn!(
                                event = "sweep_unlink_failed",
                                ts = now_secs,
                                status = 500u16
                            );
                        }
                    }
                }
                Ok(_) => {
                    // Drop was renewed or deleted concurrently; do not unlink its blob.
                }
                Err(_) => {
                    tracing::warn!(
                        event = "sweep_delete_failed",
                        ts = now_secs,
                        status = 500u16
                    );
                }
            }
        }

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;

        let challenges_deleted = tx
            .execute(
                "DELETE FROM pow_challenges WHERE expires_at <= ?1",
                params![now_secs],
            )
            .map_err(|_| ApiError::Internal)? as u64;

        let window_start = now_secs.saturating_sub(60);
        tx.execute(
            "DELETE FROM drop_creation_events WHERE created_at < ?1",
            params![window_start],
        )
        .map_err(|_| ApiError::Internal)?;

        let license_prune_before = now_secs.saturating_sub(3600);
        tx.execute(
            "DELETE FROM used_licenses WHERE expires_at <= ?1",
            params![license_prune_before],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.execute(
            "DELETE FROM used_credits WHERE expires_at <= ?1",
            params![license_prune_before],
        )
        .map_err(|_| ApiError::Internal)?;

        tx.commit().map_err(|_| ApiError::Internal)?;

        Ok(SweepReport {
            drops_deleted,
            challenges_deleted,
        })
    }

    pub fn stats(&self, now_secs: i64) -> Result<RelayStats, ApiError> {
        let conn = self.conn.lock().map_err(|_| ApiError::Internal)?;

        let count_state = |state: &str| -> Result<u64, ApiError> {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM drops WHERE state = ?1 AND expires_at > ?2",
                    params![state, now_secs],
                    |r| r.get(0),
                )
                .map_err(|_| ApiError::Internal)?;
            Ok(u64::try_from(n).unwrap_or(0))
        };

        let total_bytes_i64: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_bytes), 0) FROM drops WHERE expires_at > ?1",
                params![now_secs],
                |r| r.get(0),
            )
            .map_err(|_| ApiError::Internal)?;

        let active_challenges_i64: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pow_challenges WHERE expires_at > ?1",
                params![now_secs],
                |r| r.get(0),
            )
            .map_err(|_| ApiError::Internal)?;

        Ok(RelayStats {
            drops_uploading: count_state("uploading")?,
            drops_ready: count_state("ready")?,
            drops_claimed: count_state("claimed")?,
            total_ciphertext_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
            active_pow_challenges: u64::try_from(active_challenges_i64).unwrap_or(0),
        })
    }

    pub fn list_drops(&self, limit: usize) -> Result<Vec<AdminDropRow>, ApiError> {
        let conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(100);
        let mut stmt = conn
            .prepare(
                "SELECT db_key, state, chunk_count, total_bytes, expires_at, claimed_at
                   FROM drops
                  ORDER BY expires_at DESC
                  LIMIT ?1",
            )
            .map_err(|_| ApiError::Internal)?;
        let rows = stmt
            .query_map(params![limit_i64], |r| {
                Ok(AdminDropRow {
                    db_key: r.get(0)?,
                    state: r.get(1)?,
                    chunk_count: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    total_bytes: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    expires_at: r.get(4)?,
                    claimed_at: r.get(5)?,
                })
            })
            .map_err(|_| ApiError::Internal)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|_| ApiError::Internal)?);
        }
        Ok(out)
    }

    pub fn delete_drop_by_db_key(&self, db_key: &str) -> Result<(), ApiError> {
        if db_key.len() != 64
            || !db_key
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ApiError::BadRequest(
                "db_key must be 64 lowercase hex characters".to_string(),
            ));
        }
        let mut conn = self.conn.lock().map_err(|_| ApiError::Internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Internal)?;
        let Some(row) = fetch_drop(&tx, db_key)? else {
            return Err(ApiError::DropNotFound);
        };
        delete_drop_in_tx(&tx, &self.drops_dir, &row.db_key)?;
        tx.commit().map_err(|_| ApiError::Internal)?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AdminDropRow {
    pub db_key: String,
    pub state: String,
    pub chunk_count: u32,
    pub total_bytes: u64,
    pub expires_at: i64,
    pub claimed_at: Option<i64>,
}

fn cleanup_orphan_blobs(conn: &Connection, drops_dir: &Path) -> Result<(), ApiError> {
    let mut stmt = conn
        .prepare("SELECT db_key FROM drops")
        .map_err(|_| ApiError::Internal)?;
    let live_keys: HashSet<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|_| ApiError::Internal)?
        .collect::<Result<HashSet<_>, _>>()
        .map_err(|_| ApiError::Internal)?;
    drop(stmt);

    let entries = match fs::read_dir(drops_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ApiError::Internal),
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let keep = name.to_str().is_some_and(|s| live_keys.contains(s));
        if !keep {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn migrate_drops_per_drop_limits(conn: &Connection, config: &RelayConfig) -> Result<(), ApiError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(drops)")
        .map_err(|_| ApiError::Internal)?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|_| ApiError::Internal)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ApiError::Internal)?;
    drop(stmt);

    let default_max_bytes = i64::try_from(config.max_drop_bytes).map_err(|_| ApiError::Internal)?;
    let default_unclaimed_ttl =
        i64::try_from(config.unclaimed_ttl_secs).map_err(|_| ApiError::Internal)?;

    if !cols.iter().any(|c| c == "max_drop_bytes") {
        conn.execute(
            "ALTER TABLE drops ADD COLUMN max_drop_bytes INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|_| ApiError::Internal)?;
    }
    conn.execute(
        "UPDATE drops SET max_drop_bytes = ?1 WHERE max_drop_bytes = 0",
        params![default_max_bytes],
    )
    .map_err(|_| ApiError::Internal)?;

    if !cols.iter().any(|c| c == "unclaimed_ttl_secs") {
        conn.execute(
            "ALTER TABLE drops ADD COLUMN unclaimed_ttl_secs INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|_| ApiError::Internal)?;
    }
    conn.execute(
        "UPDATE drops SET unclaimed_ttl_secs = ?1 WHERE unclaimed_ttl_secs = 0",
        params![default_unclaimed_ttl],
    )
    .map_err(|_| ApiError::Internal)?;

    if !cols.iter().any(|c| c == "auth_mode") {
        conn.execute(
            "ALTER TABLE drops ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'free'",
            [],
        )
        .map_err(|_| ApiError::Internal)?;
    }
    if !cols.iter().any(|c| c == "credits_attached") {
        conn.execute(
            "ALTER TABLE drops ADD COLUMN credits_attached INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|_| ApiError::Internal)?;
    }
    if !cols.iter().any(|c| c == "ttl_multiplier") {
        conn.execute(
            "ALTER TABLE drops ADD COLUMN ttl_multiplier INTEGER NOT NULL DEFAULT 1",
            [],
        )
        .map_err(|_| ApiError::Internal)?;
    }

    Ok(())
}

fn pin_epoch_key_in_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &VerifiedEpochKey,
) -> Result<(), ApiError> {
    let existing: Option<(Vec<u8>, String)> = tx
        .query_row(
            "SELECT pkcs1_der, spki_sha256 FROM epoch_keys WHERE kid = ?1",
            params![&key.kid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| ApiError::Internal)?;

    if let Some((stored_pkcs1, stored_sha)) = existing {
        if stored_pkcs1 == key.pkcs1_der && stored_sha == key.spki_sha256 {
            return Ok(());
        }
        return Err(ApiError::EpochCertInvalid(
            "epoch key does not match previously pinned key for this kid".to_string(),
        ));
    }

    tx.execute(
        "INSERT INTO epoch_keys (kid, pkcs1_der, spki_sha256, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![&key.kid, &key.pkcs1_der, &key.spki_sha256, key.expires_at],
    )
    .map_err(|_| ApiError::Internal)?;
    Ok(())
}

fn burn_credit_in_tx(
    tx: &rusqlite::Transaction<'_>,
    nullifier: &str,
    used_at: i64,
    expires_at: i64,
) -> Result<(), ApiError> {
    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO used_credits (nullifier, used_at, expires_at)
             VALUES (?1, ?2, ?3)",
            params![nullifier, used_at, expires_at],
        )
        .map_err(|_| ApiError::Internal)?;
    if inserted == 0 {
        return Err(ApiError::CreditUsed);
    }
    Ok(())
}

fn burn_license(
    tx: &rusqlite::Transaction<'_>,
    license_id_hash: &str,
    used_at: i64,
    expires_at: i64,
    drop_db_key: &str,
) -> Result<(), ApiError> {
    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO used_licenses (license_id_hash, used_at, expires_at, drop_db_key)
             VALUES (?1, ?2, ?3, ?4)",
            params![license_id_hash, used_at, expires_at, drop_db_key],
        )
        .map_err(|_| ApiError::Internal)?;
    if inserted == 0 {
        return Err(ApiError::LicenseUsed);
    }
    Ok(())
}

fn fetch_drop(tx: &rusqlite::Transaction<'_>, db_key: &str) -> Result<Option<DropRow>, ApiError> {
    let row = tx
        .query_row(
            "SELECT db_key, state, created_at, claimed_at, expires_at, chunk_count, total_bytes, max_drop_bytes, unclaimed_ttl_secs, auth_mode, credits_attached, ttl_multiplier
               FROM drops
              WHERE db_key = ?1",
            params![db_key],
            |r| {
                Ok(DropRow {
                    db_key: r.get(0)?,
                    state: r.get(1)?,
                    created_at: r.get(2)?,
                    claimed_at: r.get(3)?,
                    expires_at: r.get(4)?,
                    chunk_count: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    total_bytes: u64::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
                    max_drop_bytes: u64::try_from(r.get::<_, i64>(7)?).unwrap_or(0),
                    unclaimed_ttl_secs: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                    auth_mode: r.get(9)?,
                    credits_attached: u32::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
                    ttl_multiplier: u32::try_from(r.get::<_, i64>(11)?).unwrap_or(1).max(1),
                })
            },
        )
        .optional()
        .map_err(|_| ApiError::Internal)?;

    match row {
        Some(found) if ct_eq_db_key(&found.db_key, db_key) => Ok(Some(found)),
        _ => Ok(None),
    }
}

fn delete_drop_in_tx(
    tx: &rusqlite::Transaction<'_>,
    drops_dir: &Path,
    db_key: &str,
) -> Result<(), ApiError> {
    tx.execute(
        "DELETE FROM drop_credit_acks WHERE db_key = ?1",
        params![db_key],
    )
    .map_err(|_| ApiError::Internal)?;
    tx.execute("DELETE FROM drops WHERE db_key = ?1", params![db_key])
        .map_err(|_| ApiError::Internal)?;
    let path = drops_dir.join(db_key);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ApiError::Internal),
    }
}

fn write_chunk_at_offset(path: &Path, offset: u64, bytes: &[u8]) -> Result<(), ApiError> {
    write_chunks_at_offset(path, offset, &[bytes])
}

fn write_chunks_at_offset(path: &Path, offset: u64, chunks: &[&[u8]]) -> Result<(), ApiError> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|_| ApiError::Internal)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| ApiError::Internal)?;
    for chunk in chunks {
        if file.write_all(chunk).is_err() {
            let _ = file.set_len(offset);
            return Err(ApiError::Internal);
        }
    }
    Ok(())
}

fn rollback_blob_write(path: &Path, prev_len: u64) {
    if prev_len == 0 {
        let _ = fs::remove_file(path);
    } else if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_len(prev_len);
    }
}
