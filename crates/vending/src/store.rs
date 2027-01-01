//! Isolated SQLite order store for `crates/vending` (`vending.db`, WAL mode, 0600 on Unix).
//!
//! Stores zero buyer PII and zero `drop_id` correlation. `claim_secret` is stored
//! only as a domain-separated SHA-256 digest and verified in constant time.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

const CLAIM_HASH_DOMAIN: &[u8] = b"nulldrop/v1/vending-claim";
pub const MAX_ACTIVE_ORDERS: i64 = 50_000;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("signing error: {0}")]
    Sign(String),
    #[error("order capacity exceeded")]
    CapacityExceeded,
}

#[derive(Debug, Clone)]
pub struct NewOrder {
    pub invoice_id: String,
    pub tier: String,
    pub max_drop_bytes: u64,
    pub max_ttl_secs: u64,
    pub valid_days: u64,
    pub claim_hash: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct OrderMeta {
    pub invoice_id: String,
    pub tier: String,
    pub max_drop_bytes: u64,
    pub max_ttl_secs: u64,
    pub valid_days: u64,
}

#[derive(Debug, Clone)]
pub struct ClaimedOrderView {
    pub invoice_id: String,
    pub tier: String,
    pub status: String,
    pub license_blob: Option<Zeroizing<String>>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleOutcome {
    SettledNow,
    AlreadyPaid,
    NotFound,
}

pub fn hash_claim_secret(secret_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CLAIM_HASH_DOMAIN);
    hasher.update(secret_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Clone)]
pub struct VendingStore {
    conn: Arc<Mutex<Connection>>,
}

impl VendingStore {
    pub fn open(data_dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))?;
        }

        let db_path = data_dir.join("vending.db");
        let conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        }

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm"] {
                let sidecar = data_dir.join(format!("vending.db{suffix}"));
                if sidecar.exists() {
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600))?;
                }
            }
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS orders (
                invoice_id TEXT PRIMARY KEY,
                tier TEXT NOT NULL,
                max_drop_bytes INTEGER NOT NULL,
                max_ttl_secs INTEGER NOT NULL,
                valid_days INTEGER NOT NULL,
                claim_hash BLOB NOT NULL,
                status TEXT NOT NULL,
                license_blob TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_orders_expires_at ON orders (expires_at);",
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn create_order(&self, order: &NewOrder) -> Result<(), StoreError> {
        self.create_order_with_cap(order, MAX_ACTIVE_ORDERS)
    }

    pub fn create_order_with_cap(
        &self,
        order: &NewOrder,
        max_orders: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM orders WHERE expires_at <= ?1",
            params![order.created_at],
        )?;
        let active_count: i64 = tx.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?;
        if active_count >= max_orders {
            return Err(StoreError::CapacityExceeded);
        }
        tx.execute(
            "INSERT INTO orders (
                invoice_id, tier, max_drop_bytes, max_ttl_secs, valid_days,
                claim_hash, status, license_blob, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', NULL, ?7, ?8)",
            params![
                order.invoice_id,
                order.tier,
                i64::try_from(order.max_drop_bytes).unwrap_or(i64::MAX),
                i64::try_from(order.max_ttl_secs).unwrap_or(i64::MAX),
                i64::try_from(order.valid_days).unwrap_or(i64::MAX),
                order.claim_hash.as_slice(),
                order.created_at,
                order.expires_at,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically settle an order at most once (`WHERE invoice_id = ? AND license_blob IS NULL`).
    pub fn settle_order_idempotent<F>(
        &self,
        invoice_id: &str,
        new_expires_at: i64,
        sign_fn: F,
    ) -> Result<SettleOutcome, StoreError>
    where
        F: FnOnce(&OrderMeta) -> Result<Zeroizing<String>, String>,
    {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, i64, i64, i64, Option<String>)> = tx
            .query_row(
                "SELECT tier, max_drop_bytes, max_ttl_secs, valid_days, license_blob
                 FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((tier, max_drop_bytes, max_ttl_secs, valid_days, existing_blob)) = row else {
            return Ok(SettleOutcome::NotFound);
        };

        if existing_blob.is_some() {
            return Ok(SettleOutcome::AlreadyPaid);
        }

        let meta = OrderMeta {
            invoice_id: invoice_id.to_string(),
            tier,
            max_drop_bytes: u64::try_from(max_drop_bytes.max(0)).unwrap_or(0),
            max_ttl_secs: u64::try_from(max_ttl_secs.max(0)).unwrap_or(0),
            valid_days: u64::try_from(valid_days.max(0)).unwrap_or(0),
        };
        let blob = sign_fn(&meta).map_err(StoreError::Sign)?;

        let updated = tx.execute(
            "UPDATE orders
             SET status = 'paid', license_blob = ?1, expires_at = ?2
             WHERE invoice_id = ?3 AND license_blob IS NULL",
            params![blob.as_str(), new_expires_at, invoice_id],
        )?;
        tx.commit()?;

        if updated == 0 {
            Ok(SettleOutcome::AlreadyPaid)
        } else {
            Ok(SettleOutcome::SettledNow)
        }
    }

    /// Look up an order only when `presented_secret` matches stored `claim_hash` in constant time
    /// and the order has not expired.
    pub fn get_order_for_claim(
        &self,
        invoice_id: &str,
        presented_secret: &[u8],
        now_unix: i64,
    ) -> Result<Option<ClaimedOrderView>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        struct ClaimRow {
            tier: String,
            claim_hash: Vec<u8>,
            status: String,
            license_blob: Option<String>,
            expires_at: i64,
        }

        let row: Option<ClaimRow> = conn
            .query_row(
                "SELECT tier, claim_hash, status, license_blob, expires_at
                 FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| {
                    Ok(ClaimRow {
                        tier: r.get(0)?,
                        claim_hash: r.get(1)?,
                        status: r.get(2)?,
                        license_blob: r.get(3)?,
                        expires_at: r.get(4)?,
                    })
                },
            )
            .optional()?;

        let Some(row) = row else {
            return Ok(None);
        };
        let (tier, stored_hash, status, license_blob, expires_at) = (
            row.tier,
            row.claim_hash,
            row.status,
            row.license_blob,
            row.expires_at,
        );
        if expires_at <= now_unix || stored_hash.len() != 32 {
            return Ok(None);
        }

        let presented_hash = hash_claim_secret(presented_secret);
        let matches: bool = stored_hash.as_slice().ct_eq(&presented_hash).into();
        if !matches {
            return Ok(None);
        }

        Ok(Some(ClaimedOrderView {
            invoice_id: invoice_id.to_string(),
            tier,
            status,
            license_blob: license_blob.map(Zeroizing::new),
            expires_at,
        }))
    }

    /// Check whether an order exists and is not expired (used by demo-checkout UI).
    pub fn order_exists_pending(
        &self,
        invoice_id: &str,
        now_unix: i64,
    ) -> Result<Option<(String, String)>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT tier, status, expires_at FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.and_then(|(tier, status, exp)| {
            if exp > now_unix {
                Some((tier, status))
            } else {
                None
            }
        }))
    }

    /// Return the minted license blob for a settled demo order (demo mode only).
    pub fn get_demo_license_blob(
        &self,
        invoice_id: &str,
        now_unix: i64,
    ) -> Result<Option<Zeroizing<String>>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(Option<String>, i64)> = conn
            .query_row(
                "SELECT license_blob, expires_at FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(blob, exp)| {
            if exp > now_unix {
                blob.map(Zeroizing::new)
            } else {
                None
            }
        }))
    }

    pub fn sweep_expired(&self, now_unix: i64) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM orders WHERE expires_at <= ?1",
            params![now_unix],
        )?;
        tx.commit()?;
        Ok(deleted)
    }
}
