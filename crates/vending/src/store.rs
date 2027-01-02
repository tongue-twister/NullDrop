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
const MINT_REQ_HASH_DOMAIN: &[u8] = b"nulldrop/v1/mint-req\0";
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
    pub units: u32,
    pub fulfillment_mode: String,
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
    pub units: u32,
    pub status: String,
    pub license_blob: Option<Zeroizing<String>>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintReservation {
    /// Caller won the atomic reservation and must now blind-sign and call `complete_mint`.
    Reserved,
    /// Identical `blinded_req_hash` was already signed; return cached signatures (`200 OK`).
    Cached {
        kid: String,
        blind_signatures: Vec<String>,
    },
    /// Order was already minted with a different `blinded_req_hash` (`409 ALREADY_MINTED`).
    AlreadyMinted,
    /// Order exists and matches secret, but `status != 'paid'` (`409 ORDER_NOT_PAID`).
    NotPaid,
    /// `blinded_messages.len() != order.units` (`400 INVALID_COUNT`).
    CountMismatch { expected: u32 },
    /// Order missing, expired, or secret mismatch (`404 ORDER_NOT_FOUND`).
    NotFound,
}

pub fn hash_mint_request(kid: &str, blinded_messages: &[Vec<u8>]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MINT_REQ_HASH_DOMAIN);
    hasher.update(kid.as_bytes());
    hasher.update(b"\0");
    let count = u32::try_from(blinded_messages.len()).unwrap_or(u32::MAX);
    hasher.update(count.to_be_bytes());
    for msg in blinded_messages {
        hasher.update(msg);
    }
    hex::encode(hasher.finalize())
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
                units INTEGER NOT NULL DEFAULT 1,
                fulfillment_mode TEXT NOT NULL DEFAULT 'credits',
                max_drop_bytes INTEGER NOT NULL,
                max_ttl_secs INTEGER NOT NULL,
                valid_days INTEGER NOT NULL,
                claim_hash BLOB NOT NULL,
                status TEXT NOT NULL,
                license_blob TEXT,
                blinded_req_hash TEXT,
                minted_epoch_kid TEXT,
                minted_sigs_json TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_orders_expires_at ON orders (expires_at);",
        )?;

        migrate_orders_schema(&conn)?;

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
                invoice_id, tier, units, fulfillment_mode, max_drop_bytes, max_ttl_secs, valid_days,
                claim_hash, status, license_blob, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', NULL, ?9, ?10)",
            params![
                order.invoice_id,
                order.tier,
                i64::from(order.units.max(1)),
                order.fulfillment_mode,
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

    /// Atomically settle an order at most once, enforcing mutual exclusion between
    /// `fulfillment_mode == 'license'` (mints `license_blob`) and `'credits'`
    /// (`status = 'paid'`, `license_blob = NULL` — never mints `ndl1.`).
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

        struct SettleRow {
            tier: String,
            fulfillment_mode: String,
            max_drop_bytes: i64,
            max_ttl_secs: i64,
            valid_days: i64,
            status: String,
            license_blob: Option<String>,
        }

        let row: Option<SettleRow> = tx
            .query_row(
                "SELECT tier, fulfillment_mode, max_drop_bytes, max_ttl_secs, valid_days, status, license_blob
                 FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| {
                    Ok(SettleRow {
                        tier: r.get(0)?,
                        fulfillment_mode: r.get(1)?,
                        max_drop_bytes: r.get(2)?,
                        max_ttl_secs: r.get(3)?,
                        valid_days: r.get(4)?,
                        status: r.get(5)?,
                        license_blob: r.get(6)?,
                    })
                },
            )
            .optional()?;

        let Some(row) = row else {
            return Ok(SettleOutcome::NotFound);
        };

        if row.status == "paid" || row.license_blob.is_some() {
            return Ok(SettleOutcome::AlreadyPaid);
        }

        let updated = if row.fulfillment_mode == "license" {
            let meta = OrderMeta {
                invoice_id: invoice_id.to_string(),
                tier: row.tier,
                max_drop_bytes: u64::try_from(row.max_drop_bytes.max(0)).unwrap_or(0),
                max_ttl_secs: u64::try_from(row.max_ttl_secs.max(0)).unwrap_or(0),
                valid_days: u64::try_from(row.valid_days.max(0)).unwrap_or(0),
            };
            let blob = sign_fn(&meta).map_err(StoreError::Sign)?;
            tx.execute(
                "UPDATE orders
                 SET status = 'paid', license_blob = ?1, expires_at = ?2
                 WHERE invoice_id = ?3 AND status != 'paid' AND license_blob IS NULL",
                params![blob.as_str(), new_expires_at, invoice_id],
            )?
        } else {
            tx.execute(
                "UPDATE orders
                 SET status = 'paid', license_blob = NULL, expires_at = ?1
                 WHERE invoice_id = ?2 AND status != 'paid' AND license_blob IS NULL",
                params![new_expires_at, invoice_id],
            )?
        };
        tx.commit()?;

        if updated == 0 {
            Ok(SettleOutcome::AlreadyPaid)
        } else {
            Ok(SettleOutcome::SettledNow)
        }
    }

    /// Lightweight read-only constant-time auth check for an order before reading large request bodies.
    pub fn verify_claim_auth(
        &self,
        invoice_id: &str,
        presented_secret: &[u8],
        now_unix: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(Vec<u8>, i64)> = conn
            .query_row(
                "SELECT claim_hash, expires_at FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stored_hash, expires_at)) = row else {
            return Ok(false);
        };
        if expires_at <= now_unix || stored_hash.len() != 32 {
            return Ok(false);
        }
        let presented_hash = hash_claim_secret(presented_secret);
        let matches: bool = stored_hash.as_slice().ct_eq(&presented_hash).into();
        Ok(matches)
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
            units: i64,
            claim_hash: Vec<u8>,
            status: String,
            license_blob: Option<String>,
            expires_at: i64,
        }

        let row: Option<ClaimRow> = conn
            .query_row(
                "SELECT tier, units, claim_hash, status, license_blob, expires_at
                 FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| {
                    Ok(ClaimRow {
                        tier: r.get(0)?,
                        units: r.get(1)?,
                        claim_hash: r.get(2)?,
                        status: r.get(3)?,
                        license_blob: r.get(4)?,
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()?;

        let Some(row) = row else {
            return Ok(None);
        };
        let (tier, units, stored_hash, status, license_blob, expires_at) = (
            row.tier,
            u32::try_from(row.units.max(1)).unwrap_or(1),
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
            units,
            status,
            license_blob: license_blob.map(Zeroizing::new),
            expires_at,
        }))
    }

    /// Atomically check auth, payment status, credit count, and `blinded_req_hash`
    /// idempotency inside `TransactionBehavior::Immediate`.
    pub fn reserve_mint(
        &self,
        invoice_id: &str,
        presented_secret: &[u8],
        kid: &str,
        req_hash: &str,
        requested_count: usize,
        now_unix: i64,
    ) -> Result<MintReservation, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        struct MintRow {
            units: i64,
            fulfillment_mode: String,
            claim_hash: Vec<u8>,
            status: String,
            license_blob: Option<String>,
            expires_at: i64,
            blinded_req_hash: Option<String>,
            minted_epoch_kid: Option<String>,
            minted_sigs_json: Option<String>,
        }

        let row: Option<MintRow> = tx
            .query_row(
                "SELECT units, fulfillment_mode, claim_hash, status, license_blob, expires_at,
                        blinded_req_hash, minted_epoch_kid, minted_sigs_json
                 FROM orders WHERE invoice_id = ?1",
                params![invoice_id],
                |r| {
                    Ok(MintRow {
                        units: r.get(0)?,
                        fulfillment_mode: r.get(1)?,
                        claim_hash: r.get(2)?,
                        status: r.get(3)?,
                        license_blob: r.get(4)?,
                        expires_at: r.get(5)?,
                        blinded_req_hash: r.get(6)?,
                        minted_epoch_kid: r.get(7)?,
                        minted_sigs_json: r.get(8)?,
                    })
                },
            )
            .optional()?;

        let Some(row) = row else {
            return Ok(MintReservation::NotFound);
        };
        if row.expires_at <= now_unix || row.claim_hash.len() != 32 {
            return Ok(MintReservation::NotFound);
        }

        let presented_hash = hash_claim_secret(presented_secret);
        let matches: bool = row.claim_hash.as_slice().ct_eq(&presented_hash).into();
        if !matches {
            return Ok(MintReservation::NotFound);
        }

        if row.fulfillment_mode != "credits" || row.license_blob.is_some() {
            return Ok(MintReservation::AlreadyMinted);
        }

        if row.status != "paid" {
            return Ok(MintReservation::NotPaid);
        }

        let expected_units = u32::try_from(row.units.max(1)).unwrap_or(1);
        if requested_count != expected_units as usize {
            return Ok(MintReservation::CountMismatch {
                expected: expected_units,
            });
        }

        match row.blinded_req_hash {
            None => {
                let updated = tx.execute(
                    "UPDATE orders
                     SET blinded_req_hash = ?1, minted_epoch_kid = ?2
                     WHERE invoice_id = ?3 AND blinded_req_hash IS NULL",
                    params![req_hash, kid, invoice_id],
                )?;
                tx.commit()?;
                if updated == 1 {
                    Ok(MintReservation::Reserved)
                } else {
                    Ok(MintReservation::AlreadyMinted)
                }
            }
            Some(existing_hash) => {
                let same: bool = existing_hash.as_bytes().ct_eq(req_hash.as_bytes()).into();
                if !same {
                    return Ok(MintReservation::AlreadyMinted);
                }
                if let (Some(cached_kid), Some(sigs_json)) =
                    (row.minted_epoch_kid, row.minted_sigs_json)
                {
                    if let Ok(sigs) = serde_json::from_str::<Vec<String>>(&sigs_json) {
                        return Ok(MintReservation::Cached {
                            kid: cached_kid,
                            blind_signatures: sigs,
                        });
                    }
                }
                // Identical request in flight: deterministic RSA blind-sign can safely proceed.
                Ok(MintReservation::Reserved)
            }
        }
    }

    /// Persist blind signatures for a reserved mint so retries return cached `200 OK`.
    /// Returns an error if the reservation is no longer present (e.g. expired or aborted),
    /// ensuring signatures are never returned without being durably locked in SQLite.
    pub fn complete_mint(
        &self,
        invoice_id: &str,
        req_hash: &str,
        kid: &str,
        blind_signatures: &[String],
    ) -> Result<(), StoreError> {
        let sigs_json = serde_json::to_string(blind_signatures)
            .map_err(|e| StoreError::Sign(format!("failed to serialize blind sigs: {e}")))?;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE orders
             SET minted_epoch_kid = ?1, minted_sigs_json = ?2
             WHERE invoice_id = ?3 AND blinded_req_hash = ?4",
            params![kid, sigs_json, invoice_id, req_hash],
        )?;
        tx.commit()?;
        if updated != 1 {
            return Err(StoreError::Sign(
                "mint reservation missing or expired before completion".to_string(),
            ));
        }
        Ok(())
    }

    /// Roll back an incomplete reservation if signing failed before producing signatures.
    pub fn abort_mint(&self, invoice_id: &str, req_hash: &str) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE orders
             SET blinded_req_hash = NULL, minted_epoch_kid = NULL
             WHERE invoice_id = ?1 AND blinded_req_hash = ?2 AND minted_sigs_json IS NULL",
            params![invoice_id, req_hash],
        )?;
        tx.commit()?;
        Ok(())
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

fn migrate_orders_schema(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA table_info(orders)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    if !cols.iter().any(|c| c == "units") {
        conn.execute(
            "ALTER TABLE orders ADD COLUMN units INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "fulfillment_mode") {
        conn.execute(
            "ALTER TABLE orders ADD COLUMN fulfillment_mode TEXT NOT NULL DEFAULT 'credits'",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "blinded_req_hash") {
        conn.execute("ALTER TABLE orders ADD COLUMN blinded_req_hash TEXT", [])?;
    }
    if !cols.iter().any(|c| c == "minted_epoch_kid") {
        conn.execute("ALTER TABLE orders ADD COLUMN minted_epoch_kid TEXT", [])?;
    }
    if !cols.iter().any(|c| c == "minted_sigs_json") {
        conn.execute("ALTER TABLE orders ADD COLUMN minted_sigs_json TEXT", [])?;
    }
    Ok(())
}
