//! SQLite storage for HOUND (ADR-0005).
//!
//! Phase 1 uses a single connection behind a mutex; Phase 5 moves writes to a
//! dedicated writer task when investigation traffic needs batching.
#![forbid(unsafe_code)]

pub mod activity;
pub mod ai;
pub mod audit;
pub mod blobs;
pub mod findings;
pub mod grants;
pub mod migrations;
pub mod observations;
pub mod policy;
pub mod projects;
pub mod settings;
pub mod surface;
pub mod tasks;

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use hound_types::HoundError;
use rusqlite::Connection;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    Migration(String),
    #[error("backup failed: {0}")]
    Backup(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("validation failed")]
    Validation(Vec<hound_types::ValidationError>),
    #[error("corrupt record: {0}")]
    Corrupt(String),
    #[error("blob store: {0}")]
    Blob(String),
}

impl From<StoreError> for HoundError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound(what) => HoundError::NotFound(what),
            StoreError::Validation(v) => HoundError::Validation(v),
            other => HoundError::Storage(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub struct Store {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
    pub(crate) blobs: blobs::Blobs,
}

fn configure(conn: &Connection, file_backed: bool) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    if file_backed {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

impl Store {
    /// Open (or create) the database at `path` and apply pending migrations.
    /// If an existing database needs migrating, it is first copied to
    /// `<path>.bak-v<old_version>` using SQLite's online backup API.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| StoreError::Backup(format!("cannot create data dir: {e}")))?;
        }
        let mut conn = Connection::open(path)?;
        configure(&conn, true)?;
        let backup_target = path.to_path_buf();
        migrations::migrate(&mut conn, |current| {
            if current == 0 {
                return Ok(()); // brand-new database, nothing to protect
            }
            let mut bak = backup_target.clone().into_os_string();
            bak.push(format!(".bak-v{current}"));
            let src = Connection::open(&backup_target)?;
            src.backup(rusqlite::MAIN_DB, PathBuf::from(bak), None)
                .map_err(|e| StoreError::Backup(e.to_string()))
        })?;
        let blob_root = path.parent().unwrap_or(Path::new(".")).join("blobs");
        Ok(Self {
            conn: Mutex::new(conn),
            path: Some(path.to_path_buf()),
            blobs: blobs::Blobs::Disk(blob_root),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn, false)?;
        migrations::migrate(&mut conn, |_| Ok(()))?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: None,
            blobs: blobs::Blobs::Memory(Mutex::default()),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn schema_version(&self) -> Result<u32> {
        migrations::current_version(&self.conn())
    }

    /// Run SQLite's integrity check; returns `Ok(())` when the database reports "ok".
    pub fn integrity_check(&self) -> Result<()> {
        let r: String = self
            .conn()
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if r == "ok" {
            Ok(())
        } else {
            Err(StoreError::Corrupt(r))
        }
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        // A poisoned mutex means a panic mid-operation; SQLite transactions keep
        // the database consistent, so continuing with the inner value is safe.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_database_persists_and_backs_up_on_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hound.db");
        {
            let s = Store::open(&db).unwrap();
            assert_eq!(s.schema_version().unwrap(), migrations::latest_version());
            s.integrity_check().unwrap();
        }
        // Reopen: no pending migrations, so no backup is made.
        let _ = Store::open(&db).unwrap();
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
            .collect();
        assert!(backups.is_empty());
    }

    #[test]
    fn upgrading_an_older_database_backs_it_up_first() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hound.db");
        {
            // Simulate a Phase 1 database: only migration 1 applied, with data.
            let c = Connection::open(&db).unwrap();
            c.execute(migrations::BOOTSTRAP, []).unwrap();
            let m1 = &migrations::MIGRATIONS[0];
            c.execute_batch(m1.sql).unwrap();
            c.execute(
                "INSERT INTO schema_migrations VALUES (1, 'init', 'then', ?1)",
                [migrations::checksum(m1.sql)],
            )
            .unwrap();
            c.execute(
                "INSERT INTO projects (id, name, created_at, updated_at) VALUES ('p', 'Old', 'n', 'n')",
                [],
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        assert_eq!(s.schema_version().unwrap(), migrations::latest_version());
        let bak = dir.path().join("hound.db.bak-v1");
        assert!(bak.exists(), "backup of the v1 database must exist");
        let b = Connection::open(&bak).unwrap();
        let name: String = b
            .query_row("SELECT name FROM projects", [], |r| r.get(0))
            .unwrap();
        assert_eq!(name, "Old", "backup holds the pre-upgrade data");
    }

    #[test]
    fn foreign_keys_are_enforced() {
        let s = Store::open_in_memory().unwrap();
        let err = s.conn().execute(
            "INSERT INTO policy_sources (id, project_id, kind, created_at) VALUES ('x', 'missing', 'url', 'now')",
            [],
        );
        assert!(
            err.is_err(),
            "insert referencing a missing project must fail"
        );
    }

    #[test]
    fn schema_forbids_ai_only_verification() {
        let s = Store::open_in_memory().unwrap();
        let c = s.conn();
        c.execute_batch(
            "INSERT INTO projects (id, name, created_at, updated_at) VALUES ('p', 'P', 'n', 'n');
             INSERT INTO findings (id, project_id, kind, title, target, state, severity, confidence, dedup_key, description, impact, remediation, created_at, updated_at)
               VALUES ('f', 'p', 'k', 'T', 'x', 'suspected', 'low', 0.5, 'k', 'd', 'i', 'r', 'n', 'n');",
        )
        .unwrap();
        let ai = c.execute(
            "INSERT INTO verification_records (id, seq, finding_id, from_state, to_state, method, method_kind, confidence, actor, created_at)
             VALUES ('v1', 1, 'f', 'suspected', 'verified', 'llm', 'ai_advisory', 0.99, 'system', 'n')",
            [],
        );
        assert!(
            ai.is_err(),
            "AI-only judgement must not be able to verify a finding"
        );
        let manual = c.execute(
            "INSERT INTO verification_records (id, seq, finding_id, from_state, to_state, method, method_kind, confidence, actor, created_at)
             VALUES ('v2', 1, 'f', 'suspected', 'verified', 'manual', 'manual', 0.9, 'user', 'n')",
            [],
        );
        assert!(manual.is_ok());
    }

    #[test]
    fn only_one_active_policy_per_project() {
        let s = Store::open_in_memory().unwrap();
        let c = s.conn();
        c.execute_batch(
            "INSERT INTO projects (id, name, created_at, updated_at) VALUES ('p', 'P', 'n', 'n');
             INSERT INTO policy_versions (version, project_id, compiled_json, rule_ids, is_active, created_at)
               VALUES ('v1', 'p', '{}', '[]', 1, 'n');",
        )
        .unwrap();
        let second = c.execute(
            "INSERT INTO policy_versions (version, project_id, compiled_json, rule_ids, is_active, created_at)
             VALUES ('v2', 'p', '{}', '[]', 1, 'n')",
            [],
        );
        assert!(second.is_err());
    }
}
