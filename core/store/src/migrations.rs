//! Embedded, checksummed, forward-only migrations (ADR-0005).

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::StoreError;

pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "init",
        sql: include_str!("../migrations/0001_init.sql"),
    },
    Migration {
        version: 2,
        name: "policy_rule_dedup",
        sql: include_str!("../migrations/0002_policy_rule_dedup.sql"),
    },
    Migration {
        version: 3,
        name: "hunt_tasks",
        sql: include_str!("../migrations/0003_hunt_tasks.sql"),
    },
    Migration {
        version: 4,
        name: "observations",
        sql: include_str!("../migrations/0004_observations.sql"),
    },
    Migration {
        version: 5,
        name: "evidence_findings",
        sql: include_str!("../migrations/0005_evidence_findings.sql"),
    },
    Migration {
        version: 6,
        name: "task_params",
        sql: include_str!("../migrations/0006_task_params.sql"),
    },
    Migration {
        version: 7,
        name: "finding_ai_draft",
        sql: include_str!("../migrations/0007_finding_ai_draft.sql"),
    },
];

pub fn latest_version() -> u32 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

pub(crate) fn checksum(sql: &str) -> String {
    // Normalise line endings so a CRLF checkout does not change the checksum.
    let normalized = sql.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) const BOOTSTRAP: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TEXT NOT NULL,
    checksum    TEXT NOT NULL
)";

/// Current applied schema version (0 for a new database).
pub fn current_version(conn: &Connection) -> Result<u32, StoreError> {
    conn.execute(BOOTSTRAP, [])?;
    let v: Option<u32> = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    Ok(v.unwrap_or(0))
}

/// Verify checksums of applied migrations, then apply pending ones.
/// `before_apply` is called once (with the current version) if anything is pending,
/// so the caller can back up the database first.
pub fn migrate(
    conn: &mut Connection,
    before_apply: impl FnOnce(u32) -> Result<(), StoreError>,
) -> Result<Vec<u32>, StoreError> {
    let current = current_version(conn)?;
    if current > latest_version() {
        return Err(StoreError::Migration(format!(
            "database schema v{current} is newer than this HOUND build supports (v{}); refusing to open",
            latest_version()
        )));
    }

    for m in MIGRATIONS.iter().filter(|m| m.version <= current) {
        let stored: Option<String> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?1",
                [m.version],
                |r| r.get(0),
            )
            .optional()?;
        match stored {
            Some(c) if c == checksum(m.sql) => {}
            Some(_) => {
                return Err(StoreError::Migration(format!(
                    "applied migration {} ({}) has been modified; refusing to start",
                    m.version, m.name
                )))
            }
            None => {
                return Err(StoreError::Migration(format!(
                    "migration {} missing from history",
                    m.version
                )))
            }
        }
    }

    let pending: Vec<&Migration> = MIGRATIONS.iter().filter(|m| m.version > current).collect();
    if pending.is_empty() {
        return Ok(vec![]);
    }
    before_apply(current)?;

    let mut applied = Vec::new();
    for m in pending {
        let tx = conn.transaction()?;
        tx.execute_batch(m.sql).map_err(|e| {
            StoreError::Migration(format!("migration {} ({}) failed: {e}", m.version, m.name))
        })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at, checksum) VALUES (?1, ?2, ?3, ?4)",
            params![m.version, m.name, hound_types::time::now_rfc3339(), checksum(m.sql)],
        )?;
        tx.commit()?;
        tracing::info!(version = m.version, name = m.name, "applied migration");
        applied.push(m.version);
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_database_migrates_then_is_idempotent() {
        let mut c = Connection::open_in_memory().unwrap();
        let mut called = false;
        let applied = migrate(&mut c, |v| {
            assert_eq!(v, 0);
            called = true;
            Ok(())
        })
        .unwrap();
        assert!(called);
        assert_eq!(applied, vec![1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(current_version(&c).unwrap(), latest_version());

        let again = migrate(&mut c, |_| panic!("no backup when nothing is pending")).unwrap();
        assert!(again.is_empty());
    }

    #[test]
    fn tampered_migration_is_detected() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, |_| Ok(())).unwrap();
        c.execute(
            "UPDATE schema_migrations SET checksum = 'x' WHERE version = 1",
            [],
        )
        .unwrap();
        let err = migrate(&mut c, |_| Ok(())).unwrap_err();
        assert!(err.to_string().contains("modified"), "{err}");
    }

    #[test]
    fn newer_schema_is_refused() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, |_| Ok(())).unwrap();
        c.execute(
            "INSERT INTO schema_migrations VALUES (999, 'future', 'now', 'x')",
            [],
        )
        .unwrap();
        assert!(migrate(&mut c, |_| Ok(()))
            .unwrap_err()
            .to_string()
            .contains("newer"));
    }

    #[test]
    fn crlf_does_not_change_checksum() {
        assert_eq!(checksum("a\r\nb"), checksum("a\nb"));
    }
}
