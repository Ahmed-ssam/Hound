//! Hash-chained enforcement audit log (ENFORCEMENT.md §7).
//!
//! `row_hash = sha256(prev_hash ‖ canonical_json(record))`, chained by a
//! monotonic `seq`. Any edit, deletion or reordering breaks verification.

use hound_types::enforcement::{AuditVerification, DecisionOutcome, DecisionRecord};
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{Result, Store, StoreError};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn row_hash(prev: &str, rec: &DecisionRecord) -> Result<String> {
    let canonical = serde_json::to_vec(rec).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(&canonical);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

impl Store {
    /// Append a decision. The full record is stored as JSON alongside the
    /// indexed columns, so verification hashes exactly what was written.
    pub fn append_decision(&self, rec: &DecisionRecord) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (seq, prev): (i64, String) = tx
            .query_row(
                "SELECT seq, row_hash FROM enforcement_decisions ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, GENESIS.to_owned()));
        let hash = row_hash(&prev, rec)?;
        let operation = serde_json::json!({
            "method": rec.method, "tier": rec.tier, "categories": rec.categories,
            "dry_run": rec.dry_run, "redirect_from": rec.redirect_from, "step": rec.step,
            "record": rec,
        });
        tx.execute(
            "INSERT INTO enforcement_decisions (id, seq, project_id, session_id, task_id, outcome, policy_version, grant_id,
                                               rule_ids, target, operation, explanation, restrictions, decided_at, prev_hash, row_hash)
             VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                rec.id,
                seq + 1,
                rec.project_id,
                rec.outcome.as_str(),
                rec.policy_version,
                rec.grant_id,
                serde_json::to_string(&rec.rule_ids).unwrap_or_default(),
                rec.target,
                operation.to_string(),
                rec.explanation,
                serde_json::to_string(&rec.restrictions).unwrap_or_default(),
                rec.decided_at,
                prev,
                hash
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn recent_decisions(&self, project_id: &str, limit: u32) -> Result<Vec<DecisionRecord>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT operation FROM enforcement_decisions WHERE project_id = ?1 ORDER BY seq DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![project_id, limit.min(500)], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for op in rows {
            let v: serde_json::Value =
                serde_json::from_str(&op?).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            out.push(
                serde_json::from_value(v["record"].clone())
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
            );
        }
        Ok(out)
    }

    /// Allowed, non-simulated operations for a project today (UTC).
    pub fn allows_today(&self, project_id: &str) -> Result<u32> {
        let today = &hound_types::time::now_rfc3339()[..10];
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM enforcement_decisions WHERE project_id = ?1 AND outcome = 'allow'
               AND substr(decided_at, 1, 10) = ?2 AND json_extract(operation, '$.dry_run') = 0",
            params![project_id, today],
            |r| r.get(0),
        )?)
    }

    /// Recompute the whole chain. Detects edited, deleted, inserted or reordered rows.
    pub fn verify_audit_chain(&self) -> Result<AuditVerification> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT seq, operation, outcome, prev_hash, row_hash FROM enforcement_decisions ORDER BY seq")?;
        let mut rows = st.query([])?;
        let mut prev = GENESIS.to_owned();
        let mut expected_seq = 1i64;
        let mut checked = 0u64;
        let fail = |seq: i64, checked: u64, msg: String| AuditVerification {
            ok: false,
            rows_checked: checked,
            first_bad_seq: Some(seq as u64),
            message: msg,
        };
        while let Some(r) = rows.next()? {
            let seq: i64 = r.get(0)?;
            let op: String = r.get(1)?;
            let outcome: String = r.get(2)?;
            let stored_prev: String = r.get(3)?;
            let stored_hash: String = r.get(4)?;
            if seq != expected_seq {
                return Ok(fail(seq, checked, format!("sequence gap: expected {expected_seq}, found {seq} (rows deleted or inserted)")));
            }
            let rec: DecisionRecord = match serde_json::from_str::<serde_json::Value>(&op)
                .ok()
                .and_then(|v| serde_json::from_value(v["record"].clone()).ok())
            {
                Some(r) => r,
                None => return Ok(fail(seq, checked, "record is unreadable".into())),
            };
            if DecisionOutcome::parse(&outcome) != Some(rec.outcome) {
                return Ok(fail(
                    seq,
                    checked,
                    "indexed outcome differs from the recorded decision".into(),
                ));
            }
            if stored_prev != prev || row_hash(&prev, &rec)? != stored_hash {
                return Ok(fail(
                    seq,
                    checked,
                    "hash mismatch: the row or an earlier row was modified".into(),
                ));
            }
            prev = stored_hash;
            expected_seq += 1;
            checked += 1;
        }
        Ok(AuditVerification {
            ok: true,
            rows_checked: checked,
            first_bad_seq: None,
            message: format!("{checked} decision(s) verified"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::enforcement::RiskTier;

    fn rec(id: &str, outcome: DecisionOutcome) -> DecisionRecord {
        DecisionRecord {
            id: id.into(),
            project_id: "p".into(),
            outcome,
            step: "test".into(),
            explanation: "x".into(),
            policy_version: None,
            grant_id: None,
            rule_ids: vec![],
            target: "https://a.example/".into(),
            method: "GET".into(),
            tier: RiskTier::PassiveFetch,
            categories: vec![],
            dry_run: false,
            redirect_from: None,
            pinned_addr: None,
            restrictions: None,
            wait_ms: None,
            decided_at: hound_types::time::now_rfc3339(),
        }
    }

    fn store_with(n: usize) -> Store {
        let s = Store::open_in_memory().unwrap();
        for i in 0..n {
            s.append_decision(&rec(
                &format!("d{i}"),
                if i % 2 == 0 {
                    DecisionOutcome::Allow
                } else {
                    DecisionOutcome::Block
                },
            ))
            .unwrap();
        }
        s
    }

    #[test]
    fn intact_chain_verifies() {
        let s = store_with(5);
        let v = s.verify_audit_chain().unwrap();
        assert!(v.ok, "{}", v.message);
        assert_eq!(v.rows_checked, 5);
        assert_eq!(s.recent_decisions("p", 2).unwrap()[0].id, "d4");
        assert_eq!(s.allows_today("p").unwrap(), 3);
    }

    #[test]
    fn tampering_is_detected() {
        let s = store_with(4);
        s.conn()
            .execute(
                "UPDATE enforcement_decisions SET outcome = 'allow' WHERE seq = 2",
                [],
            )
            .unwrap();
        let v = s.verify_audit_chain().unwrap();
        assert!(!v.ok);
        assert_eq!(v.first_bad_seq, Some(2));

        let s = store_with(4);
        s.conn()
            .execute("UPDATE enforcement_decisions SET operation = replace(operation, '\"block\"', '\"allow\"') WHERE seq = 2", [])
            .unwrap();
        s.conn()
            .execute(
                "UPDATE enforcement_decisions SET outcome = 'allow' WHERE seq = 2",
                [],
            )
            .unwrap();
        assert_eq!(
            s.verify_audit_chain().unwrap().first_bad_seq,
            Some(2),
            "consistent edit still breaks the hash"
        );

        let s = store_with(4);
        s.conn()
            .execute("DELETE FROM enforcement_decisions WHERE seq = 3", [])
            .unwrap();
        assert_eq!(
            s.verify_audit_chain().unwrap().first_bad_seq,
            Some(4),
            "deletion leaves a gap"
        );
    }
}
