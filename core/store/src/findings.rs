//! Evidence and findings (Phase 7). Every state change goes through
//! [`Store::transition_finding`], which writes the verification record and
//! the new state in one transaction; the schema refuses `verified` without a
//! deterministic or manual record (migration 0005).

use hound_types::findings::{
    Evidence, EvidenceView, Finding, FindingDetail, FindingSeverity, FindingState, MethodKind,
    VerificationRecord,
};
use hound_types::{new_id, time::now_rfc3339, ValidationError};
use rusqlite::{params, OptionalExtension, Row};

use crate::{Result, Store, StoreError};

/// Captured bodies are capped before storage.
pub const MAX_EXCHANGE_BYTES: usize = 64 * 1024;
/// Excerpt length shown in the app and in reports.
pub const EXCERPT_CHARS: usize = 2000;

fn corrupt(e: impl ToString) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn invalid(field: &str, msg: impl Into<String>) -> StoreError {
    StoreError::Validation(vec![ValidationError::new(field, msg)])
}

/// A finding proposed from observations. Never carries a state of `verified`.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingDraft {
    pub kind: String,
    pub title: String,
    pub target: String,
    pub initial_state: FindingState,
    pub severity: FindingSeverity,
    pub confidence: f32,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub dedup_key: String,
}

/// One state change, with who/what decided it.
#[derive(Debug, Clone, PartialEq)]
pub struct Transition<'a> {
    pub to: FindingState,
    pub method: &'a str,
    pub method_kind: MethodKind,
    pub confidence: f32,
    pub note: Option<&'a str>,
    pub limitations: Option<&'a str>,
}

const EV_COLS: &str = "id, project_id, task_id, observation_id, decision_id, evidence_type, target, summary, blob_key, redactions, collected_at";
const F_COLS: &str = "id, project_id, kind, title, target, state, severity, confidence, description, impact, remediation, limitations, ai_draft, created_at, updated_at";
const V_COLS: &str = "id, seq, finding_id, from_state, to_state, method, method_kind, confidence, note, limitations, actor, created_at";

fn evidence_row(r: &Row<'_>) -> rusqlite::Result<Evidence> {
    Ok(Evidence {
        id: r.get(0)?,
        project_id: r.get(1)?,
        task_id: r.get(2)?,
        observation_id: r.get(3)?,
        decision_id: r.get(4)?,
        evidence_type: r.get(5)?,
        target: r.get(6)?,
        summary: r.get(7)?,
        blob_key: r.get(8)?,
        redactions: r.get(9)?,
        collected_at: r.get(10)?,
    })
}

type RawFinding = (Finding, String, String);

fn finding_row(r: &Row<'_>) -> rusqlite::Result<RawFinding> {
    let state: String = r.get(5)?;
    let sev: String = r.get(6)?;
    Ok((
        Finding {
            id: r.get(0)?,
            project_id: r.get(1)?,
            kind: r.get(2)?,
            title: r.get(3)?,
            target: r.get(4)?,
            state: FindingState::NeedsReview,
            severity: FindingSeverity::None,
            confidence: r.get::<_, f64>(7)? as f32,
            description: r.get(8)?,
            impact: r.get(9)?,
            remediation: r.get(10)?,
            limitations: r.get(11)?,
            ai_draft: r.get(12)?,
            created_at: r.get(13)?,
            updated_at: r.get(14)?,
        },
        state,
        sev,
    ))
}

fn finding(raw: RawFinding) -> Result<Finding> {
    let (mut f, state, sev) = raw;
    f.state = FindingState::parse(&state).ok_or_else(|| corrupt("finding state"))?;
    f.severity = FindingSeverity::parse(&sev).ok_or_else(|| corrupt("finding severity"))?;
    Ok(f)
}

type RawRecord = (VerificationRecord, String, String, String);

fn record_row(r: &Row<'_>) -> rusqlite::Result<RawRecord> {
    Ok((
        VerificationRecord {
            id: r.get(0)?,
            seq: r.get(1)?,
            finding_id: r.get(2)?,
            from_state: FindingState::NeedsReview,
            to_state: FindingState::NeedsReview,
            method: r.get(5)?,
            method_kind: MethodKind::Manual,
            confidence: r.get::<_, f64>(7)? as f32,
            note: r.get(8)?,
            limitations: r.get(9)?,
            actor: r.get(10)?,
            created_at: r.get(11)?,
        },
        r.get(3)?,
        r.get(4)?,
        r.get(6)?,
    ))
}

fn record(raw: RawRecord) -> Result<VerificationRecord> {
    let (mut v, from, to, kind) = raw;
    v.from_state = FindingState::parse(&from).ok_or_else(|| corrupt("record state"))?;
    v.to_state = FindingState::parse(&to).ok_or_else(|| corrupt("record state"))?;
    v.method_kind = MethodKind::parse(&kind).ok_or_else(|| corrupt("record method"))?;
    Ok(v)
}

/// Cap to a char boundary.
fn cap(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

impl Store {
    /// Store a captured exchange as evidence. The text is scrubbed of secrets
    /// and capped before it is written; returns the evidence id.
    #[allow(clippy::too_many_arguments)]
    pub fn add_evidence(
        &self,
        project_id: &str,
        task_id: Option<&str>,
        observation_id: &str,
        decision_id: &str,
        target: &str,
        summary: &str,
        exchange: &str,
    ) -> Result<String> {
        let s = hound_redact::scrub(cap(exchange, MAX_EXCHANGE_BYTES));
        // Replacement labels can lengthen the text slightly: cap again.
        let key = self
            .blobs
            .put(cap(&s.text, MAX_EXCHANGE_BYTES).as_bytes())?;
        let conn = self.conn();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM evidence WHERE project_id = ?1 AND observation_id = ?2 AND blob_key = ?3",
                params![project_id, observation_id, key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(id);
        }
        let id = new_id();
        conn.execute(
            &format!("INSERT INTO evidence ({EV_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, 'http_exchange', ?6, ?7, ?8, ?9, ?10)"),
            params![id, project_id, task_id, observation_id, decision_id, target, summary, key, s.count, now_rfc3339()],
        )?;
        Ok(id)
    }

    pub fn observation_evidence(&self, observation_id: &str) -> Result<Vec<Evidence>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {EV_COLS} FROM evidence WHERE observation_id = ?1 ORDER BY collected_at"
        ))?;
        let rows = st
            .query_map([observation_id], evidence_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The stored (already scrubbed) exchange text.
    pub fn evidence_text(&self, e: &Evidence) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.blobs.get(&e.blob_key)?).into_owned())
    }

    /// Insert a finding in its initial state, or refresh the text of an
    /// existing one (its state is only changed through transitions).
    /// Returns (id, created).
    pub fn upsert_finding(&self, project_id: &str, d: &FindingDraft) -> Result<(String, bool)> {
        if d.initial_state == FindingState::Verified {
            return Err(invalid("state", "A finding cannot be created as verified."));
        }
        let conn = self.conn();
        let now = now_rfc3339();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM findings WHERE project_id = ?1 AND dedup_key = ?2",
                params![project_id, d.dedup_key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            conn.execute(
                "UPDATE findings SET title = ?2, description = ?3, impact = ?4, remediation = ?5, severity = ?6, updated_at = ?7 WHERE id = ?1",
                params![id, d.title, d.description, d.impact, d.remediation, d.severity.as_str(), now],
            )?;
            return Ok((id, false));
        }
        let id = new_id();
        conn.execute(
            &format!("INSERT INTO findings ({F_COLS}, dedup_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, ?12, ?12, ?13)"),
            params![
                id, project_id, d.kind, d.title, d.target, d.initial_state.as_str(), d.severity.as_str(),
                d.confidence as f64, d.description, d.impact, d.remediation, now, d.dedup_key
            ],
        )?;
        Ok((id, true))
    }

    /// Returns true when the link is new.
    pub fn link_evidence(&self, finding_id: &str, evidence_id: &str, role: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id, role) VALUES (?1, ?2, ?3)",
            params![finding_id, evidence_id, role],
        )? == 1)
    }

    /// Change a finding's state and record why, atomically. The transition
    /// must be allowed by the lifecycle; the schema additionally refuses
    /// `verified` unless this record is deterministic or manual.
    pub fn transition_finding(&self, finding_id: &str, t: &Transition<'_>) -> Result<Finding> {
        let actor = match t.method_kind {
            MethodKind::Manual => "user",
            MethodKind::Deterministic | MethodKind::AiAdvisory => "system",
        };
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let current: String = tx
            .query_row(
                "SELECT state FROM findings WHERE id = ?1",
                [finding_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("finding {finding_id}")))?;
        let from = FindingState::parse(&current).ok_or_else(|| corrupt("finding state"))?;
        if !from.can_move_to(t.to) {
            return Err(invalid(
                "state",
                format!(
                    "A finding cannot move from {} to {}.",
                    from.as_str(),
                    t.to.as_str()
                ),
            ));
        }
        let seq: u32 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM verification_records WHERE finding_id = ?1",
            [finding_id],
            |r| r.get(0),
        )?;
        let now = now_rfc3339();
        tx.execute(
            &format!("INSERT INTO verification_records ({V_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"),
            params![
                new_id(), seq, finding_id, from.as_str(), t.to.as_str(), t.method, t.method_kind.as_str(),
                t.confidence as f64, t.note, t.limitations, actor, now
            ],
        )?;
        tx.execute(
            "UPDATE findings SET state = ?2, confidence = ?3, limitations = COALESCE(?4, limitations), updated_at = ?5 WHERE id = ?1",
            params![finding_id, t.to.as_str(), t.confidence.clamp(0.0, 1.0) as f64, t.limitations, now],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_finding(finding_id)
    }

    /// Attach (or replace) the AI-drafted submission narrative. Advisory text
    /// only: it never changes the finding's state, severity or verification.
    pub fn set_finding_ai_draft(&self, id: &str, draft: Option<&str>) -> Result<()> {
        let n = self.conn().execute(
            "UPDATE findings SET ai_draft = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, draft, now_rfc3339()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("finding {id}")));
        }
        Ok(())
    }

    pub fn get_finding(&self, id: &str) -> Result<Finding> {
        let conn = self.conn();
        let raw = conn
            .query_row(
                &format!("SELECT {F_COLS} FROM findings WHERE id = ?1"),
                [id],
                finding_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("finding {id}")))?;
        finding(raw)
    }

    /// Most severe first.
    pub fn list_findings(&self, project_id: &str) -> Result<Vec<Finding>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {F_COLS} FROM findings WHERE project_id = ?1
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, kind, target"
        ))?;
        let rows = st
            .query_map([project_id], finding_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(finding).collect()
    }

    pub fn finding_evidence(&self, finding_id: &str) -> Result<Vec<Evidence>> {
        let conn = self.conn();
        let cols = EV_COLS
            .split(", ")
            .map(|c| format!("e.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut st = conn.prepare(&format!(
            "SELECT {cols} FROM evidence e JOIN finding_evidence fe ON fe.evidence_id = e.id
             WHERE fe.finding_id = ?1 ORDER BY e.collected_at"
        ))?;
        let rows = st
            .query_map([finding_id], evidence_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn finding_history(&self, finding_id: &str) -> Result<Vec<VerificationRecord>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {V_COLS} FROM verification_records WHERE finding_id = ?1 ORDER BY seq"
        ))?;
        let rows = st
            .query_map([finding_id], record_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(record).collect()
    }

    pub fn finding_detail(&self, id: &str) -> Result<FindingDetail> {
        let finding = self.get_finding(id)?;
        let mut evidence = Vec::new();
        for e in self.finding_evidence(id)? {
            let text = self.evidence_text(&e)?;
            let excerpt = cap(&text, EXCERPT_CHARS).to_owned();
            evidence.push(EvidenceView {
                evidence: e,
                excerpt,
            });
        }
        Ok(FindingDetail {
            history: self.finding_history(id)?,
            finding,
            evidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::project::NewProject;

    fn setup() -> (Store, String, String) {
        let s = Store::open_in_memory().unwrap();
        let p = s
            .create_project(&NewProject {
                name: "P".into(),
                program_name: None,
                program_url: None,
                platform: None,
                notes: None,
                authorization: None,
            })
            .unwrap();
        let (id, created) = s
            .upsert_finding(
                &p.id,
                &FindingDraft {
                    kind: "redirect.open".into(),
                    title: "Open redirect".into(),
                    target: "https://a.example/go?next".into(),
                    initial_state: FindingState::Suspected,
                    severity: FindingSeverity::High,
                    confidence: 0.6,
                    description: "d".into(),
                    impact: "i".into(),
                    remediation: "r".into(),
                    dedup_key: "redirect.open|https://a.example/go?next".into(),
                },
            )
            .unwrap();
        assert!(created);
        (s, p.id, id)
    }

    fn t(to: FindingState, kind: MethodKind) -> Transition<'static> {
        Transition {
            to,
            method: "test",
            method_kind: kind,
            confidence: 0.9,
            note: None,
            limitations: None,
        }
    }

    // ── Phase 7 exit criterion: AI alone can never verify ──────────────────

    #[test]
    fn ai_advisory_cannot_verify_even_through_the_store() {
        let (s, _, f) = setup();
        let err = s
            .transition_finding(&f, &t(FindingState::Verified, MethodKind::AiAdvisory))
            .unwrap_err();
        assert!(
            err.to_string().contains("verified") || err.to_string().contains("CHECK"),
            "{err}"
        );
        assert_eq!(
            s.get_finding(&f).unwrap().state,
            FindingState::Suspected,
            "nothing changed"
        );
        assert!(
            s.finding_history(&f).unwrap().is_empty(),
            "no partial record"
        );
    }

    #[test]
    fn schema_refuses_verified_without_a_non_ai_record() {
        let (s, _, f) = setup();
        let conn = s.conn();
        // Direct UPDATE (bypassing the store) with no record at all.
        let e = conn
            .execute("UPDATE findings SET state = 'verified' WHERE id = ?1", [&f])
            .unwrap_err();
        assert!(e.to_string().contains("verified requires"), "{e}");
        // An AI advisory record that "verifies" is rejected by CHECK.
        let e = conn
            .execute(
                "INSERT INTO verification_records VALUES ('v1', 1, ?1, 'suspected', 'verified', 'ai', 'ai_advisory', 0.99, NULL, NULL, 'system', 'now')",
                [&f],
            )
            .unwrap_err();
        assert!(e.to_string().contains("CHECK"), "{e}");
        // An AI advisory record to another state, then a direct UPDATE: still refused,
        // because the latest record is not a deterministic/manual verification.
        conn.execute(
            "INSERT INTO verification_records VALUES ('v2', 1, ?1, 'suspected', 'strong_evidence', 'ai', 'ai_advisory', 0.99, NULL, NULL, 'system', 'now')",
            [&f],
        )
        .unwrap();
        let e = conn
            .execute("UPDATE findings SET state = 'verified' WHERE id = ?1", [&f])
            .unwrap_err();
        assert!(e.to_string().contains("verified requires"), "{e}");
        // A manual record claimed by the system is refused too.
        let e = conn
            .execute(
                "INSERT INTO verification_records VALUES ('v3', 2, ?1, 'suspected', 'verified', 'manual', 'manual', 1, NULL, NULL, 'system', 'now')",
                [&f],
            )
            .unwrap_err();
        assert!(e.to_string().contains("CHECK"), "{e}");
        // Records are append-only.
        assert!(conn
            .execute(
                "UPDATE verification_records SET method_kind = 'manual' WHERE id = 'v2'",
                []
            )
            .is_err());
        assert!(conn
            .execute("DELETE FROM verification_records WHERE id = 'v2'", [])
            .is_err());
        // Findings can't be inserted as verified.
        let e = conn
            .execute(
                "INSERT INTO findings VALUES ('f2', (SELECT project_id FROM findings LIMIT 1), 'k', 't', 'x', 'verified', 'low', 1, 'd2', 'd', 'i', 'r', NULL, 'n', 'n', NULL)",
                [],
            )
            .unwrap_err();
        assert!(
            e.to_string().contains("cannot be created as verified"),
            "{e}"
        );
    }

    #[test]
    fn deterministic_and_manual_verification_work_and_are_recorded() {
        let (s, pid, f) = setup();
        let v = s
            .transition_finding(
                &f,
                &Transition {
                    limitations: Some("no browser"),
                    ..t(FindingState::Verified, MethodKind::Deterministic)
                },
            )
            .unwrap();
        assert_eq!(v.state, FindingState::Verified);
        assert_eq!(v.limitations.as_deref(), Some("no browser"));
        s.transition_finding(&f, &t(FindingState::Closed, MethodKind::Manual))
            .unwrap();
        s.transition_finding(&f, &t(FindingState::NeedsReview, MethodKind::Manual))
            .unwrap();
        s.transition_finding(
            &f,
            &Transition {
                note: Some("checked by hand"),
                ..t(FindingState::Verified, MethodKind::Manual)
            },
        )
        .unwrap();
        let h = s.finding_history(&f).unwrap();
        assert_eq!(
            h.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(h[3].actor, "user");
        assert_eq!(h[0].actor, "system");
        // Illegal transition.
        assert!(s
            .transition_finding(&f, &t(FindingState::Suspected, MethodKind::Manual))
            .is_err());
        // Deleting the project removes its history (cascade is allowed).
        s.conn()
            .execute("DELETE FROM projects WHERE id = ?1", [&pid])
            .unwrap();
        assert!(s.get_finding(&f).is_err());
    }

    #[test]
    fn evidence_is_scrubbed_capped_and_linked() {
        let (s, pid, f) = setup();
        let o = s
            .upsert_observation(
                &pid,
                None,
                &crate::observations::NewObservation {
                    kind: "redirect.open".into(),
                    severity: hound_types::hunt::Severity::High,
                    title: "t".into(),
                    detail: "d".into(),
                    target: "x".into(),
                    node_id: None,
                    evidence: serde_json::json!({}),
                    dedup_key: "k".into(),
                },
            )
            .unwrap()
            .0;
        let exchange = format!(
            "GET /go HTTP/1.1\nAuthorization: Bearer abcdefghijklmnop12345\n\nHTTP/1.1 302\nSet-Cookie: sid=deadbeefcafe; HttpOnly\n\n{}",
            "x".repeat(MAX_EXCHANGE_BYTES)
        );
        let e = s
            .add_evidence(&pid, None, &o, "dec1", "x", "302 redirect", &exchange)
            .unwrap();
        assert_eq!(
            s.add_evidence(&pid, None, &o, "dec1", "x", "302 redirect", &exchange)
                .unwrap(),
            e,
            "dedup"
        );
        assert!(s.link_evidence(&f, &e, "supports").unwrap());
        assert!(!s.link_evidence(&f, &e, "supports").unwrap());
        let d = s.finding_detail(&f).unwrap();
        assert_eq!(d.evidence.len(), 1);
        let text = s.evidence_text(&d.evidence[0].evidence).unwrap();
        assert!(text.len() <= MAX_EXCHANGE_BYTES);
        assert!(!text.contains("abcdefghijklmnop12345") && !text.contains("deadbeefcafe"));
        assert!(d.evidence[0].evidence.redactions >= 2);
        assert!(d.evidence[0].excerpt.chars().count() <= EXCERPT_CHARS);
    }
}
