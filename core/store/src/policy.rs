//! Policy persistence: sources, snapshots, rules (+evidence), conflicts, versions.
//! Validation and extraction logic live in `hound-policy`; this module only stores.

use hound_types::policy::{
    CandidateRule, CompiledPolicy, ConflictSeverity, PolicyConflict, PolicyRule, PolicySource,
    PolicyVersionInfo, ReviewState, RuleBody, RuleEvidence, SnapshotSummary, SnapshotText,
    SourceKind,
};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{Result, Store, StoreError};

/// What the caller decided for each candidate before saving.
pub struct SaveOutcome {
    pub added: u32,
    pub auto_accepted: u32,
    pub unchanged: u32,
}

pub struct NewSnapshot<'a> {
    pub source_id: &'a str,
    pub raw: &'a [u8],
    pub media_type: &'a str,
    pub title: Option<&'a str>,
    pub text: &'a str,
    pub meta: serde_json::Value,
}

pub struct ConflictInput {
    pub kind: String,
    pub severity: ConflictSeverity,
    pub rule_ids: Vec<String>,
    pub description: String,
}

fn corrupt(what: impl Into<String>) -> StoreError {
    StoreError::Corrupt(what.into())
}

fn load_evidence(conn: &Connection, rule_id: &str) -> Result<Vec<RuleEvidence>> {
    let mut st = conn.prepare(
        "SELECT snapshot_id, span_start, span_end, passage FROM policy_rule_evidence WHERE rule_id = ?1 ORDER BY span_start",
    )?;
    let rows = st.query_map([rule_id], |r| {
        Ok(RuleEvidence {
            snapshot_id: r.get(0)?,
            span_start: r.get(1)?,
            span_end: r.get(2)?,
            passage: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn load_rule(conn: &Connection, id: &str) -> Result<PolicyRule> {
    let row = conn
        .query_row(
            "SELECT id, project_id, body_json, extractor, confidence, review_state, widens_scope, created_at, reviewed_at
             FROM policy_rules WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, f64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("rule {id}")))?;
    let body: RuleBody =
        serde_json::from_str(&row.2).map_err(|e| corrupt(format!("rule {id} body: {e}")))?;
    Ok(PolicyRule {
        evidence: load_evidence(conn, &row.0)?,
        id: row.0,
        project_id: row.1,
        body,
        extractor: row.3,
        confidence: row.4 as f32,
        review_state: ReviewState::parse(&row.5)
            .ok_or_else(|| corrupt(format!("rule {id} state")))?,
        widens_scope: row.6 != 0,
        created_at: row.7,
        reviewed_at: row.8,
    })
}

fn insert_evidence(conn: &Connection, rule_id: &str, ev: &RuleEvidence) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO policy_rule_evidence (rule_id, snapshot_id, span_start, span_end, passage)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![rule_id, ev.snapshot_id, ev.span_start, ev.span_end, ev.passage],
    )?;
    Ok(())
}

fn log(conn: &Connection, project_id: &str, message: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO activity_log (project_id, level, source, message, created_at) VALUES (?1, 'info', 'policy', ?2, ?3)",
        params![project_id, message, now_rfc3339()],
    )?;
    Ok(())
}

impl Store {
    // ── Sources & snapshots ───────────────────────────────────────────────

    pub fn add_policy_source(
        &self,
        project_id: &str,
        kind: SourceKind,
        location: Option<&str>,
        label: Option<&str>,
    ) -> Result<String> {
        let id = new_id();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO policy_sources (id, project_id, kind, location, label, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, project_id, kind.as_str(), location, label, now_rfc3339()],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
                StoreError::NotFound(format!("project {project_id}"))
            }
            other => other.into(),
        })?;
        log(
            &conn,
            project_id,
            &format!(
                "Policy source added ({})",
                location.or(label).unwrap_or(kind.as_str())
            ),
        )?;
        Ok(id)
    }

    pub fn policy_source_project(
        &self,
        source_id: &str,
    ) -> Result<(String, SourceKind, Option<String>)> {
        self.conn()
            .query_row(
                "SELECT project_id, kind, location FROM policy_sources WHERE id = ?1",
                [source_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("policy source {source_id}")))
            .and_then(|(p, k, l)| {
                Ok((
                    p,
                    SourceKind::parse(&k).ok_or_else(|| corrupt("source kind"))?,
                    l,
                ))
            })
    }

    /// Latest snapshot id for a source whose raw content hash equals `hash`, if it is the newest one.
    pub fn latest_snapshot_if_same(&self, source_id: &str, hash: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, content_hash FROM policy_snapshots WHERE source_id = ?1 ORDER BY fetched_at DESC, id DESC LIMIT 1",
                [source_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
            .filter(|(_, h)| h == hash)
            .map(|(id, _)| id))
    }

    pub fn insert_snapshot(&self, s: &NewSnapshot<'_>) -> Result<(String, String)> {
        let raw_key = self.blobs.put(s.raw)?;
        let text_key = self.blobs.put(s.text.as_bytes())?;
        let id = new_id();
        self.conn().execute(
            "INSERT INTO policy_snapshots (id, source_id, content_hash, media_type, title, raw_blob, text_blob, fetched_at, parse_meta)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![id, s.source_id, raw_key, s.media_type, s.title, raw_key, text_key, now_rfc3339(), s.meta.to_string()],
        )?;
        Ok((id, raw_key))
    }

    /// Project that owns a snapshot (snapshot → source → project).
    pub fn snapshot_project(&self, snapshot_id: &str) -> Result<String> {
        self.conn()
            .query_row(
                "SELECT s.project_id FROM policy_snapshots p JOIN policy_sources s ON s.id = p.source_id WHERE p.id = ?1",
                [snapshot_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("snapshot {snapshot_id}")))
    }

    pub fn snapshot_text(&self, snapshot_id: &str) -> Result<SnapshotText> {
        let (title, key): (Option<String>, String) = self
            .conn()
            .query_row(
                "SELECT title, text_blob FROM policy_snapshots WHERE id = ?1",
                [snapshot_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("snapshot {snapshot_id}")))?;
        let bytes = self.blobs.get(&key)?;
        let text = String::from_utf8(bytes).map_err(|_| corrupt("snapshot text is not UTF-8"))?;
        Ok(SnapshotText {
            snapshot_id: snapshot_id.into(),
            title,
            text,
        })
    }

    pub fn list_policy_sources(&self, project_id: &str) -> Result<Vec<PolicySource>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT s.id, s.project_id, s.kind, s.location, s.label, s.created_at,
                    (SELECT COUNT(*) FROM policy_snapshots WHERE source_id = s.id)
             FROM policy_sources s WHERE s.project_id = ?1 ORDER BY s.created_at, s.id",
        )?;
        let rows = st
            .query_map([project_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, u32>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = Vec::new();
        for (id, project_id, kind, location, label, created_at, snapshot_count) in rows {
            let latest = conn
                .query_row(
                    "SELECT id, content_hash, media_type, title, fetched_at, parse_meta FROM policy_snapshots
                     WHERE source_id = ?1 ORDER BY fetched_at DESC, id DESC LIMIT 1",
                    [&id],
                    |r| {
                        let meta: String = r.get(5)?;
                        let meta: serde_json::Value = serde_json::from_str(&meta).unwrap_or_default();
                        Ok(SnapshotSummary {
                            id: r.get(0)?,
                            content_hash: r.get(1)?,
                            media_type: r.get(2)?,
                            title: r.get(3)?,
                            fetched_at: r.get(4)?,
                            text_chars: meta.get("text_chars").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                            final_url: meta.get("final_url").and_then(|v| v.as_str()).map(str::to_owned),
                        })
                    },
                )
                .optional()?;
            out.push(PolicySource {
                id,
                project_id,
                kind: SourceKind::parse(&kind).ok_or_else(|| corrupt("source kind"))?,
                location,
                label,
                created_at,
                latest,
                snapshot_count,
            });
        }
        Ok(out)
    }

    // ── Rules ─────────────────────────────────────────────────────────────

    /// Save extracted candidates. A candidate whose rule already exists (same
    /// dedup key) only adds evidence. `auto_accept` decides which new rules
    /// may skip review (never widening ones — enforced here as well).
    pub fn save_candidates(
        &self,
        project_id: &str,
        candidates: &[CandidateRule],
        auto_accept: impl Fn(&CandidateRule) -> bool,
    ) -> Result<SaveOutcome> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let now = now_rfc3339();
        let mut out = SaveOutcome {
            added: 0,
            auto_accepted: 0,
            unchanged: 0,
        };
        for c in candidates {
            let key = c.body.dedup_key();
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM policy_rules WHERE project_id = ?1 AND dedup_key = ?2",
                    params![project_id, key],
                    |r| r.get(0),
                )
                .optional()?;
            let rule_id = match existing {
                Some(id) => {
                    out.unchanged += 1;
                    id
                }
                None => {
                    let accept = !c.body.widens_scope() && auto_accept(c);
                    let id = new_id();
                    tx.execute(
                        "INSERT INTO policy_rules (id, project_id, kind, body_json, extractor, confidence, review_state,
                                                   widens_scope, created_at, reviewed_at, dedup_key)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
                        params![
                            id,
                            project_id,
                            c.body.kind_str(),
                            serde_json::to_string(&c.body).map_err(|e| corrupt(e.to_string()))?,
                            c.extractor,
                            f64::from(c.confidence.clamp(0.0, 1.0)),
                            if accept { "accepted" } else { "proposed" },
                            c.body.widens_scope() as i64,
                            now,
                            key
                        ],
                    )?;
                    out.added += 1;
                    if accept {
                        out.auto_accepted += 1;
                    }
                    id
                }
            };
            for ev in &c.evidence {
                insert_evidence(&tx, &rule_id, ev)?;
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// A rule written by the user is reviewed by definition.
    pub fn add_manual_rule(&self, project_id: &str, body: &RuleBody) -> Result<PolicyRule> {
        let conn = self.conn();
        let id = new_id();
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO policy_rules (id, project_id, kind, body_json, extractor, confidence, review_state,
                                       widens_scope, created_at, reviewed_at, dedup_key)
             VALUES (?1, ?2, ?3, ?4, 'user', 1.0, 'accepted', ?5, ?6, ?6, ?7)",
            params![
                id,
                project_id,
                body.kind_str(),
                serde_json::to_string(body).map_err(|e| corrupt(e.to_string()))?,
                body.widens_scope() as i64,
                now,
                body.dedup_key()
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
                StoreError::Validation(vec![hound_types::ValidationError::new("body", "This rule already exists.")])
            }
            other => other.into(),
        })?;
        log(
            &conn,
            project_id,
            &format!("Rule added manually ({})", body.kind_str()),
        )?;
        load_rule(&conn, &id)
    }

    pub fn list_policy_rules(&self, project_id: &str) -> Result<Vec<PolicyRule>> {
        let conn = self.conn();
        let ids: Vec<String> = conn
            .prepare(
                "SELECT id FROM policy_rules WHERE project_id = ?1 ORDER BY kind, created_at, id",
            )?
            .query_map([project_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        ids.iter().map(|id| load_rule(&conn, id)).collect()
    }

    pub fn get_policy_rule(&self, id: &str) -> Result<PolicyRule> {
        load_rule(&self.conn(), id)
    }

    pub fn set_rule_review(
        &self,
        id: &str,
        state: ReviewState,
        new_body: Option<&RuleBody>,
    ) -> Result<PolicyRule> {
        let conn = self.conn();
        let reviewed_at = if state == ReviewState::Proposed {
            None
        } else {
            Some(now_rfc3339())
        };
        let n = match new_body {
            Some(b) => conn
                .execute(
                    "UPDATE policy_rules SET review_state = ?2, reviewed_at = ?3, body_json = ?4, kind = ?5,
                            widens_scope = ?6, dedup_key = ?7 WHERE id = ?1",
                    params![
                        id,
                        state.as_str(),
                        reviewed_at,
                        serde_json::to_string(b).map_err(|e| corrupt(e.to_string()))?,
                        b.kind_str(),
                        b.widens_scope() as i64,
                        b.dedup_key()
                    ],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
                        StoreError::Validation(vec![hound_types::ValidationError::new(
                            "body",
                            "Another rule with this content already exists.",
                        )])
                    }
                    other => other.into(),
                })?,
            None => conn.execute(
                "UPDATE policy_rules SET review_state = ?2, reviewed_at = ?3 WHERE id = ?1",
                params![id, state.as_str(), reviewed_at],
            )?,
        };
        if n == 0 {
            return Err(StoreError::NotFound(format!("rule {id}")));
        }
        load_rule(&conn, id)
    }

    // ── Conflicts ─────────────────────────────────────────────────────────

    /// Replace all unresolved conflicts with a fresh detection result. An
    /// acknowledged (resolved) conflict is kept, and not re-raised while the
    /// same rules are involved.
    pub fn replace_conflicts(&self, project_id: &str, drafts: &[ConflictInput]) -> Result<u32> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM policy_conflicts WHERE project_id = ?1 AND resolution IS NULL",
            [project_id],
        )?;
        let resolved: Vec<(String, String)> = tx
            .prepare("SELECT kind, rule_ids FROM policy_conflicts WHERE project_id = ?1 AND resolution IS NOT NULL")?
            .query_map([project_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let now = now_rfc3339();
        let mut n = 0;
        for d in drafts {
            let ids = serde_json::to_string(&d.rule_ids).map_err(|e| corrupt(e.to_string()))?;
            if d.severity != ConflictSeverity::Blocking
                && resolved.iter().any(|(k, r)| *k == d.kind && *r == ids)
            {
                continue;
            }
            tx.execute(
                "INSERT INTO policy_conflicts (id, project_id, kind, severity, rule_ids, description, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![new_id(), project_id, d.kind, d.severity.as_str(), ids, d.description, now],
            )?;
            n += 1;
        }
        // Acknowledgements for conflicts that no longer exist are dropped.
        let live: Vec<String> = drafts
            .iter()
            .map(|d| {
                format!(
                    "{}|{}",
                    d.kind,
                    serde_json::to_string(&d.rule_ids).unwrap_or_default()
                )
            })
            .collect();
        for (kind, ids) in resolved {
            if !live.contains(&format!("{kind}|{ids}")) {
                tx.execute(
                    "DELETE FROM policy_conflicts WHERE project_id = ?1 AND kind = ?2 AND rule_ids = ?3",
                    params![project_id, kind, ids],
                )?;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn list_policy_conflicts(&self, project_id: &str) -> Result<Vec<PolicyConflict>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, kind, severity, rule_ids, description, resolution, created_at FROM policy_conflicts
             WHERE project_id = ?1 ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, created_at",
        )?;
        let rows = st.query_map([project_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, sev, ids, description, resolution, created_at) = row?;
            out.push(PolicyConflict {
                id,
                kind,
                severity: ConflictSeverity::parse(&sev)
                    .ok_or_else(|| corrupt("conflict severity"))?,
                rule_ids: serde_json::from_str(&ids).map_err(|e| corrupt(e.to_string()))?,
                description,
                resolution,
                created_at,
            });
        }
        Ok(out)
    }

    /// Acknowledge a non-blocking conflict with a note. Blocking conflicts
    /// can only be resolved by changing the rules involved.
    pub fn acknowledge_conflict(&self, id: &str, note: &str) -> Result<()> {
        let conn = self.conn();
        let sev: String = conn
            .query_row(
                "SELECT severity FROM policy_conflicts WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("conflict {id}")))?;
        if sev == "blocking" {
            return Err(StoreError::Validation(vec![hound_types::ValidationError::new(
                "conflict",
                "Blocking conflicts must be resolved by accepting, editing or rejecting the rules involved.",
            )]));
        }
        let note = note.trim();
        if note.is_empty() {
            return Err(StoreError::Validation(vec![
                hound_types::ValidationError::new("note", "Add a short note."),
            ]));
        }
        conn.execute(
            "UPDATE policy_conflicts SET resolution = ?2, resolved_at = ?3 WHERE id = ?1",
            params![id, note, now_rfc3339()],
        )?;
        Ok(())
    }

    // ── Versions ──────────────────────────────────────────────────────────

    pub fn active_policy(&self, project_id: &str) -> Result<Option<(String, CompiledPolicy)>> {
        let row: Option<(String, String)> = self
            .conn()
            .query_row(
                "SELECT version, compiled_json FROM policy_versions WHERE project_id = ?1 AND is_active = 1",
                [project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(v, j)| {
            Ok((
                v,
                serde_json::from_str(&j).map_err(|e| corrupt(e.to_string()))?,
            ))
        })
        .transpose()
    }

    /// Store (if new) and activate a compiled policy. If it widens scope,
    /// active authorization grants require re-attestation (ENFORCEMENT.md §6).
    pub fn activate_policy(
        &self,
        project_id: &str,
        version: &str,
        policy: &CompiledPolicy,
        widens: bool,
    ) -> Result<PolicyVersionInfo> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let now = now_rfc3339();
        let parent: Option<String> = tx
            .query_row(
                "SELECT version FROM policy_versions WHERE project_id = ?1 AND is_active = 1",
                [project_id],
                |r| r.get(0),
            )
            .optional()?;
        tx.execute(
            "UPDATE policy_versions SET is_active = 0 WHERE project_id = ?1",
            [project_id],
        )?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM policy_versions WHERE version = ?1 AND project_id = ?2",
                params![version, project_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            tx.execute(
                "UPDATE policy_versions SET is_active = 1, activated_at = ?2 WHERE version = ?1",
                params![version, now],
            )?;
        } else {
            tx.execute(
                "INSERT INTO policy_versions (version, project_id, compiled_json, rule_ids, parent, is_active, created_at, activated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)",
                params![
                    version,
                    project_id,
                    serde_json::to_string(policy).map_err(|e| corrupt(e.to_string()))?,
                    serde_json::to_string(&policy.rule_ids).map_err(|e| corrupt(e.to_string()))?,
                    parent.as_ref().filter(|p| *p != version),
                    now
                ],
            )?;
        }
        if widens {
            tx.execute(
                "UPDATE authorization_grants SET state = 'needs_reattestation', updated_at = ?2
                 WHERE project_id = ?1 AND state = 'active'",
                params![project_id, now],
            )?;
        }
        log(
            &tx,
            project_id,
            &format!(
                "Policy version {} activated",
                &version[..12.min(version.len())]
            ),
        )?;
        tx.commit()?;
        drop(conn);
        self.list_policy_versions(project_id)?
            .into_iter()
            .find(|v| v.version == version)
            .ok_or_else(|| corrupt("activated version missing"))
    }

    pub fn list_policy_versions(&self, project_id: &str) -> Result<Vec<PolicyVersionInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT version, project_id, is_active, created_at, activated_at, parent, compiled_json
             FROM policy_versions WHERE project_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = st.query_map([project_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (version, project_id, active, created_at, activated_at, parent, json) = row?;
            out.push(PolicyVersionInfo {
                policy: serde_json::from_str(&json).map_err(|e| corrupt(e.to_string()))?,
                version,
                project_id,
                is_active: active != 0,
                created_at,
                activated_at,
                parent,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::policy::{ScopeTarget, TestCategory};
    use hound_types::project::NewProject;

    fn setup() -> (Store, String) {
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
        (s, p.id)
    }

    fn target(h: &str) -> ScopeTarget {
        ScopeTarget {
            host: h.into(),
            wildcard: false,
            port: None,
            path_prefix: None,
        }
    }

    fn cand(body: RuleBody, snap: &str) -> CandidateRule {
        CandidateRule {
            body,
            extractor: "deterministic.v1".into(),
            confidence: 0.8,
            evidence: vec![RuleEvidence {
                snapshot_id: snap.into(),
                span_start: 0,
                span_end: 5,
                passage: "x".into(),
            }],
        }
    }

    #[test]
    fn snapshots_and_dedup() {
        let (s, p) = setup();
        let src = s
            .add_policy_source(&p, SourceKind::Paste, None, Some("notes"))
            .unwrap();
        let (snap, hash) = s
            .insert_snapshot(&NewSnapshot {
                source_id: &src,
                raw: b"raw",
                media_type: "text/plain",
                title: None,
                text: "hello text",
                meta: serde_json::json!({"text_chars": 10}),
            })
            .unwrap();
        assert_eq!(
            s.latest_snapshot_if_same(&src, &hash).unwrap(),
            Some(snap.clone())
        );
        assert_eq!(s.snapshot_text(&snap).unwrap().text, "hello text");

        let c = vec![
            cand(
                RuleBody::ScopeInclude {
                    target: target("a.com"),
                },
                &snap,
            ),
            cand(
                RuleBody::ScopeExclude {
                    target: target("b.com"),
                },
                &snap,
            ),
        ];
        let o = s.save_candidates(&p, &c, |_| true).unwrap();
        assert_eq!(
            (o.added, o.auto_accepted, o.unchanged),
            (2, 1, 0),
            "widening rule never auto-accepted"
        );
        let again = s.save_candidates(&p, &c, |_| true).unwrap();
        assert_eq!((again.added, again.unchanged), (0, 2));
        let rules = s.list_policy_rules(&p).unwrap();
        assert_eq!(rules.len(), 2);
        let inc = rules.iter().find(|r| r.widens_scope).unwrap();
        assert_eq!(inc.review_state, ReviewState::Proposed);
        assert_eq!(inc.evidence.len(), 1);
        let src_list = s.list_policy_sources(&p).unwrap();
        assert_eq!(src_list[0].snapshot_count, 1);
        assert_eq!(src_list[0].latest.as_ref().unwrap().text_chars, 10);
    }

    #[test]
    fn review_and_manual_rules() {
        let (s, p) = setup();
        let r = s
            .add_manual_rule(
                &p,
                &RuleBody::ProhibitCategory {
                    category: TestCategory::Spam,
                },
            )
            .unwrap();
        assert_eq!(r.review_state, ReviewState::Accepted);
        assert!(
            s.add_manual_rule(
                &p,
                &RuleBody::ProhibitCategory {
                    category: TestCategory::Spam
                }
            )
            .is_err(),
            "duplicate"
        );
        let rejected = s
            .set_rule_review(&r.id, ReviewState::Rejected, None)
            .unwrap();
        assert_eq!(rejected.review_state, ReviewState::Rejected);
        let edited = s
            .set_rule_review(
                &r.id,
                ReviewState::Edited,
                Some(&RuleBody::ScopeInclude {
                    target: target("x.com"),
                }),
            )
            .unwrap();
        assert!(edited.widens_scope);
    }

    #[test]
    fn conflicts_replace_and_acknowledge() {
        let (s, p) = setup();
        let w = ConflictInput {
            kind: "rate_limits_differ".into(),
            severity: ConflictSeverity::Warning,
            rule_ids: vec!["a".into(), "b".into()],
            description: "d".into(),
        };
        let b = ConflictInput {
            kind: "include_exclude_same_target".into(),
            severity: ConflictSeverity::Blocking,
            rule_ids: vec!["c".into()],
            description: "d".into(),
        };
        s.replace_conflicts(&p, &[w, b]).unwrap();
        let list = s.list_policy_conflicts(&p).unwrap();
        assert_eq!(
            list[0].severity,
            ConflictSeverity::Blocking,
            "blocking first"
        );
        assert!(
            s.acknowledge_conflict(&list[0].id, "fine").is_err(),
            "blocking can't be acknowledged"
        );
        s.acknowledge_conflict(&list[1].id, "lowest rate is used")
            .unwrap();
        // Re-detecting the same warning keeps the acknowledgement and does not duplicate it.
        let w2 = ConflictInput {
            kind: "rate_limits_differ".into(),
            severity: ConflictSeverity::Warning,
            rule_ids: vec!["a".into(), "b".into()],
            description: "d".into(),
        };
        s.replace_conflicts(&p, &[w2]).unwrap();
        let list = s.list_policy_conflicts(&p).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].resolution.as_deref(), Some("lowest rate is used"));
    }

    #[test]
    fn activation_keeps_one_active_version_and_flags_grants() {
        let (s, p) = setup();
        let pol = |h: &str| CompiledPolicy {
            schema: 1,
            include: vec![target(h)],
            exclude: vec![],
            prohibited: vec![],
            max_rps: None,
            required_headers: vec![],
            rule_ids: vec![],
        };
        s.conn()
            .execute(
                "INSERT INTO authorization_grants (id, project_id, state, basis, valid_from, valid_until, created_at, updated_at)
                 VALUES ('g', ?1, 'active', 'lab', 'n', 'n', 'n', 'n')",
                [&p],
            )
            .unwrap();
        s.activate_policy(&p, "v1", &pol("a.com"), true).unwrap();
        let v2 = s.activate_policy(&p, "v2", &pol("b.com"), true).unwrap();
        assert_eq!(v2.parent.as_deref(), Some("v1"));
        let versions = s.list_policy_versions(&p).unwrap();
        assert_eq!(versions.iter().filter(|v| v.is_active).count(), 1);
        assert_eq!(s.active_policy(&p).unwrap().unwrap().0, "v2");
        let state: String = s
            .conn()
            .query_row("SELECT state FROM authorization_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(state, "needs_reattestation");
        // Re-activating an older version works without duplicating it.
        s.activate_policy(&p, "v1", &pol("a.com"), false).unwrap();
        assert_eq!(s.list_policy_versions(&p).unwrap().len(), 2);
    }
}
