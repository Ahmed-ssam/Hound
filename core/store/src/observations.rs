//! Observations recorded by analysis workers (Phase 6).

use hound_types::hunt::{Observation, Severity};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;

use crate::{Result, Store, StoreError};

/// What a worker reports. Re-reporting the same `dedup_key` refreshes it.
#[derive(Debug, Clone, PartialEq)]
pub struct NewObservation {
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub target: String,
    pub node_id: Option<String>,
    pub evidence: Value,
    pub dedup_key: String,
}

fn corrupt(e: impl ToString) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

const COLS: &str = "id, project_id, task_id, node_id, kind, severity, title, detail, target, evidence_json, first_seen, last_seen";

type Raw = (Observation, String, String);

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Raw> {
    Ok((
        Observation {
            id: r.get(0)?,
            project_id: r.get(1)?,
            task_id: r.get(2)?,
            node_id: r.get(3)?,
            kind: r.get(4)?,
            severity: Severity::Info,
            title: r.get(6)?,
            detail: r.get(7)?,
            target: r.get(8)?,
            evidence: Value::Null,
            first_seen: r.get(10)?,
            last_seen: r.get(11)?,
        },
        r.get(5)?,
        r.get(9)?,
    ))
}

fn finish((mut o, sev, ev): Raw) -> Result<Observation> {
    o.severity = Severity::parse(&sev).ok_or_else(|| corrupt("observation severity"))?;
    o.evidence = serde_json::from_str(&ev).map_err(corrupt)?;
    Ok(o)
}

impl Store {
    /// Insert or refresh an observation. Returns (id, created).
    pub fn upsert_observation(
        &self,
        project_id: &str,
        task_id: Option<&str>,
        o: &NewObservation,
    ) -> Result<(String, bool)> {
        let conn = self.conn();
        let now = now_rfc3339();
        let ev = serde_json::to_string(&o.evidence).map_err(corrupt)?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM observations WHERE project_id = ?1 AND dedup_key = ?2",
                params![project_id, o.dedup_key],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(id) => {
                conn.execute(
                    "UPDATE observations SET task_id = COALESCE(?2, task_id), node_id = COALESCE(?3, node_id), kind = ?4, severity = ?5,
                            title = ?6, detail = ?7, target = ?8, evidence_json = ?9, last_seen = ?10 WHERE id = ?1",
                    params![id, task_id, o.node_id, o.kind, o.severity.as_str(), o.title, o.detail, o.target, ev, now],
                )?;
                Ok((id, false))
            }
            None => {
                let id = new_id();
                conn.execute(
                    &format!("INSERT INTO observations ({COLS}, dedup_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?12)"),
                    params![id, project_id, task_id, o.node_id, o.kind, o.severity.as_str(), o.title, o.detail, o.target, ev, now, o.dedup_key],
                )?;
                Ok((id, true))
            }
        }
    }

    /// Most severe first.
    pub fn list_observations(&self, project_id: &str) -> Result<Vec<Observation>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLS} FROM observations WHERE project_id = ?1
             ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, kind, target"
        ))?;
        let rows = st
            .query_map([project_id], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(finish).collect()
    }

    pub fn task_observations(&self, task_id: &str) -> Result<Vec<Observation>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLS} FROM observations WHERE task_id = ?1 ORDER BY kind, target"
        ))?;
        let rows = st
            .query_map([task_id], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(finish).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::project::NewProject;
    use serde_json::json;

    #[test]
    fn upsert_dedups_and_orders_by_severity() {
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
        let o = |kind: &str, sev: Severity| NewObservation {
            kind: kind.into(),
            severity: sev,
            title: kind.into(),
            detail: "d".into(),
            target: "a.example".into(),
            node_id: None,
            evidence: json!({"decision_ids": ["d1"]}),
            dedup_key: format!("{kind}|a.example"),
        };
        assert!(
            s.upsert_observation(&p.id, None, &o("header.csp_missing", Severity::Low))
                .unwrap()
                .1
        );
        assert!(
            !s.upsert_observation(&p.id, None, &o("header.csp_missing", Severity::Low))
                .unwrap()
                .1
        );
        assert!(
            s.upsert_observation(&p.id, None, &o("redirect.open", Severity::High))
                .unwrap()
                .1
        );
        let l = s.list_observations(&p.id).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].severity, Severity::High);
        assert_eq!(l[1].evidence["decision_ids"][0], "d1");
    }
}
