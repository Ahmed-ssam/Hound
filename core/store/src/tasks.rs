//! Investigation task persistence.

use hound_types::enforcement::RiskTier;
use hound_types::hunt::{Explanation, HuntTask, TaskCategory, TaskState};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, OptionalExtension, Row};
use serde_json::Value;

use crate::{Result, Store, StoreError};

const COLS: &str = "id, project_id, session_id, category, tier, target_node, target_label, state, priority, est_cost, \
                    explanation, provenance, policy_version, result_json, created_at, updated_at, started_at, ended_at, params_json";

fn corrupt(e: impl ToString) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn tier_from(n: i64) -> Option<RiskTier> {
    Some(match n {
        1 => RiskTier::PassiveFetch,
        2 => RiskTier::Discovery,
        3 => RiskTier::BenignProbe,
        4 => RiskTier::ControlledValidation,
        5 => RiskTier::StateChanging,
        _ => return None,
    })
}

type RawTask = (
    String,
    String,
    Option<String>,
    String,
    i64,
    Option<String>,
    String,
    String,
    f64,
    f64,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn raw(r: &Row<'_>) -> rusqlite::Result<RawTask> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
        r.get(16)?,
        r.get(17)?,
        r.get(18)?,
    ))
}

fn task(t: RawTask) -> Result<HuntTask> {
    Ok(HuntTask {
        category: TaskCategory::parse(&t.3).ok_or_else(|| corrupt("task category"))?,
        tier: tier_from(t.4).ok_or_else(|| corrupt("task tier"))?,
        state: TaskState::parse(&t.7).ok_or_else(|| corrupt("task state"))?,
        explanation: serde_json::from_str(&t.10).map_err(corrupt)?,
        result: t
            .13
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(corrupt)?,
        id: t.0,
        project_id: t.1,
        session_id: t.2,
        target_node: t.5,
        target_label: t.6,
        priority: t.8 as f32,
        est_cost: t.9 as f32,
        provenance: t.11,
        policy_version: t.12,
        created_at: t.14,
        updated_at: t.15,
        started_at: t.16,
        ended_at: t.17,
        params: t
            .18
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(corrupt)?,
    })
}

/// A task proposed by the planner.
#[derive(Debug, Clone)]
pub struct TaskDraft {
    pub category: TaskCategory,
    pub target_node: Option<String>,
    pub target_label: String,
    pub state: TaskState,
    pub priority: f32,
    pub est_cost: f32,
    pub explanation: Explanation,
    pub dedup_key: String,
    /// `planner` or `ai_suggestion`.
    pub provenance: String,
    /// Exact parameters to probe (AI hypotheses); `None` = worker heuristics.
    pub params: Option<Vec<String>>,
}

impl Store {
    /// Insert new drafts; refresh priority/explanation/state of existing
    /// non-final tasks with the same dedup key. Returns (added, updated).
    pub fn upsert_planned_tasks(
        &self,
        project_id: &str,
        policy_version: &str,
        drafts: &[TaskDraft],
    ) -> Result<(u32, u32)> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let now = now_rfc3339();
        let (mut added, mut updated) = (0, 0);
        for d in drafts {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT id, state FROM tasks WHERE project_id = ?1 AND dedup_key = ?2",
                    params![project_id, d.dedup_key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let expl = serde_json::to_string(&d.explanation).map_err(corrupt)?;
            match existing {
                Some((id, state)) => {
                    let s = TaskState::parse(&state).ok_or_else(|| corrupt("task state"))?;
                    // Never disturb running or finished work; re-plan everything else.
                    if s.is_terminal() || matches!(s, TaskState::Running | TaskState::Queued) {
                        continue;
                    }
                    tx.execute(
                        "UPDATE tasks SET state = ?2, priority = ?3, est_cost = ?4, explanation = ?5, policy_version = ?6, updated_at = ?7 WHERE id = ?1",
                        params![id, d.state.as_str(), d.priority as f64, d.est_cost as f64, expl, policy_version, now],
                    )?;
                    updated += 1;
                }
                None => {
                    tx.execute(
                        &format!("INSERT INTO tasks ({COLS}, dedup_key) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?14, ?11, NULL, ?12, ?12, NULL, NULL, ?15, ?13)"),
                        params![
                            new_id(),
                            project_id,
                            d.category.as_str(),
                            d.category.tier().number(),
                            d.target_node,
                            d.target_label,
                            d.state.as_str(),
                            d.priority as f64,
                            d.est_cost as f64,
                            expl,
                            policy_version,
                            now,
                            d.dedup_key,
                            d.provenance,
                            d.params.as_ref().map(|p| serde_json::to_string(p).unwrap_or_default())
                        ],
                    )?;
                    added += 1;
                }
            }
        }
        tx.commit()?;
        Ok((added, updated))
    }

    pub fn list_tasks(&self, project_id: &str) -> Result<Vec<HuntTask>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLS} FROM tasks WHERE project_id = ?1 ORDER BY priority DESC, created_at"
        ))?;
        let rows = st
            .query_map([project_id], raw)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(task).collect()
    }

    pub fn get_task(&self, id: &str) -> Result<HuntTask> {
        let conn = self.conn();
        let row = conn
            .query_row(
                &format!("SELECT {COLS} FROM tasks WHERE id = ?1"),
                [id],
                raw,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("task {id}")))?;
        task(row)
    }

    /// Transition a task. `session_id`/`result` are set when given.
    pub fn set_task_state(
        &self,
        id: &str,
        state: TaskState,
        session_id: Option<&str>,
        result: Option<&Value>,
    ) -> Result<()> {
        let now = now_rfc3339();
        let started = (state == TaskState::Running).then(|| now.clone());
        let ended = matches!(
            state,
            TaskState::Succeeded | TaskState::Failed | TaskState::Cancelled | TaskState::Skipped
        )
        .then(|| now.clone());
        let n = self.conn().execute(
            "UPDATE tasks SET state = ?2, updated_at = ?3,
                    session_id = COALESCE(?4, session_id),
                    result_json = COALESCE(?5, result_json),
                    started_at = COALESCE(?6, started_at),
                    ended_at = CASE WHEN ?7 IS NULL THEN ended_at ELSE ?7 END
             WHERE id = ?1",
            params![
                id,
                state.as_str(),
                now,
                session_id,
                result.map(|r| r.to_string()),
                started,
                ended
            ],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("task {id}")));
        }
        Ok(())
    }

    /// Any task left queued/running by a crash goes back to eligible (it never completed).
    /// Refresh a non-running task's state and eligibility explanation (used
    /// to re-check AI-suggested tasks when the policy or limits change).
    pub fn set_task_planning(
        &self,
        id: &str,
        state: TaskState,
        explanation: &Explanation,
    ) -> Result<()> {
        let expl = serde_json::to_string(explanation).map_err(corrupt)?;
        self.conn().execute(
            "UPDATE tasks SET state = ?2, explanation = ?3, updated_at = ?4
             WHERE id = ?1 AND state NOT IN ('running', 'queued', 'succeeded', 'failed', 'skipped')",
            params![id, state.as_str(), expl, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn reset_interrupted_tasks(&self) -> Result<u32> {
        Ok(self.conn().execute(
            "UPDATE tasks SET state = 'eligible', updated_at = ?1 WHERE state IN ('queued', 'running')",
            [now_rfc3339()],
        )? as u32)
    }

    /// Put finished analysis tasks back to `planned` so the planner re-checks
    /// them (re-testing after a fix). Discovery tasks are not re-run: the
    /// frontier they explored is already in the graph. Returns the ids moved.
    pub fn requeue_finished_analysis(
        &self,
        project_id: &str,
        only: Option<&[String]>,
    ) -> Result<Vec<String>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let ids: Vec<String> = {
            let mut st = tx.prepare(
                "SELECT id FROM tasks WHERE project_id = ?1 AND category <> 'discovery'
                 AND state IN ('succeeded', 'failed', 'skipped', 'cancelled')",
            )?;
            let all = st
                .query_map([project_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            all.into_iter()
                .filter(|id| only.is_none_or(|o| o.contains(id)))
                .collect()
        };
        let now = now_rfc3339();
        for id in &ids {
            tx.execute(
                "UPDATE tasks SET state = 'planned', started_at = NULL, ended_at = NULL, updated_at = ?2 WHERE id = ?1",
                params![id, now],
            )?;
        }
        tx.commit()?;
        Ok(ids)
    }

    pub fn count_tasks_in_state(&self, project_id: &str, state: TaskState) -> Result<u32> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM tasks WHERE project_id = ?1 AND state = ?2",
            params![project_id, state.as_str()],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::project::NewProject;

    fn draft(key: &str, state: TaskState, priority: f32) -> TaskDraft {
        TaskDraft {
            category: TaskCategory::Discovery,
            target_node: None,
            target_label: key.into(),
            state,
            priority,
            est_cost: 0.2,
            explanation: Explanation {
                summary: "s".into(),
                factors: vec![],
                eligibility: None,
            },
            dedup_key: key.into(),
            provenance: "planner".into(),
            params: None,
        }
    }

    #[test]
    fn upsert_list_transition() {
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
        let pol = hound_types::policy::CompiledPolicy {
            schema: 1,
            include: vec![],
            exclude: vec![],
            prohibited: vec![],
            max_rps: None,
            required_headers: vec![],
            rule_ids: vec![],
        };
        s.activate_policy(&p.id, "v1", &pol, false).unwrap();
        assert_eq!(
            s.upsert_planned_tasks(
                &p.id,
                "v1",
                &[
                    draft("a", TaskState::Eligible, 0.5),
                    draft("b", TaskState::Blocked, 0.9)
                ]
            )
            .unwrap(),
            (2, 0)
        );
        let list = s.list_tasks(&p.id).unwrap();
        assert_eq!(list[0].target_label, "b", "ordered by priority");
        let a = list
            .iter()
            .find(|t| t.target_label == "a")
            .unwrap()
            .id
            .clone();

        s.set_task_state(&a, TaskState::Running, None, None)
            .unwrap();
        assert!(s.get_task(&a).unwrap().started_at.is_some());
        // Re-planning never touches running or finished tasks.
        assert_eq!(
            s.upsert_planned_tasks(
                &p.id,
                "v1",
                &[
                    draft("a", TaskState::Eligible, 0.1),
                    draft("b", TaskState::Eligible, 0.8)
                ]
            )
            .unwrap(),
            (0, 1)
        );
        assert_eq!(s.get_task(&a).unwrap().state, TaskState::Running);
        assert_eq!(s.reset_interrupted_tasks().unwrap(), 1);
        s.set_task_state(
            &a,
            TaskState::Succeeded,
            None,
            Some(&serde_json::json!({"pages": 3})),
        )
        .unwrap();
        let t = s.get_task(&a).unwrap();
        assert_eq!(t.result.unwrap()["pages"], 3);
        assert!(t.ended_at.is_some());
        assert_eq!(
            s.count_tasks_in_state(&p.id, TaskState::Succeeded).unwrap(),
            1
        );
    }
}
