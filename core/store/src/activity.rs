use hound_types::activity::{ActivityEntry, DashboardSummary};

use crate::{Result, Store};

impl Store {
    pub fn log_activity(
        &self,
        project_id: Option<&str>,
        level: &str,
        source: &str,
        message: &str,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT INTO activity_log (project_id, level, source, message, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![project_id, level, source, message, hound_types::time::now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn recent_activity(&self, limit: u32) -> Result<Vec<ActivityEntry>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, project_id, level, source, message, created_at FROM activity_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit.min(500)], |r| {
            Ok(ActivityEntry {
                id: r.get(0)?,
                project_id: r.get(1)?,
                level: r.get(2)?,
                source: r.get(3)?,
                message: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn dashboard_summary(&self) -> Result<DashboardSummary> {
        let conn = self.conn();
        let count = |sql: &str| -> Result<u32> { Ok(conn.query_row(sql, [], |r| r.get(0))?) };
        Ok(DashboardSummary {
            projects_active: count("SELECT COUNT(*) FROM projects WHERE status = 'active'")?,
            projects_archived: count("SELECT COUNT(*) FROM projects WHERE status = 'archived'")?,
            sessions_running: count("SELECT COUNT(*) FROM sessions WHERE state = 'running'")?,
            findings_open: count(
                "SELECT COUNT(*) FROM findings WHERE state NOT IN ('closed', 'false_positive')",
            )?,
            policies_active: count("SELECT COUNT(*) FROM policy_versions WHERE is_active = 1")?,
            grants_active: count(
                "SELECT COUNT(*) FROM authorization_grants WHERE state = 'active'",
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_summary_is_all_zero() {
        let s = Store::open_in_memory().unwrap();
        let d = s.dashboard_summary().unwrap();
        assert_eq!(
            (
                d.projects_active,
                d.sessions_running,
                d.findings_open,
                d.grants_active
            ),
            (0, 0, 0, 0)
        );
    }
}
