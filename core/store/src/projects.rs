use chrono::{NaiveDate, NaiveTime};
use hound_types::project::{
    clean_opt, AuthorizationBasis, AuthorizationState, AuthorizationSummary, NewProject, Project,
    ProjectPatch, ProjectStatus,
};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{Result, Store, StoreError};

const SELECT: &str = "
SELECT p.id, p.name, p.program_name, p.program_url, p.platform, p.notes, p.status, p.created_at, p.updated_at,
       g.id, g.state, g.basis, g.valid_until
FROM projects p
LEFT JOIN authorization_grants g ON g.id = (
    SELECT id FROM authorization_grants WHERE project_id = p.id ORDER BY created_at DESC, id DESC LIMIT 1
)";

fn map_row(r: &Row<'_>) -> rusqlite::Result<std::result::Result<Project, StoreError>> {
    let status: String = r.get(6)?;
    let grant_id: Option<String> = r.get(9)?;
    let state: Option<String> = r.get(10)?;
    let basis: Option<String> = r.get(11)?;
    let id: String = r.get(0)?;

    let authorization = match grant_id {
        None => AuthorizationSummary::none(),
        Some(gid) => {
            let state = state.as_deref().and_then(AuthorizationState::parse);
            let basis = basis.as_deref().and_then(AuthorizationBasis::parse);
            match (state, basis) {
                (Some(state), Some(basis)) => AuthorizationSummary {
                    grant_id: Some(gid),
                    state,
                    basis: Some(basis),
                    valid_until: r.get(12)?,
                },
                _ => {
                    return Ok(Err(StoreError::Corrupt(format!(
                        "grant {gid} has unknown state/basis"
                    ))))
                }
            }
        }
    };
    let Some(status) = ProjectStatus::parse(&status) else {
        return Ok(Err(StoreError::Corrupt(format!(
            "project {id} has unknown status"
        ))));
    };
    Ok(Ok(Project {
        id,
        name: r.get(1)?,
        program_name: r.get(2)?,
        program_url: r.get(3)?,
        platform: r.get(4)?,
        notes: r.get(5)?,
        status,
        authorization,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    }))
}

fn get_in(conn: &Connection, id: &str) -> Result<Project> {
    conn.query_row(&format!("{SELECT} WHERE p.id = ?1"), [id], map_row)
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("project {id}")))?
}

/// Fails with NotFound if the project does not exist.
pub(crate) fn exists(conn: &Connection, id: &str) -> Result<()> {
    conn.query_row("SELECT 1 FROM projects WHERE id = ?1", [id], |_| Ok(()))
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("project {id}")))
}

pub(crate) fn end_of_day_rfc3339(date: &str) -> Result<String> {
    let d = NaiveDate::parse_from_str(date.trim(), "%Y-%m-%d")
        .map_err(|_| StoreError::Corrupt("invalid date after validation".into()))?;
    let t = NaiveTime::from_hms_milli_opt(23, 59, 59, 999).expect("valid constant time");
    Ok(hound_types::time::to_rfc3339(d.and_time(t).and_utc()))
}

impl Store {
    pub fn create_project(&self, input: &NewProject) -> Result<Project> {
        input.validate().map_err(StoreError::Validation)?;
        let now = now_rfc3339();
        let id = new_id();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO projects (id, name, program_name, program_url, platform, notes, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7)",
            params![
                id,
                input.name.trim(),
                clean_opt(&input.program_name),
                clean_opt(&input.program_url),
                clean_opt(&input.platform),
                clean_opt(&input.notes),
                now
            ],
        )?;
        if let Some(a) = &input.authorization {
            // Fail-closed: a user statement is only ever recorded as a DRAFT.
            // Nothing in Phase 1 can move a grant to `active`.
            tx.execute(
                "INSERT INTO authorization_grants
                   (id, project_id, state, basis, attestation, policy_version, valid_from, valid_until, created_at, updated_at)
                 VALUES (?1, ?2, 'draft', ?3, ?4, NULL, ?5, ?6, ?5, ?5)",
                params![new_id(), id, a.basis.as_str(), a.attestation.trim(), now, end_of_day_rfc3339(&a.valid_until)?],
            )?;
        }
        tx.execute(
            "INSERT INTO activity_log (project_id, level, source, message, created_at) VALUES (?1, 'info', 'projects', ?2, ?3)",
            params![id, format!("Project \"{}\" created", input.name.trim()), now],
        )?;
        let project = get_in(&tx, &id)?;
        tx.commit()?;
        Ok(project)
    }

    pub fn get_project(&self, id: &str) -> Result<Project> {
        get_in(&self.conn(), id)
    }

    /// Projects ordered by most recently updated. `include_archived = false` hides archived ones.
    pub fn list_projects(&self, include_archived: bool) -> Result<Vec<Project>> {
        let conn = self.conn();
        let sql = if include_archived {
            format!("{SELECT} ORDER BY p.updated_at DESC, p.id DESC")
        } else {
            format!("{SELECT} WHERE p.status = 'active' ORDER BY p.updated_at DESC, p.id DESC")
        };
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r??);
        }
        Ok(out)
    }

    pub fn update_project(&self, id: &str, patch: &ProjectPatch) -> Result<Project> {
        patch.validate().map_err(StoreError::Validation)?;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let current = get_in(&tx, id)?;
        let pick = |new: &Option<String>, old: &Option<String>| match new {
            None => old.clone(),
            Some(_) => clean_opt(new),
        };
        let name = patch
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or(&current.name)
            .to_owned();
        tx.execute(
            "UPDATE projects SET name = ?2, program_name = ?3, program_url = ?4, platform = ?5, notes = ?6, updated_at = ?7
             WHERE id = ?1",
            params![
                id,
                name,
                pick(&patch.program_name, &current.program_name),
                pick(&patch.program_url, &current.program_url),
                pick(&patch.platform, &current.platform),
                pick(&patch.notes, &current.notes),
                now_rfc3339()
            ],
        )?;
        let p = get_in(&tx, id)?;
        tx.commit()?;
        Ok(p)
    }

    /// User-set runtime limits (defaults if none saved).
    pub fn project_limits(&self, id: &str) -> Result<hound_types::enforcement::ProjectLimits> {
        let raw: String = self
            .conn()
            .query_row(
                "SELECT limits_json FROM projects WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("project {id}")))?;
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    pub fn set_project_limits(
        &self,
        id: &str,
        limits: &hound_types::enforcement::ProjectLimits,
    ) -> Result<()> {
        let json = serde_json::to_string(limits).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let n = self.conn().execute(
            "UPDATE projects SET limits_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, json, now_rfc3339()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("project {id}")));
        }
        Ok(())
    }

    pub fn set_project_status(&self, id: &str, status: ProjectStatus) -> Result<Project> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let now = now_rfc3339();
        let n = tx.execute(
            "UPDATE projects SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status.as_str(), now],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("project {id}")));
        }
        let verb = match status {
            ProjectStatus::Active => "restored",
            ProjectStatus::Archived => "archived",
        };
        tx.execute(
            "INSERT INTO activity_log (project_id, level, source, message, created_at)
             SELECT id, 'info', 'projects', 'Project \"' || name || '\" ' || ?2, ?3 FROM projects WHERE id = ?1",
            params![id, verb, now],
        )?;
        let p = get_in(&tx, id)?;
        tx.commit()?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::project::NewAuthorizationDraft;

    fn new_project(name: &str) -> NewProject {
        NewProject {
            name: name.into(),
            program_name: Some("  Example BBP ".into()),
            program_url: Some("https://example.com/security".into()),
            platform: Some("".into()),
            notes: None,
            authorization: None,
        }
    }

    #[test]
    fn create_get_list() {
        let s = Store::open_in_memory().unwrap();
        let p = s.create_project(&new_project("Alpha")).unwrap();
        assert_eq!(p.program_name.as_deref(), Some("Example BBP"), "trimmed");
        assert_eq!(p.platform, None, "blank optional stored as NULL");
        assert_eq!(p.authorization.state, AuthorizationState::None);
        assert_eq!(s.get_project(&p.id).unwrap(), p);
        assert_eq!(s.list_projects(false).unwrap().len(), 1);
    }

    #[test]
    fn invalid_input_is_rejected_and_nothing_written() {
        let s = Store::open_in_memory().unwrap();
        let err = s.create_project(&new_project("  ")).unwrap_err();
        assert!(matches!(err, StoreError::Validation(_)));
        assert!(s.list_projects(true).unwrap().is_empty());
    }

    #[test]
    fn authorization_is_always_recorded_as_draft() {
        let s = Store::open_in_memory().unwrap();
        let mut np = new_project("Beta");
        let until = (chrono::Utc::now().date_naive() + chrono::Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        np.authorization = Some(NewAuthorizationDraft {
            basis: AuthorizationBasis::BugBountyProgram,
            attestation: "Enrolled in the public program as of today".into(),
            valid_until: until.clone(),
        });
        let p = s.create_project(&np).unwrap();
        assert_eq!(p.authorization.state, AuthorizationState::Draft);
        assert_eq!(
            p.authorization.basis,
            Some(AuthorizationBasis::BugBountyProgram)
        );
        assert!(p.authorization.valid_until.unwrap().starts_with(&until));
    }

    #[test]
    fn update_and_archive() {
        let s = Store::open_in_memory().unwrap();
        let p = s.create_project(&new_project("Gamma")).unwrap();
        let u = s
            .update_project(
                &p.id,
                &ProjectPatch {
                    name: Some(" Gamma 2 ".into()),
                    program_url: Some("".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(u.name, "Gamma 2");
        assert_eq!(u.program_url, None, "empty string clears");
        assert_eq!(u.program_name, p.program_name, "untouched field kept");

        s.set_project_status(&p.id, ProjectStatus::Archived)
            .unwrap();
        assert!(s.list_projects(false).unwrap().is_empty());
        assert_eq!(s.list_projects(true).unwrap().len(), 1);
        assert!(matches!(
            s.set_project_status("nope", ProjectStatus::Active),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn activity_is_logged() {
        let s = Store::open_in_memory().unwrap();
        let p = s.create_project(&new_project("Delta")).unwrap();
        s.set_project_status(&p.id, ProjectStatus::Archived)
            .unwrap();
        let log = s.recent_activity(10).unwrap();
        assert_eq!(log.len(), 2);
        assert!(log[0].message.contains("archived"));
    }
}
