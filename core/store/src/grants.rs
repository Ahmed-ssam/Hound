//! Authorization grants: draft → active → expired / revoked / needs_reattestation.
//! Only an `active`, unexpired grant lets the gateway allow target traffic.

use chrono::Utc;
use hound_types::project::{
    validate_authorization, AuthorizationBasis, AuthorizationGrant, AuthorizationState,
    NewAuthorizationDraft,
};
use hound_types::time::{now_rfc3339, parse_rfc3339};
use hound_types::{new_id, ValidationError};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{Result, Store, StoreError};

const COLS: &str =
    "id, project_id, state, basis, COALESCE(attestation, ''), policy_version, valid_from, valid_until, created_at, updated_at";

fn map(r: &Row<'_>) -> rusqlite::Result<(AuthorizationGrant, String, String)> {
    let state: String = r.get(2)?;
    let basis: String = r.get(3)?;
    Ok((
        AuthorizationGrant {
            id: r.get(0)?,
            project_id: r.get(1)?,
            state: AuthorizationState::Draft,
            basis: AuthorizationBasis::Lab,
            attestation: r.get(4)?,
            policy_version: r.get(5)?,
            valid_from: r.get(6)?,
            valid_until: r.get(7)?,
            created_at: r.get(8)?,
            updated_at: r.get(9)?,
        },
        state,
        basis,
    ))
}

fn finish(
    (mut g, state, basis): (AuthorizationGrant, String, String),
) -> Result<AuthorizationGrant> {
    g.state = AuthorizationState::parse(&state)
        .ok_or_else(|| StoreError::Corrupt(format!("grant {} state", g.id)))?;
    g.basis = AuthorizationBasis::parse(&basis)
        .ok_or_else(|| StoreError::Corrupt(format!("grant {} basis", g.id)))?;
    Ok(g)
}

fn get_in(conn: &Connection, id: &str) -> Result<AuthorizationGrant> {
    let row = conn
        .query_row(
            &format!("SELECT {COLS} FROM authorization_grants WHERE id = ?1"),
            [id],
            map,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("authorization {id}")))?;
    finish(row)
}

fn invalid(field: &str, msg: &str) -> StoreError {
    StoreError::Validation(vec![ValidationError::new(field, msg)])
}

fn log(conn: &Connection, project_id: &str, message: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO activity_log (project_id, level, source, message, created_at) VALUES (?1, 'info', 'authorization', ?2, ?3)",
        params![project_id, message, now_rfc3339()],
    )?;
    Ok(())
}

/// Mark grants whose window has ended as expired. Idempotent.
fn expire_due(conn: &Connection, project_id: &str) -> Result<()> {
    let now = now_rfc3339();
    let n = conn.execute(
        "UPDATE authorization_grants SET state = 'expired', updated_at = ?2
         WHERE project_id = ?1 AND state IN ('active', 'draft', 'needs_review', 'needs_reattestation') AND valid_until < ?2",
        params![project_id, now],
    )?;
    if n > 0 {
        log(conn, project_id, "Authorization expired")?;
    }
    Ok(())
}

impl Store {
    pub fn list_grants(&self, project_id: &str) -> Result<Vec<AuthorizationGrant>> {
        let conn = self.conn();
        expire_due(&conn, project_id)?;
        let mut st = conn.prepare(&format!(
            "SELECT {COLS} FROM authorization_grants WHERE project_id = ?1 ORDER BY created_at DESC, id DESC"
        ))?;
        let rows = st
            .query_map([project_id], map)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(finish).collect()
    }

    /// Record a new draft. Drafts never permit anything.
    pub fn create_grant_draft(
        &self,
        project_id: &str,
        d: &NewAuthorizationDraft,
    ) -> Result<AuthorizationGrant> {
        let mut errs = Vec::new();
        validate_authorization(&mut errs, d, Utc::now().date_naive());
        if !errs.is_empty() {
            return Err(StoreError::Validation(errs));
        }
        let conn = self.conn();
        crate::projects::exists(&conn, project_id)?;
        let id = new_id();
        let now = now_rfc3339();
        let until = crate::projects::end_of_day_rfc3339(&d.valid_until)?;
        conn.execute(
            "INSERT INTO authorization_grants (id, project_id, state, basis, attestation, policy_version, valid_from, valid_until, created_at, updated_at)
             VALUES (?1, ?2, 'draft', ?3, ?4, NULL, ?5, ?6, ?5, ?5)",
            params![id, project_id, d.basis.as_str(), d.attestation.trim(), now, until],
        )?;
        log(
            &conn,
            project_id,
            "Authorization statement recorded (draft)",
        )?;
        get_in(&conn, &id)
    }

    /// Attest and activate a grant against the project's *current* active policy
    /// version. Any other active grant of the project is superseded (revoked).
    pub fn activate_grant(&self, grant_id: &str) -> Result<AuthorizationGrant> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let g = get_in(&tx, grant_id)?;
        expire_due(&tx, &g.project_id)?;
        let g = get_in(&tx, grant_id)?;
        match g.state {
            AuthorizationState::Draft
            | AuthorizationState::NeedsReattestation
            | AuthorizationState::NeedsReview => {}
            AuthorizationState::Active => {
                return Err(invalid("grant", "This authorization is already active."))
            }
            _ => {
                return Err(invalid(
                    "grant",
                    "Expired or revoked authorizations cannot be activated. Record a new one.",
                ))
            }
        }
        let version: Option<String> = tx
            .query_row(
                "SELECT version FROM policy_versions WHERE project_id = ?1 AND is_active = 1",
                [&g.project_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(version) = version else {
            return Err(invalid("grant", "Compile and activate a policy first: an authorization is attested against a specific policy version."));
        };
        let until = parse_rfc3339(&g.valid_until)
            .ok_or_else(|| StoreError::Corrupt("grant valid_until".into()))?;
        if until <= Utc::now() {
            return Err(invalid(
                "grant",
                "This authorization's window has already ended.",
            ));
        }
        let now = now_rfc3339();
        tx.execute(
            "UPDATE authorization_grants SET state = 'revoked', updated_at = ?2 WHERE project_id = ?1 AND state = 'active' AND id <> ?3",
            params![g.project_id, now, grant_id],
        )?;
        tx.execute(
            "UPDATE authorization_grants SET state = 'active', policy_version = ?2, updated_at = ?3 WHERE id = ?1",
            params![grant_id, version, now],
        )?;
        log(
            &tx,
            &g.project_id,
            &format!(
                "Authorization activated against policy {}",
                &version[..12.min(version.len())]
            ),
        )?;
        let out = get_in(&tx, grant_id)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn revoke_grant(&self, grant_id: &str) -> Result<AuthorizationGrant> {
        let conn = self.conn();
        let g = get_in(&conn, grant_id)?;
        if matches!(
            g.state,
            AuthorizationState::Revoked | AuthorizationState::Expired
        ) {
            return Err(invalid(
                "grant",
                "This authorization is no longer in effect.",
            ));
        }
        conn.execute(
            "UPDATE authorization_grants SET state = 'revoked', updated_at = ?2 WHERE id = ?1",
            params![grant_id, now_rfc3339()],
        )?;
        log(&conn, &g.project_id, "Authorization revoked")?;
        get_in(&conn, grant_id)
    }

    /// The grant that currently governs the project, if any (after expiring due
    /// grants). The gateway interprets its state; `None` means nothing recorded.
    pub fn governing_grant(&self, project_id: &str) -> Result<Option<AuthorizationGrant>> {
        let conn = self.conn();
        expire_due(&conn, project_id)?;
        let row = conn
            .query_row(
                &format!(
                    "SELECT {COLS} FROM authorization_grants WHERE project_id = ?1
                     ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'needs_reattestation' THEN 1 WHEN 'needs_review' THEN 2 ELSE 3 END,
                              created_at DESC LIMIT 1"
                ),
                [project_id],
                map,
            )
            .optional()?;
        row.map(finish).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::policy::CompiledPolicy;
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

    fn draft(days: i64) -> NewAuthorizationDraft {
        NewAuthorizationDraft {
            basis: AuthorizationBasis::BugBountyProgram,
            attestation: "Enrolled in the public program today".into(),
            valid_until: (Utc::now().date_naive() + chrono::Duration::days(days))
                .format("%Y-%m-%d")
                .to_string(),
        }
    }

    fn policy() -> CompiledPolicy {
        CompiledPolicy {
            schema: 1,
            include: vec![],
            exclude: vec![],
            prohibited: vec![],
            max_rps: None,
            required_headers: vec![],
            rule_ids: vec![],
        }
    }

    #[test]
    fn activation_requires_an_active_policy_and_records_its_version() {
        let (s, p) = setup();
        let g = s.create_grant_draft(&p, &draft(10)).unwrap();
        assert!(
            matches!(s.activate_grant(&g.id), Err(StoreError::Validation(_))),
            "no policy yet"
        );
        s.activate_policy(&p, "v1", &policy(), true).unwrap();
        let a = s.activate_grant(&g.id).unwrap();
        assert_eq!(a.state, AuthorizationState::Active);
        assert_eq!(a.policy_version.as_deref(), Some("v1"));
        assert_eq!(s.governing_grant(&p).unwrap().unwrap().id, g.id);
    }

    #[test]
    fn a_second_activation_supersedes_the_first() {
        let (s, p) = setup();
        s.activate_policy(&p, "v1", &policy(), true).unwrap();
        let a = s.create_grant_draft(&p, &draft(10)).unwrap();
        let b = s.create_grant_draft(&p, &draft(20)).unwrap();
        s.activate_grant(&a.id).unwrap();
        s.activate_grant(&b.id).unwrap();
        let all = s.list_grants(&p).unwrap();
        assert_eq!(
            all.iter()
                .filter(|g| g.state == AuthorizationState::Active)
                .count(),
            1
        );
        assert_eq!(
            all.iter().find(|g| g.id == a.id).unwrap().state,
            AuthorizationState::Revoked
        );
    }

    #[test]
    fn expiry_and_revocation() {
        let (s, p) = setup();
        s.activate_policy(&p, "v1", &policy(), true).unwrap();
        let g = s.create_grant_draft(&p, &draft(5)).unwrap();
        s.activate_grant(&g.id).unwrap();
        // Simulate the window ending.
        s.conn().execute("UPDATE authorization_grants SET valid_until = '2000-01-01T00:00:00.000Z' WHERE id = ?1", [&g.id]).unwrap();
        assert_eq!(
            s.governing_grant(&p).unwrap().unwrap().state,
            AuthorizationState::Expired
        );
        assert!(
            s.activate_grant(&g.id).is_err(),
            "expired grants cannot be re-activated"
        );

        let g2 = s.create_grant_draft(&p, &draft(5)).unwrap();
        s.activate_grant(&g2.id).unwrap();
        assert_eq!(
            s.revoke_grant(&g2.id).unwrap().state,
            AuthorizationState::Revoked
        );
        assert!(s.revoke_grant(&g2.id).is_err());
    }

    #[test]
    fn widening_policy_requires_reattestation_then_reactivation_works() {
        let (s, p) = setup();
        s.activate_policy(&p, "v1", &policy(), true).unwrap();
        let g = s.create_grant_draft(&p, &draft(5)).unwrap();
        s.activate_grant(&g.id).unwrap();
        s.activate_policy(&p, "v2", &policy(), true).unwrap();
        assert_eq!(
            s.governing_grant(&p).unwrap().unwrap().state,
            AuthorizationState::NeedsReattestation
        );
        let again = s.activate_grant(&g.id).unwrap();
        assert_eq!(again.policy_version.as_deref(), Some("v2"));
    }
}
