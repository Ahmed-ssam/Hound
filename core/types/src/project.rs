use chrono::{Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::ValidationError;

pub const NAME_MAX: usize = 120;
pub const TEXT_MAX: usize = 200;
pub const NOTES_MAX: usize = 10_000;
pub const URL_MAX: usize = 2048;
pub const ATTESTATION_MIN: usize = 10;
pub const GRANT_MAX_DAYS: i64 = 365;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ProjectStatus {
    Active,
    Archived,
}

impl ProjectStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

/// Authorization lifecycle (see docs/architecture/ENFORCEMENT.md §1).
/// Only `Active` will ever permit target traffic; activation arrives in Phase 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum AuthorizationState {
    /// No grant recorded at all.
    None,
    Draft,
    Active,
    NeedsReview,
    NeedsReattestation,
    Expired,
    Revoked,
}

impl AuthorizationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Draft => "draft",
            Self::Active => "active",
            Self::NeedsReview => "needs_review",
            Self::NeedsReattestation => "needs_reattestation",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "draft" => Self::Draft,
            "active" => Self::Active,
            "needs_review" => Self::NeedsReview,
            "needs_reattestation" => Self::NeedsReattestation,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum AuthorizationBasis {
    BugBountyProgram,
    WrittenContract,
    OwnAsset,
    Lab,
}

impl AuthorizationBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BugBountyProgram => "bug_bounty_program",
            Self::WrittenContract => "written_contract",
            Self::OwnAsset => "own_asset",
            Self::Lab => "lab",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "bug_bounty_program" => Self::BugBountyProgram,
            "written_contract" => Self::WrittenContract,
            "own_asset" => Self::OwnAsset,
            "lab" => Self::Lab,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AuthorizationSummary {
    pub grant_id: Option<String>,
    pub state: AuthorizationState,
    pub basis: Option<AuthorizationBasis>,
    pub valid_until: Option<String>,
}

impl AuthorizationSummary {
    pub fn none() -> Self {
        Self {
            grant_id: None,
            state: AuthorizationState::None,
            basis: None,
            valid_until: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub program_name: Option<String>,
    pub program_url: Option<String>,
    pub platform: Option<String>,
    pub notes: Option<String>,
    pub status: ProjectStatus,
    pub authorization: AuthorizationSummary,
    pub created_at: String,
    pub updated_at: String,
}

/// A recorded authorization statement and its lifecycle (ENFORCEMENT.md §1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct AuthorizationGrant {
    pub id: String,
    pub project_id: String,
    pub state: AuthorizationState,
    pub basis: AuthorizationBasis,
    pub attestation: String,
    /// Policy version the grant was activated against.
    pub policy_version: Option<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub created_at: String,
    pub updated_at: String,
}

/// The user's statement of authorization, recorded as a **draft** grant.
/// Drafts never permit any operation; attestation/activation is Phase 3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NewAuthorizationDraft {
    pub basis: AuthorizationBasis,
    pub attestation: String,
    /// Calendar date `YYYY-MM-DD` (inclusive, end of day UTC).
    pub valid_until: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NewProject {
    pub name: String,
    pub program_name: Option<String>,
    pub program_url: Option<String>,
    pub platform: Option<String>,
    pub notes: Option<String>,
    pub authorization: Option<NewAuthorizationDraft>,
}

/// Partial update. `None` = leave unchanged; `Some("")` = clear (optional fields only).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ProjectPatch {
    pub name: Option<String>,
    pub program_name: Option<String>,
    pub program_url: Option<String>,
    pub platform: Option<String>,
    pub notes: Option<String>,
}

/// Trim, and turn empty strings into `None`.
pub fn clean_opt(v: &Option<String>) -> Option<String> {
    v.as_ref()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn check_len(errs: &mut Vec<ValidationError>, field: &str, v: &Option<String>, max: usize) {
    if let Some(s) = clean_opt(v) {
        if s.chars().count() > max {
            errs.push(ValidationError::new(
                field,
                format!("Must be at most {max} characters."),
            ));
        }
        if s.chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
        {
            errs.push(ValidationError::new(field, "Contains control characters."));
        }
    }
}

fn check_name(errs: &mut Vec<ValidationError>, name: &str) {
    let n = name.trim();
    if n.is_empty() {
        errs.push(ValidationError::new("name", "Project name is required."));
    } else if n.chars().count() > NAME_MAX {
        errs.push(ValidationError::new(
            "name",
            format!("Must be at most {NAME_MAX} characters."),
        ));
    } else if n.chars().any(char::is_control) {
        errs.push(ValidationError::new("name", "Contains control characters."));
    }
}

/// Minimal URL check for Phase 1 (informational field; never used for traffic).
/// Phase 3 replaces this with the gateway's WHATWG canonicalizer.
pub fn check_program_url(errs: &mut Vec<ValidationError>, v: &Option<String>) {
    if let Some(u) = clean_opt(v) {
        let lower = u.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            errs.push(ValidationError::new(
                "program_url",
                "Must start with https:// or http://.",
            ));
        } else if u.len() > URL_MAX || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
            errs.push(ValidationError::new("program_url", "Not a valid URL."));
        }
    }
}

pub fn validate_authorization(
    errs: &mut Vec<ValidationError>,
    a: &NewAuthorizationDraft,
    today: NaiveDate,
) {
    if a.attestation.trim().chars().count() < ATTESTATION_MIN {
        errs.push(ValidationError::new(
            "authorization.attestation",
            "Describe the basis of your authorization (at least 10 characters).",
        ));
    }
    check_len(
        errs,
        "authorization.attestation",
        &Some(a.attestation.clone()),
        NOTES_MAX,
    );
    match NaiveDate::parse_from_str(a.valid_until.trim(), "%Y-%m-%d") {
        Err(_) => errs.push(ValidationError::new(
            "authorization.valid_until",
            "Use the format YYYY-MM-DD.",
        )),
        Ok(d) if d < today => errs.push(ValidationError::new(
            "authorization.valid_until",
            "End date is in the past.",
        )),
        Ok(d) if d > today + Duration::days(GRANT_MAX_DAYS) => errs.push(ValidationError::new(
            "authorization.valid_until",
            format!("Authorization windows are limited to {GRANT_MAX_DAYS} days."),
        )),
        Ok(_) => {}
    }
}

impl NewProject {
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        self.validate_at(Utc::now().date_naive())
    }

    pub fn validate_at(&self, today: NaiveDate) -> Result<(), Vec<ValidationError>> {
        let mut errs = Vec::new();
        check_name(&mut errs, &self.name);
        check_len(&mut errs, "program_name", &self.program_name, TEXT_MAX);
        check_len(&mut errs, "platform", &self.platform, TEXT_MAX);
        check_len(&mut errs, "notes", &self.notes, NOTES_MAX);
        check_program_url(&mut errs, &self.program_url);
        if let Some(a) = &self.authorization {
            validate_authorization(&mut errs, a, today);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

impl ProjectPatch {
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errs = Vec::new();
        if let Some(n) = &self.name {
            check_name(&mut errs, n);
        }
        check_len(&mut errs, "program_name", &self.program_name, TEXT_MAX);
        check_len(&mut errs, "platform", &self.platform, TEXT_MAX);
        check_len(&mut errs, "notes", &self.notes, NOTES_MAX);
        check_program_url(&mut errs, &self.program_url);
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 11, 25).unwrap()
    }

    fn base() -> NewProject {
        NewProject {
            name: "Example program".into(),
            program_name: None,
            program_url: Some("https://example.com/security".into()),
            platform: None,
            notes: None,
            authorization: None,
        }
    }

    fn fields(r: Result<(), Vec<ValidationError>>) -> Vec<String> {
        r.err()
            .unwrap_or_default()
            .into_iter()
            .map(|e| e.field)
            .collect()
    }

    #[test]
    fn valid_minimal_project() {
        assert!(base().validate_at(today()).is_ok());
    }

    #[test]
    fn name_required_and_bounded() {
        let mut p = base();
        p.name = "   ".into();
        assert_eq!(fields(p.validate_at(today())), ["name"]);
        p.name = "x".repeat(NAME_MAX + 1);
        assert_eq!(fields(p.validate_at(today())), ["name"]);
    }

    #[test]
    fn program_url_must_be_http() {
        for bad in [
            "javascript:alert(1)",
            "ftp://x",
            "https://a b.com",
            "example.com",
        ] {
            let mut p = base();
            p.program_url = Some(bad.into());
            assert_eq!(fields(p.validate_at(today())), ["program_url"], "{bad}");
        }
        let mut p = base();
        p.program_url = Some("   ".into());
        assert!(
            p.validate_at(today()).is_ok(),
            "blank optional URL is allowed"
        );
    }

    #[test]
    fn authorization_draft_rules() {
        let mut p = base();
        p.authorization = Some(NewAuthorizationDraft {
            basis: AuthorizationBasis::BugBountyProgram,
            attestation: "short".into(),
            valid_until: "2026-11-24".into(),
        });
        let f = fields(p.validate_at(today()));
        assert!(f.contains(&"authorization.attestation".to_string()));
        assert!(f.contains(&"authorization.valid_until".to_string()));

        p.authorization = Some(NewAuthorizationDraft {
            basis: AuthorizationBasis::Lab,
            attestation: "My own local lab environment".into(),
            valid_until: "2027-12-31".into(),
        });
        assert_eq!(
            fields(p.validate_at(today())),
            ["authorization.valid_until"],
            "over 365 days"
        );

        p.authorization.as_mut().unwrap().valid_until = "2026-12-25".into();
        assert!(p.validate_at(today()).is_ok());
    }

    #[test]
    fn enum_round_trips() {
        for s in [
            "draft",
            "active",
            "needs_review",
            "needs_reattestation",
            "expired",
            "revoked",
        ] {
            assert_eq!(AuthorizationState::parse(s).unwrap().as_str(), s);
        }
        for s in ["bug_bounty_program", "written_contract", "own_asset", "lab"] {
            assert_eq!(AuthorizationBasis::parse(s).unwrap().as_str(), s);
        }
        assert_eq!(
            AuthorizationState::parse("none"),
            None,
            "'none' is never stored"
        );
    }
}
