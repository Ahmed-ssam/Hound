//! Orchestration used by the desktop shell: ingest → extract → store →
//! detect conflicts; review; compile and activate; dry-run scope checks.

use hound_store::policy::{ConflictInput, NewSnapshot};
use hound_store::{Store, StoreError};
use hound_types::policy::{
    IngestReport, PolicyDiff, PolicyRule, PolicyVersionInfo, ReviewAction, ReviewState, RuleBody,
    ScopeCheck,
};
use hound_types::{HoundError, ValidationError};

use crate::compile::{compile, diff, version_of, CompileError};
use crate::conflicts::detect;
use crate::extract::{extract, EXTRACTOR_ID};
use crate::parse::{parse, sniff, ParseError};
use crate::target::{check, parse_target};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error("validation failed")]
    Validation(Vec<ValidationError>),
    #[error("this project has no active policy yet")]
    NoActivePolicy,
}

impl From<ServiceError> for HoundError {
    fn from(e: ServiceError) -> Self {
        match e {
            ServiceError::Store(s) => s.into(),
            ServiceError::Validation(v) => HoundError::Validation(v),
            ServiceError::Parse(p) => {
                HoundError::Validation(vec![ValidationError::new("content", p.to_string())])
            }
            ServiceError::Compile(c) => {
                HoundError::Validation(vec![ValidationError::new("policy", c.to_string())])
            }
            ServiceError::NoActivePolicy => HoundError::NotFound("active policy".into()),
        }
    }
}

pub type Result<T> = std::result::Result<T, ServiceError>;

fn invalid(field: &str, msg: impl Into<String>) -> ServiceError {
    ServiceError::Validation(vec![ValidationError::new(field, msg)])
}

/// Validate and canonicalize a rule body coming from a user edit or an AI proposal.
pub fn validate_body(body: &RuleBody) -> Result<RuleBody> {
    Ok(match body {
        RuleBody::ScopeInclude { target } | RuleBody::ScopeExclude { target } => {
            let t = parse_target(&target.to_string()).map_err(|e| invalid("target", e))?;
            if matches!(body, RuleBody::ScopeInclude { .. }) {
                RuleBody::ScopeInclude { target: t }
            } else {
                RuleBody::ScopeExclude { target: t }
            }
        }
        RuleBody::RateLimit {
            requests_per_second,
        } => {
            if !requests_per_second.is_finite()
                || *requests_per_second <= 0.0
                || *requests_per_second > 1000.0
            {
                return Err(invalid(
                    "requests_per_second",
                    "Must be greater than 0 and at most 1000.",
                ));
            }
            body.clone()
        }
        RuleBody::RequiredHeader { name, value } => {
            let ok_name = !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !ok_name {
                return Err(invalid(
                    "name",
                    "Header names may contain letters, digits and '-' only.",
                ));
            }
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(invalid(
                    "value",
                    "Header value must be 1–256 printable characters.",
                ));
            }
            body.clone()
        }
        RuleBody::Note { text } => {
            if text.trim().is_empty() || text.len() > 2000 {
                return Err(invalid("text", "Notes must be 1–2000 characters."));
            }
            body.clone()
        }
        RuleBody::ProhibitCategory { .. } => body.clone(),
    })
}

/// Recompute conflicts for a project and store them. Returns the count of open conflicts.
pub fn refresh_conflicts(store: &Store, project_id: &str) -> Result<u32> {
    let rules = store.list_policy_rules(project_id)?;
    let drafts: Vec<ConflictInput> = detect(&rules)
        .into_iter()
        .map(|d| ConflictInput {
            kind: d.kind.into(),
            severity: d.severity,
            rule_ids: d.rule_ids,
            description: d.description,
        })
        .collect();
    Ok(store.replace_conflicts(project_id, &drafts)?)
}

/// Ingest one document for a source: snapshot (deduplicated by content hash),
/// parse, extract with evidence, save, and refresh conflicts.
pub fn ingest(
    store: &Store,
    source_id: &str,
    bytes: &[u8],
    content_type: Option<&str>,
    file_name: Option<&str>,
    mut meta: serde_json::Value,
) -> Result<IngestReport> {
    let (project_id, _, _) = store.policy_source_project(source_id)?;
    let hash = hound_store::blobs::sha256_hex(bytes);
    if let Some(existing) = store.latest_snapshot_if_same(source_id, &hash)? {
        return Ok(IngestReport {
            source_id: source_id.into(),
            snapshot_id: existing,
            new_snapshot: false,
            rules_added: 0,
            rules_auto_accepted: 0,
            rules_unchanged: 0,
            conflicts: refresh_conflicts(store, &project_id)?,
            warnings: vec!["The document is unchanged since the last snapshot.".into()],
        });
    }
    let media = sniff(content_type, file_name, bytes);
    let doc = parse(bytes, media)?;
    if let Some(obj) = meta.as_object_mut() {
        obj.insert("text_chars".into(), doc.text.chars().count().into());
        obj.insert("sections".into(), doc.sections.len().into());
    }
    let (snapshot_id, _) = store.insert_snapshot(&NewSnapshot {
        source_id,
        raw: bytes,
        media_type: media.as_mime(),
        title: doc.title.as_deref(),
        text: &doc.text,
        meta,
    })?;
    let extraction = extract(&doc, &snapshot_id);
    // Restrictive rules found deterministically are safe to apply without review;
    // anything that widens scope always waits for a human (enforced in the store too).
    let saved = store.save_candidates(&project_id, &extraction.rules, |c| {
        c.extractor == EXTRACTOR_ID
            && matches!(
                c.body,
                RuleBody::ScopeExclude { .. }
                    | RuleBody::ProhibitCategory { .. }
                    | RuleBody::RateLimit { .. }
            )
    })?;
    let mut warnings = extraction.warnings;
    if extraction.rules.is_empty() {
        warnings
            .push("No rules were recognised in this document. You can add rules manually.".into());
    }
    Ok(IngestReport {
        source_id: source_id.into(),
        snapshot_id,
        new_snapshot: true,
        rules_added: saved.added,
        rules_auto_accepted: saved.auto_accepted,
        rules_unchanged: saved.unchanged,
        conflicts: refresh_conflicts(store, &project_id)?,
        warnings,
    })
}

pub fn review(store: &Store, rule_id: &str, action: &ReviewAction) -> Result<PolicyRule> {
    let rule = match action {
        ReviewAction::Accept => store.set_rule_review(rule_id, ReviewState::Accepted, None)?,
        ReviewAction::Reject => store.set_rule_review(rule_id, ReviewState::Rejected, None)?,
        ReviewAction::Reset => store.set_rule_review(rule_id, ReviewState::Proposed, None)?,
        ReviewAction::Edit { body } => {
            let body = validate_body(body)?;
            store.set_rule_review(rule_id, ReviewState::Edited, Some(&body))?
        }
    };
    refresh_conflicts(store, &rule.project_id)?;
    Ok(rule)
}

pub fn add_manual_rule(store: &Store, project_id: &str, body: &RuleBody) -> Result<PolicyRule> {
    let body = validate_body(body)?;
    let rule = store.add_manual_rule(project_id, &body)?;
    refresh_conflicts(store, project_id)?;
    Ok(rule)
}

pub fn compile_and_activate(
    store: &Store,
    project_id: &str,
) -> Result<(PolicyVersionInfo, PolicyDiff)> {
    let rules = store.list_policy_rules(project_id)?;
    let policy = compile(&rules)?;
    let version = version_of(&policy);
    let previous = store.active_policy(project_id)?;
    let d = diff(previous.as_ref().map(|(_, p)| p), &policy);
    let info = store.activate_policy(project_id, &version, &policy, d.widens)?;
    Ok((info, d))
}

pub fn scope_check(store: &Store, project_id: &str, input: &str) -> Result<ScopeCheck> {
    let (_, policy) = store
        .active_policy(project_id)?
        .ok_or(ServiceError::NoActivePolicy)?;
    Ok(check(&policy, input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::policy::SourceKind;
    use hound_types::project::NewProject;

    const DOC: &str = "# Acme VDP\n\n## In scope\n- app.acme.com\n- *.api.acme.com\n\n## Out of scope\n- blog.acme.com\n\n\
                       ## Rules\n- Do not perform denial of service attacks.\n- Max 5 requests per second.\n";

    fn setup() -> (Store, String, String) {
        let s = Store::open_in_memory().unwrap();
        let p = s
            .create_project(&NewProject {
                name: "Acme".into(),
                program_name: None,
                program_url: None,
                platform: None,
                notes: None,
                authorization: None,
            })
            .unwrap();
        let src = s
            .add_policy_source(&p.id, SourceKind::Paste, None, Some("scope"))
            .unwrap();
        (s, p.id, src)
    }

    #[test]
    fn end_to_end_ingest_review_compile_check() {
        let (s, p, src) = setup();
        let r = ingest(
            &s,
            &src,
            DOC.as_bytes(),
            None,
            Some("scope.md"),
            serde_json::json!({}),
        )
        .unwrap();
        assert!(r.new_snapshot);
        assert_eq!(r.rules_added, 5, "{r:?}");
        assert_eq!(
            r.rules_auto_accepted, 3,
            "exclusion, DoS prohibition and rate limit"
        );

        // Nothing is in scope until a human accepts the inclusions.
        assert!(matches!(
            compile_and_activate(&s, &p),
            Err(ServiceError::Compile(CompileError::NothingInScope))
        ));

        for rule in s
            .list_policy_rules(&p)
            .unwrap()
            .into_iter()
            .filter(|r| r.widens_scope)
        {
            review(&s, &rule.id, &ReviewAction::Accept).unwrap();
        }
        let (info, d) = compile_and_activate(&s, &p).unwrap();
        assert!(info.is_active && d.widens);
        assert_eq!(info.policy.max_rps, Some(5.0));

        assert!(matches!(
            scope_check(&s, &p, "https://v2.api.acme.com/x").unwrap(),
            ScopeCheck::InScope { .. }
        ));
        assert!(matches!(
            scope_check(&s, &p, "blog.acme.com").unwrap(),
            ScopeCheck::Excluded { .. }
        ));
        assert!(matches!(
            scope_check(&s, &p, "acme.com").unwrap(),
            ScopeCheck::NotListed
        ));

        // Same document again: no new snapshot, no duplicate rules.
        let again = ingest(
            &s,
            &src,
            DOC.as_bytes(),
            None,
            Some("scope.md"),
            serde_json::json!({}),
        )
        .unwrap();
        assert!(!again.new_snapshot);
        assert_eq!(s.list_policy_rules(&p).unwrap().len(), 5);
    }

    #[test]
    fn conflicting_edit_blocks_compilation_until_fixed() {
        let (s, p, src) = setup();
        ingest(
            &s,
            &src,
            DOC.as_bytes(),
            None,
            Some("scope.md"),
            serde_json::json!({}),
        )
        .unwrap();
        let rules = s.list_policy_rules(&p).unwrap();
        let app = rules
            .iter()
            .find(|r| r.body.dedup_key() == "include:app.acme.com")
            .unwrap();
        review(&s, &app.id, &ReviewAction::Accept).unwrap();
        let blog = rules
            .iter()
            .find(|r| r.body.dedup_key() == "exclude:blog.acme.com")
            .unwrap();
        let bad = RuleBody::ScopeExclude {
            target: parse_target("app.acme.com").unwrap(),
        };
        review(&s, &blog.id, &ReviewAction::Edit { body: bad }).unwrap();
        assert!(s
            .list_policy_conflicts(&p)
            .unwrap()
            .iter()
            .any(|c| c.kind == "include_exclude_same_target"));
        assert!(matches!(
            compile_and_activate(&s, &p),
            Err(ServiceError::Compile(CompileError::BlockingConflicts(1)))
        ));
        review(&s, &blog.id, &ReviewAction::Reject).unwrap();
        assert!(s.list_policy_conflicts(&p).unwrap().is_empty());
        compile_and_activate(&s, &p).unwrap();
    }

    #[test]
    fn validation_of_user_rules() {
        let (s, p, _) = setup();
        let bad_target = RuleBody::ScopeInclude {
            target: hound_types::policy::ScopeTarget {
                host: "a@b.com".into(),
                wildcard: false,
                port: None,
                path_prefix: None,
            },
        };
        assert!(matches!(
            add_manual_rule(&s, &p, &bad_target),
            Err(ServiceError::Validation(_))
        ));
        assert!(add_manual_rule(
            &s,
            &p,
            &RuleBody::RateLimit {
                requests_per_second: 0.0
            }
        )
        .is_err());
        assert!(add_manual_rule(
            &s,
            &p,
            &RuleBody::RequiredHeader {
                name: "X Bad".into(),
                value: "v".into()
            }
        )
        .is_err());
        let ok = add_manual_rule(
            &s,
            &p,
            &RuleBody::ScopeInclude {
                target: parse_target("Shop.Acme.com.").unwrap(),
            },
        )
        .unwrap();
        assert_eq!(ok.review_state, ReviewState::Accepted);
    }
}
