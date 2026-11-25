//! Policy compiler: reviewed rules → immutable, hashed `CompiledPolicy`.
//! Pure and deterministic; this is the only path from rules to enforcement.

use std::collections::BTreeSet;

use hound_types::policy::{
    CompiledPolicy, ConflictSeverity, PolicyDiff, PolicyRule, RequiredHeader, ReviewState,
    RuleBody, ScopeTarget,
};
use sha2::{Digest, Sha256};

use crate::conflicts::detect;
use crate::target::is_overly_broad;

pub const SCHEMA: u32 = 1;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CompileError {
    #[error("nothing is in scope: accept at least one in-scope target")]
    NothingInScope,
    #[error("{0} blocking conflict(s) must be resolved first")]
    BlockingConflicts(usize),
    #[error("rule {0} widens scope but has not been reviewed")]
    UnreviewedWidening(String),
    #[error("rule {0} would include hosts owned by unrelated parties")]
    OverlyBroad(String),
}

/// Compile the effective (accepted or edited) rules. Proposed and rejected
/// rules are ignored; a widening rule only counts once a human reviewed it.
pub fn compile(rules: &[PolicyRule]) -> Result<CompiledPolicy, CompileError> {
    let effective: Vec<PolicyRule> = rules
        .iter()
        .filter(|r| r.review_state.is_effective())
        .cloned()
        .collect();

    let blocking = detect(&effective)
        .into_iter()
        .filter(|c| c.severity == ConflictSeverity::Blocking)
        .count();
    if blocking > 0 {
        return Err(CompileError::BlockingConflicts(blocking));
    }

    let mut include = BTreeSet::<ScopeTarget>::new();
    let mut exclude = BTreeSet::<ScopeTarget>::new();
    let mut prohibited = BTreeSet::new();
    let mut headers = BTreeSet::new();
    let mut max_rps: Option<f64> = None;
    let mut rule_ids = BTreeSet::new();

    for r in &effective {
        match &r.body {
            RuleBody::ScopeInclude { target } => {
                // Defence in depth: the review step is mandatory for widening rules.
                if r.review_state == ReviewState::Proposed {
                    return Err(CompileError::UnreviewedWidening(r.id.clone()));
                }
                if is_overly_broad(target) {
                    return Err(CompileError::OverlyBroad(r.id.clone()));
                }
                include.insert(target.clone());
            }
            RuleBody::ScopeExclude { target } => {
                exclude.insert(target.clone());
            }
            RuleBody::ProhibitCategory { category } => {
                prohibited.insert(*category);
            }
            RuleBody::RateLimit {
                requests_per_second,
            } => {
                max_rps =
                    Some(max_rps.map_or(*requests_per_second, |m| m.min(*requests_per_second)));
            }
            RuleBody::RequiredHeader { name, value } => {
                headers.insert(RequiredHeader {
                    name: name.clone(),
                    value: value.clone(),
                });
            }
            RuleBody::Note { .. } => {}
        }
        rule_ids.insert(r.id.clone());
    }
    if include.is_empty() {
        return Err(CompileError::NothingInScope);
    }
    Ok(CompiledPolicy {
        schema: SCHEMA,
        include: include.into_iter().collect(),
        exclude: exclude.into_iter().collect(),
        prohibited: prohibited.into_iter().collect(),
        max_rps,
        required_headers: headers.into_iter().collect(),
        rule_ids: rule_ids.into_iter().collect(),
    })
}

/// Content hash of the canonical JSON (fields in declaration order, sets sorted).
pub fn version_of(p: &CompiledPolicy) -> String {
    let bytes = serde_json::to_vec(p).expect("compiled policy serializes");
    Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn diff(old: Option<&CompiledPolicy>, new: &CompiledPolicy) -> PolicyDiff {
    let empty = CompiledPolicy {
        schema: SCHEMA,
        include: vec![],
        exclude: vec![],
        prohibited: vec![],
        max_rps: None,
        required_headers: vec![],
        rule_ids: vec![],
    };
    let old = old.unwrap_or(&empty);
    let minus = |a: &[ScopeTarget], b: &[ScopeTarget]| {
        a.iter()
            .filter(|x| !b.contains(x))
            .cloned()
            .collect::<Vec<_>>()
    };
    let include_added = minus(&new.include, &old.include);
    let exclude_removed = minus(&old.exclude, &new.exclude);
    let prohibited_removed = old.prohibited.iter().any(|c| !new.prohibited.contains(c));
    let rate_loosened = match (old.max_rps, new.max_rps) {
        (Some(_), None) => true,
        (Some(o), Some(n)) => n > o,
        _ => false,
    };
    PolicyDiff {
        widens: !include_added.is_empty()
            || !exclude_removed.is_empty()
            || prohibited_removed
            || rate_loosened,
        include_removed: minus(&old.include, &new.include),
        exclude_added: minus(&new.exclude, &old.exclude),
        prohibited_changed: old.prohibited != new.prohibited,
        rate_changed: old.max_rps != new.max_rps,
        headers_changed: old.required_headers != new.required_headers,
        include_added,
        exclude_removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::parse_target;
    use hound_types::policy::TestCategory;

    fn rule(id: &str, body: RuleBody, state: ReviewState) -> PolicyRule {
        PolicyRule {
            id: id.into(),
            project_id: "p".into(),
            widens_scope: body.widens_scope(),
            body,
            extractor: "t".into(),
            confidence: 1.0,
            review_state: state,
            evidence: vec![],
            created_at: "n".into(),
            reviewed_at: None,
        }
    }
    fn inc(id: &str, t: &str, s: ReviewState) -> PolicyRule {
        rule(
            id,
            RuleBody::ScopeInclude {
                target: parse_target(t).unwrap(),
            },
            s,
        )
    }

    #[test]
    fn proposed_includes_never_reach_the_policy() {
        let r = vec![inc("a", "app.acme.com", ReviewState::Proposed)];
        assert_eq!(compile(&r), Err(CompileError::NothingInScope));
    }

    #[test]
    fn compiles_and_is_order_independent() {
        let rules = vec![
            inc("a", "b.acme.com", ReviewState::Accepted),
            inc("b", "a.acme.com", ReviewState::Edited),
            rule(
                "c",
                RuleBody::ScopeExclude {
                    target: parse_target("blog.acme.com").unwrap(),
                },
                ReviewState::Accepted,
            ),
            rule(
                "d",
                RuleBody::RateLimit {
                    requests_per_second: 5.0,
                },
                ReviewState::Accepted,
            ),
            rule(
                "e",
                RuleBody::RateLimit {
                    requests_per_second: 2.0,
                },
                ReviewState::Accepted,
            ),
            rule(
                "f",
                RuleBody::ProhibitCategory {
                    category: TestCategory::DenialOfService,
                },
                ReviewState::Accepted,
            ),
            inc("g", "z.acme.com", ReviewState::Rejected),
        ];
        let p = compile(&rules).unwrap();
        assert_eq!(
            p.include.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["a.acme.com", "b.acme.com"]
        );
        assert_eq!(p.max_rps, Some(2.0), "lowest rate wins");
        assert!(!p.rule_ids.contains(&"g".to_string()));

        let mut reversed = rules.clone();
        reversed.reverse();
        assert_eq!(
            version_of(&compile(&reversed).unwrap()),
            version_of(&p),
            "deterministic version hash"
        );
    }

    #[test]
    fn blocking_conflicts_stop_compilation() {
        let rules = vec![
            inc("a", "app.acme.com", ReviewState::Accepted),
            rule(
                "b",
                RuleBody::ScopeExclude {
                    target: parse_target("app.acme.com").unwrap(),
                },
                ReviewState::Accepted,
            ),
        ];
        assert_eq!(compile(&rules), Err(CompileError::BlockingConflicts(1)));
    }

    #[test]
    fn diff_detects_widening() {
        let a = compile(&[inc("a", "app.acme.com", ReviewState::Accepted)]).unwrap();
        let b = compile(&[
            inc("a", "app.acme.com", ReviewState::Accepted),
            inc("b", "api.acme.com", ReviewState::Accepted),
        ])
        .unwrap();
        assert!(diff(Some(&a), &b).widens);
        assert!(!diff(Some(&b), &a).widens, "removing a target narrows");
        assert!(diff(None, &a).widens, "first policy widens from nothing");
    }
}
