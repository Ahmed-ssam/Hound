//! Conflict detection over the project's non-rejected rules (spec §8.5).
//! Serious conflicts are never silently resolved: `Blocking` ones stop compilation.

use hound_types::policy::{ConflictSeverity, PolicyRule, RuleBody};

use crate::target::{covers, is_overly_broad};

#[derive(Debug, Clone, PartialEq)]
pub struct ConflictDraft {
    pub kind: &'static str,
    pub severity: ConflictSeverity,
    pub rule_ids: Vec<String>,
    pub description: String,
}

pub fn detect(rules: &[PolicyRule]) -> Vec<ConflictDraft> {
    let live: Vec<&PolicyRule> = rules
        .iter()
        .filter(|r| r.review_state != hound_types::policy::ReviewState::Rejected)
        .collect();
    let mut out = Vec::new();

    let includes: Vec<(&PolicyRule, _)> = live
        .iter()
        .filter_map(|r| match &r.body {
            RuleBody::ScopeInclude { target } => Some((*r, target)),
            _ => None,
        })
        .collect();
    let excludes: Vec<(&PolicyRule, _)> = live
        .iter()
        .filter_map(|r| match &r.body {
            RuleBody::ScopeExclude { target } => Some((*r, target)),
            _ => None,
        })
        .collect();

    for (ri, ti) in &includes {
        if is_overly_broad(ti) {
            out.push(ConflictDraft {
                kind: "overly_broad_include",
                severity: ConflictSeverity::Blocking,
                rule_ids: vec![ri.id.clone()],
                description: format!(
                    "`{ti}` would include hosts owned by unrelated parties. Reject it or narrow it to the program's own domain."
                ),
            });
        }
        for (re, te) in &excludes {
            if ti == te {
                out.push(ConflictDraft {
                    kind: "include_exclude_same_target",
                    severity: ConflictSeverity::Blocking,
                    rule_ids: vec![ri.id.clone(), re.id.clone()],
                    description: format!(
                        "`{ti}` is listed both in scope and out of scope. Decide which is correct."
                    ),
                });
            } else if !ti.wildcard && covers(te, ti) {
                out.push(ConflictDraft {
                    kind: "include_covered_by_exclude",
                    severity: ConflictSeverity::Warning,
                    rule_ids: vec![ri.id.clone(), re.id.clone()],
                    description: format!(
                        "`{ti}` is listed in scope but is covered by the exclusion `{te}`. HOUND will treat it as out of scope."
                    ),
                });
            }
        }
    }

    let rates: Vec<(&PolicyRule, f64)> = live
        .iter()
        .filter_map(|r| match r.body {
            RuleBody::RateLimit {
                requests_per_second,
            } => Some((*r, requests_per_second)),
            _ => None,
        })
        .collect();
    if rates.len() > 1 {
        let min = rates.iter().map(|(_, v)| *v).fold(f64::INFINITY, f64::min);
        out.push(ConflictDraft {
            kind: "rate_limits_differ",
            severity: ConflictSeverity::Warning,
            rule_ids: rates.iter().map(|(r, _)| r.id.clone()).collect(),
            description: format!(
                "The policy states {} different rate limits. HOUND will use the lowest ({min} requests/second).",
                rates.len()
            ),
        });
    }

    let headers: Vec<(&PolicyRule, &String, &String)> = live
        .iter()
        .filter_map(|r| match &r.body {
            RuleBody::RequiredHeader { name, value } => Some((*r, name, value)),
            _ => None,
        })
        .collect();
    for (i, (ra, na, va)) in headers.iter().enumerate() {
        for (rb, nb, vb) in headers.iter().skip(i + 1) {
            if na.eq_ignore_ascii_case(nb) && va != vb {
                out.push(ConflictDraft {
                    kind: "required_header_values_differ",
                    severity: ConflictSeverity::Warning,
                    rule_ids: vec![ra.id.clone(), rb.id.clone()],
                    description: format!(
                        "Header `{na}` is required with different values (`{va}` vs `{vb}`)."
                    ),
                });
            }
        }
    }

    for r in &mut out {
        r.rule_ids.sort();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::parse_target;
    use hound_types::policy::ReviewState;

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
    fn inc(id: &str, t: &str) -> PolicyRule {
        rule(
            id,
            RuleBody::ScopeInclude {
                target: parse_target(t).unwrap(),
            },
            ReviewState::Proposed,
        )
    }
    fn exc(id: &str, t: &str) -> PolicyRule {
        rule(
            id,
            RuleBody::ScopeExclude {
                target: parse_target(t).unwrap(),
            },
            ReviewState::Accepted,
        )
    }

    #[test]
    fn same_target_both_ways_blocks() {
        let c = detect(&[inc("a", "app.acme.com"), exc("b", "app.acme.com")]);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].severity, ConflictSeverity::Blocking);
        assert_eq!(c[0].rule_ids, ["a", "b"]);
    }

    #[test]
    fn include_under_excluded_wildcard_warns() {
        let c = detect(&[inc("a", "dev.acme.com"), exc("b", "*.acme.com")]);
        assert_eq!(c[0].kind, "include_covered_by_exclude");
        assert_eq!(c[0].severity, ConflictSeverity::Warning);
    }

    #[test]
    fn wildcard_include_with_carved_out_host_is_normal() {
        assert!(detect(&[inc("a", "*.acme.com"), exc("b", "blog.acme.com")]).is_empty());
    }

    #[test]
    fn rejected_rules_are_ignored() {
        let mut r = exc("b", "app.acme.com");
        r.review_state = ReviewState::Rejected;
        assert!(detect(&[inc("a", "app.acme.com"), r]).is_empty());
    }

    #[test]
    fn broad_wildcards_and_rates() {
        let c = detect(&[
            inc("a", "*.github.io"),
            rule(
                "r1",
                RuleBody::RateLimit {
                    requests_per_second: 5.0,
                },
                ReviewState::Accepted,
            ),
            rule(
                "r2",
                RuleBody::RateLimit {
                    requests_per_second: 1.0,
                },
                ReviewState::Accepted,
            ),
        ]);
        let kinds: Vec<_> = c.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, ["overly_broad_include", "rate_limits_differ"]);
        assert!(c[1].description.contains("lowest (1"));
    }
}
