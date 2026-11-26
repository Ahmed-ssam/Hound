//! Multi-step contextual analysis (Phase 8): deterministic chains that
//! combine findings on the same host into a more serious scenario.
//!
//! A chain finding is verified only when every finding it combines is
//! verified (by a rule or by a person) — rule `R-CHAIN-1@1`. If a member is
//! dismissed, the chain goes back to review. Chains never send requests.

use std::collections::BTreeMap;

use hound_types::findings::{Finding, FindingSeverity, FindingState};

pub const CHAIN_RULE: &str = "R-CHAIN-1@1";

/// One recognised chain on one host.
#[derive(Debug, Clone, PartialEq)]
pub struct Chain {
    pub kind: &'static str,
    pub host: String,
    pub title: &'static str,
    pub severity: FindingSeverity,
    pub impact: &'static str,
    pub remediation: &'static str,
    /// Findings the chain is built from (ids), in a stable order.
    pub members: Vec<String>,
    pub member_titles: Vec<String>,
    /// The state the members justify.
    pub supported: FindingState,
}

pub fn host_of(target: &str) -> String {
    let rest = target.split_once("://").map_or(target, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn alive(f: &Finding) -> bool {
    !matches!(f.state, FindingState::FalsePositive | FindingState::Closed)
}

/// What a set of members supports: verified only if all are verified (or
/// informational facts); strong evidence if none is weaker than that.
fn supported(members: &[&Finding]) -> FindingState {
    let strength = |f: &&Finding| match f.state {
        FindingState::Verified | FindingState::Informational => 2,
        FindingState::StrongEvidence => 1,
        _ => 0,
    };
    match members.iter().map(strength).min().unwrap_or(0) {
        2 => FindingState::Verified,
        1 => FindingState::StrongEvidence,
        _ => FindingState::Suspected,
    }
}

/// Recognise chains among a project's findings (chain findings themselves
/// are ignored as inputs).
pub fn chains(findings: &[Finding]) -> Vec<Chain> {
    let mut by_host: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings
        .iter()
        .filter(|f| alive(f) && !f.kind.starts_with("context."))
    {
        by_host.entry(host_of(&f.target)).or_default().push(f);
    }
    let mut out = Vec::new();
    for (host, fs) in by_host {
        let of = |kind: &str| -> Vec<&Finding> {
            let mut v: Vec<&Finding> = fs.iter().copied().filter(|f| f.kind == kind).collect();
            v.sort_by(|a, b| a.target.cmp(&b.target).then(a.title.cmp(&b.title)));
            v
        };
        let mut push = |kind, title, severity, impact, remediation, members: Vec<&Finding>| {
            out.push(Chain {
                kind,
                host: host.clone(),
                title,
                severity,
                impact,
                remediation,
                supported: supported(&members),
                members: members.iter().map(|f| f.id.clone()).collect(),
                member_titles: members
                    .iter()
                    .map(|f| format!("{} ({})", f.title, f.target))
                    .collect(),
            })
        };
        let reflections = of("input.reflected_unencoded");
        let no_httponly: Vec<&Finding> = of("cookie.flags_missing")
            .into_iter()
            .filter(|f| f.title.contains("HttpOnly"))
            .collect();
        if let (Some(c), Some(r)) = (no_httponly.first(), reflections.first()) {
            push(
                "context.session_theft_via_reflection",
                "Session cookie can be stolen through reflected input",
                FindingSeverity::High,
                "If the reflection executes script, it can read a cookie without HttpOnly and send it to an attacker, taking over the session.",
                "Fix the output encoding and set HttpOnly (and SameSite) on session cookies; either alone breaks this chain.",
                vec![*c, *r],
            );
        }
        let plain = of("transport.plain_http");
        if let (Some(c), Some(p)) = (of("cookie.flags_missing").first(), plain.first()) {
            push(
                "context.cookies_over_plain_http",
                "Cookies are sent over plain HTTP",
                FindingSeverity::Medium,
                "Anyone on the network path (public Wi-Fi, a compromised router) can read the cookies and reuse the session.",
                "Serve the site over HTTPS only, redirect HTTP, send HSTS, and mark cookies Secure.",
                vec![*c, *p],
            );
        }
        let distinct: Vec<&Finding> = {
            let mut seen = std::collections::BTreeSet::new();
            reflections
                .iter()
                .copied()
                .filter(|f| seen.insert(f.target.clone()))
                .collect()
        };
        if distinct.len() >= 2 {
            push(
                "context.systemic_reflection",
                "Output encoding is missing in several places",
                FindingSeverity::Medium,
                "Unencoded reflection on more than one endpoint points to a missing encoding layer, so other inputs are likely affected too.",
                "Use a templating layer that encodes by default instead of fixing endpoints one by one.",
                distinct,
            );
        }
        let auth: Vec<&Finding> = fs
            .iter()
            .copied()
            .filter(|f| f.kind.starts_with("auth."))
            .collect();
        if let (Some(r), Some(a)) = (
            of("redirect.open").first(),
            auth.iter().min_by(|a, b| a.target.cmp(&b.target)),
        ) {
            push(
                "context.redirect_with_login",
                "Open redirect on a site with a login form",
                FindingSeverity::High,
                "A link on the real domain can send users who just logged in (or are about to) to a look-alike login page, a classic credential-phishing chain.",
                "Restrict redirect targets to an allow-list; this also removes the phishing path.",
                vec![*r, *a],
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, kind: &str, title: &str, target: &str, state: FindingState) -> Finding {
        Finding {
            id: id.into(),
            project_id: "p".into(),
            kind: kind.into(),
            title: title.into(),
            target: target.into(),
            state,
            severity: FindingSeverity::Low,
            confidence: 0.5,
            description: String::new(),
            impact: String::new(),
            remediation: String::new(),
            limitations: None,
            ai_draft: None,
            created_at: "n".into(),
            updated_at: "n".into(),
        }
    }

    #[test]
    fn recognises_chains_per_host_with_supported_state() {
        use FindingState::*;
        let fs = vec![
            f(
                "c",
                "cookie.flags_missing",
                "Cookie sid lacks HttpOnly, SameSite",
                "a.test:80",
                Verified,
            ),
            f(
                "r1",
                "input.reflected_unencoded",
                "q reflected",
                "http://a.test:80/search?q",
                StrongEvidence,
            ),
            f(
                "r2",
                "input.reflected_unencoded",
                "nick reflected",
                "http://a.test:80/profile?nick",
                StrongEvidence,
            ),
            f(
                "t",
                "transport.plain_http",
                "Plain HTTP",
                "a.test:80",
                Verified,
            ),
            f(
                "o",
                "redirect.open",
                "Open redirect",
                "http://a.test:80/go?next",
                Verified,
            ),
            f(
                "l",
                "auth.credentials_plain_http",
                "Login over HTTP",
                "http://a.test:80/login",
                Verified,
            ),
            // Other host: no chain with a.test findings.
            f(
                "x",
                "input.reflected_unencoded",
                "other",
                "http://b.test/s?q",
                Verified,
            ),
        ];
        let c = chains(&fs);
        let kinds: Vec<&str> = c.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "context.session_theft_via_reflection",
                "context.cookies_over_plain_http",
                "context.systemic_reflection",
                "context.redirect_with_login"
            ]
        );
        let get = |k: &str| c.iter().find(|x| x.kind == k).unwrap();
        assert_eq!(
            get("context.session_theft_via_reflection").supported,
            StrongEvidence,
            "a member is only strong evidence"
        );
        assert_eq!(get("context.cookies_over_plain_http").supported, Verified);
        assert_eq!(get("context.redirect_with_login").supported, Verified);
        assert_eq!(get("context.systemic_reflection").members.len(), 2);
        assert!(c.iter().all(|x| x.host == "a.test:80"));
    }

    #[test]
    fn dismissed_members_break_the_chain() {
        use FindingState::*;
        let fs = vec![
            f(
                "o",
                "redirect.open",
                "Open redirect",
                "http://a.test/go?next",
                FalsePositive,
            ),
            f(
                "l",
                "auth.no_csrf_token",
                "No CSRF",
                "http://a.test/login",
                Suspected,
            ),
        ];
        assert!(chains(&fs).is_empty());
    }
}
