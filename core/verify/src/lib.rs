//! Findings from observations, and deterministic verification (Phase 7).
//!
//! * [`sync`] correlates observations into findings (one per kind + target),
//!   links their evidence, and runs the verification rules.
//! * Rules are pure functions over the **stored, scrubbed exchange** — no new
//!   request is sent to verify anything. Each rule has a versioned id that is
//!   written into the verification record.
//! * Rules only ever move a finding to `strong_evidence` or `verified`, and
//!   never touch a finding a person has settled (verified, false positive,
//!   closed). AI is not involved at all; the schema would refuse an AI-only
//!   verification anyway.
#![forbid(unsafe_code)]

pub mod context;

use hound_store::findings::{FindingDraft, Transition};
use hound_store::{Store, StoreError};
use hound_types::findings::{FindingAction, FindingSeverity, FindingState, MethodKind, SyncReport};
use hound_types::hunt::{Observation, Severity};
use url::Url;

/// Host of the inert redirect canary (see hound-workers).
pub const CANARY_HOST: &str = "hound-canary.invalid";
/// Inert Origin sent by API review.
pub const ORIGIN_PROBE: &str = "https://hound-origin.invalid";

/// A parsed, stored exchange.
#[derive(Debug, Clone, PartialEq)]
pub struct Exchange {
    pub url: Option<Url>,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Exchange {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn is_html(&self) -> bool {
        self.header("content-type")
            .is_some_and(|c| c.to_ascii_lowercase().contains("text/html"))
    }
}

/// Parse the text written by `hound_workers::exchange_text`.
pub fn parse_exchange(text: &str) -> Exchange {
    let mut parts = text.splitn(3, "\n\n");
    let request = parts.next().unwrap_or("");
    let head = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("").to_owned();
    let url = request
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|u| Url::parse(u).ok());
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    Exchange {
        url,
        status,
        headers,
        body,
    }
}

/// What a rule concluded from one exchange.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub to: FindingState,
    pub confidence: f32,
    pub limitations: &'static str,
}

/// A deterministic rule. `id` is versioned (e.g. `R-REDIRECT-1@1`).
pub struct Rule {
    pub id: &'static str,
    pub kinds: &'static [&'static str],
    /// Called with the finding kind (rules covering several kinds use it).
    pub check: fn(&str, &Exchange) -> Option<Outcome>,
}

fn verified(confidence: f32, limitations: &'static str) -> Option<Outcome> {
    Some(Outcome {
        to: FindingState::Verified,
        confidence,
        limitations,
    })
}

fn r_redirect(_: &str, x: &Exchange) -> Option<Outcome> {
    let url = x.url.as_ref()?;
    let canary_sent = url
        .query_pairs()
        .any(|(_, v)| Url::parse(&v).is_ok_and(|u| u.host_str() == Some(CANARY_HOST)));
    let loc = x.header("location")?;
    let target = url.join(loc).ok()?;
    (canary_sent && (300..400).contains(&x.status) && target.host_str() == Some(CANARY_HOST))
        .then_some(())?;
    verified(
        0.95,
        "Confirms that the server redirects to an external URL chosen in a parameter. The redirect was not followed; impact (phishing, token leakage through OAuth flows) depends on where this endpoint is used.",
    )
}

fn r_cors(_: &str, x: &Exchange) -> Option<Outcome> {
    (x.header("access-control-allow-origin")?.trim() == ORIGIN_PROBE).then_some(())?;
    verified(
        0.95,
        "Confirms that an arbitrary Origin is reflected. Whether private data is exposed depends on the endpoint and on the visitor's session.",
    )
}

fn marker(x: &Exchange) -> Option<String> {
    let url = x.url.as_ref()?;
    url.query_pairs().find_map(|(_, v)| {
        let v = v.into_owned();
        (v.starts_with("hnd") && v.len() >= 13 && v[3..13].bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| v[..13].to_owned())
    })
}

fn r_reflect(_: &str, x: &Exchange) -> Option<Outcome> {
    let m = marker(x)?;
    (x.is_html() && x.body.contains(&format!("{m}'\"<>"))).then_some(())?;
    Some(Outcome {
        to: FindingState::StrongEvidence,
        confidence: 0.8,
        limitations: "HTML metacharacters were reflected without encoding. Script execution was not confirmed (HOUND does not run a browser); verify manually before reporting.",
    })
}

fn missing_header(x: &Exchange, names: &[&str]) -> bool {
    names.iter().all(|n| x.header(n).is_none())
}

const HEADER_LIMITS: &str = "Header absence was observed on the response that was analysed; other pages of the site may differ.";

/// Header, cookie and transport facts, checked on the stored response.
fn r_headers(kind: &str, x: &Exchange) -> Option<Outcome> {
    let ok = match kind {
        "header.csp_missing" => x.is_html() && missing_header(x, &["content-security-policy"]),
        "header.hsts_missing" => {
            x.url.as_ref().is_some_and(|u| u.scheme() == "https")
                && missing_header(x, &["strict-transport-security"])
        }
        "header.framing_allowed" => {
            x.is_html()
                && missing_header(x, &["x-frame-options"])
                && !x
                    .header("content-security-policy")
                    .is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
        }
        "transport.plain_http" => x.url.as_ref().is_some_and(|u| u.scheme() == "http"),
        "cookie.flags_missing" => x.headers.iter().any(|(k, v)| {
            let v = v.to_ascii_lowercase();
            let has = |a: &str| v.split(';').any(|p| p.trim().starts_with(a));
            k.eq_ignore_ascii_case("set-cookie") && (!has("httponly") || !has("samesite"))
        }),
        _ => return None,
    };
    ok.then_some(())?;
    verified(0.9, HEADER_LIMITS)
}

fn r_auth_plain(_: &str, x: &Exchange) -> Option<Outcome> {
    let url = x.url.as_ref()?;
    let lower = x.body.to_ascii_lowercase();
    (url.scheme() == "http"
        && (lower.contains("type=\"password\"")
            || lower.contains("type=password")
            || lower.contains("type='password'")))
    .then_some(())?;
    verified(
        0.9,
        "The login page and its form were served over plain HTTP. Whether the site also offers HTTPS (and redirects to it) was not checked.",
    )
}

/// The rule catalog. Rule ids carry a version so reports can say exactly
/// which logic confirmed a finding.
pub const RULES: &[Rule] = &[
    Rule {
        id: "R-REDIRECT-1@1",
        kinds: &["redirect.open"],
        check: r_redirect,
    },
    Rule {
        id: "R-CORS-1@1",
        kinds: &["cors.origin_reflected"],
        check: r_cors,
    },
    Rule {
        id: "R-REFLECT-1@1",
        kinds: &["input.reflected_unencoded"],
        check: r_reflect,
    },
    Rule {
        id: "R-AUTH-1@1",
        kinds: &["auth.credentials_plain_http"],
        check: r_auth_plain,
    },
    Rule {
        id: "R-HEADER-1@1",
        kinds: &[
            "header.csp_missing",
            "header.hsts_missing",
            "header.framing_allowed",
            "transport.plain_http",
            "cookie.flags_missing",
        ],
        check: r_headers,
    },
];

/// Evaluate the rule for `kind` against one exchange.
pub fn evaluate(kind: &str, x: &Exchange) -> Option<(&'static str, Outcome)> {
    let rule = RULES.iter().find(|r| r.kinds.contains(&kind))?;
    (rule.check)(kind, x).map(|o| (rule.id, o))
}

/// Report text for each kind of finding. Deterministic, written by hand.
pub struct Template {
    pub impact: &'static str,
    pub remediation: &'static str,
}

pub fn template(kind: &str) -> Template {
    let t = |impact, remediation| Template {
        impact,
        remediation,
    };
    match kind {
        "redirect.open" => t(
            "Attackers can send links on the trusted domain that land on a site they control (phishing), and may steal tokens in OAuth or SSO flows that use this endpoint.",
            "Only redirect to relative paths or to an allow-list of known destinations; reject absolute URLs to other hosts.",
        ),
        "redirect.client_side" | "redirect.reflected_url" => t(
            "A parameter controls a URL used by the page; if the browser navigates to it, this behaves like an open redirect.",
            "Validate navigation targets against an allow-list; never navigate to a URL taken from the query string as-is.",
        ),
        "input.reflected_unencoded" => t(
            "Reflected cross-site scripting would let an attacker run script in a victim's session through a crafted link.",
            "Encode output for its HTML context (text, attribute, script) and add a restrictive Content-Security-Policy.",
        ),
        "input.reflected_encoded" => t("The value is echoed back but encoded; no injection was observed.", "No action needed for this response."),
        "cors.origin_reflected" => t(
            "Any website can read this API's responses in a visitor's browser; with credentials allowed, that includes the visitor's private data.",
            "Return Access-Control-Allow-Origin only for an allow-list of trusted origins and never combine reflection with Allow-Credentials.",
        ),
        "cors.wildcard" => t("Any website can read responses (without cookies).", "Make sure only public data is served with a wildcard origin."),
        "api.verbose_error" => t("Internal errors reveal code paths, libraries or queries that help attackers.", "Return generic error messages and log details server-side."),
        "api.unauthenticated_access" => t("Data is served without authentication; this may or may not be intended.", "Confirm the data is meant to be public; otherwise require authentication."),
        "auth.credentials_plain_http" => t(
            "Passwords can be read or changed by anyone on the network path.",
            "Serve the login page and its form target only over HTTPS and redirect HTTP to HTTPS (with HSTS).",
        ),
        "auth.password_in_url" => t("Passwords end up in logs, browser history and Referer headers.", "Submit credentials with POST."),
        "auth.no_csrf_token" => t("An attacker may log a victim into the attacker's account (login CSRF).", "Add an anti-CSRF token or rely on SameSite=Lax/Strict session cookies."),
        "auth.login_page_cacheable" => t("Shared caches may keep the login page.", "Send Cache-Control: no-store on authentication pages."),
        "header.csp_missing" => t("Any injected script runs with the page's full privileges.", "Add a Content-Security-Policy that restricts script sources."),
        "header.hsts_missing" => t("First visits can be downgraded to plain HTTP.", "Send Strict-Transport-Security with a long max-age."),
        "header.framing_allowed" => t("The page can be framed by other sites (clickjacking).", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
        "header.nosniff_missing" => t("Browsers may guess content types.", "Send X-Content-Type-Options: nosniff."),
        "header.referrer_policy_missing" => t("Full URLs may leak through the Referer header.", "Send Referrer-Policy: strict-origin-when-cross-origin or stricter."),
        "header.version_disclosure" => t("Exact versions help attackers pick known exploits.", "Remove version numbers from Server and X-Powered-By headers."),
        "transport.plain_http" => t("Traffic can be read or changed in transit.", "Serve the site over HTTPS only and redirect HTTP to HTTPS."),
        "cookie.flags_missing" => t("Cookies are easier to steal or misuse cross-site.", "Set Secure, HttpOnly and SameSite on session cookies."),
        "meta.security_txt" | "meta.security_txt_missing" => t("Affects how researchers report issues.", "Publish /.well-known/security.txt (RFC 9116)."),
        _ => t("See the description.", "Review the behaviour described above."),
    }
}

fn severity(s: Severity) -> FindingSeverity {
    match s {
        Severity::Info => FindingSeverity::None,
        Severity::Low => FindingSeverity::Low,
        Severity::Medium => FindingSeverity::Medium,
        Severity::High => FindingSeverity::High,
    }
}

fn draft(o: &Observation) -> FindingDraft {
    let t = template(&o.kind);
    FindingDraft {
        kind: o.kind.clone(),
        title: o.title.clone(),
        target: o.target.clone(),
        initial_state: if o.severity == Severity::Info {
            FindingState::Informational
        } else {
            FindingState::Suspected
        },
        severity: severity(o.severity),
        confidence: 0.5,
        description: o.detail.clone(),
        impact: t.impact.to_owned(),
        remediation: t.remediation.to_owned(),
        dedup_key: format!("{}|{}|{}", o.kind, o.target, o.title),
    }
}

/// Correlate observations into findings, link evidence, and run the rules.
pub fn sync(store: &Store, project_id: &str) -> Result<SyncReport, StoreError> {
    let mut report = SyncReport::default();
    for o in store.list_observations(project_id)? {
        let (fid, created) = store.upsert_finding(project_id, &draft(&o))?;
        if created {
            report.findings_created += 1;
        }
        for e in store.observation_evidence(&o.id)? {
            if store.link_evidence(&fid, &e.id, "supports")? {
                report.evidence_linked += 1;
            }
        }
    }
    for f in store.list_findings(project_id)? {
        if f.state.is_settled() || f.state == FindingState::Informational {
            report.unchanged += 1;
            continue;
        }
        let mut best: Option<(&'static str, Outcome, String)> = None;
        for e in store.finding_evidence(&f.id)? {
            let x = parse_exchange(&store.evidence_text(&e)?);
            if let Some((rule, out)) = evaluate(&f.kind, &x) {
                let better = best
                    .as_ref()
                    .is_none_or(|(_, b, _)| rank(out.to) > rank(b.to));
                if better {
                    best = Some((rule, out, e.decision_id.clone()));
                }
            }
        }
        match best {
            Some((rule, out, decision))
                if out.to != f.state
                    && f.state.can_move_to(out.to)
                    && rank(out.to) > rank(f.state) =>
            {
                let note =
                    format!("Confirmed on stored evidence allowed by gateway decision {decision}.");
                store.transition_finding(
                    &f.id,
                    &Transition {
                        to: out.to,
                        method: rule,
                        method_kind: MethodKind::Deterministic,
                        confidence: out.confidence,
                        note: Some(&note),
                        limitations: Some(out.limitations),
                    },
                )?;
                match out.to {
                    FindingState::Verified => report.verified += 1,
                    _ => report.strong_evidence += 1,
                }
            }
            _ => report.unchanged += 1,
        }
    }
    sync_chains(store, project_id, &mut report)?;
    Ok(report)
}

fn rank(s: FindingState) -> u8 {
    match s {
        FindingState::Verified => 3,
        FindingState::StrongEvidence => 2,
        FindingState::Suspected | FindingState::NeedsReview => 1,
        _ => 0,
    }
}

/// Apply a person's decision. Verifying or dismissing needs a note.
pub fn apply_action(
    store: &Store,
    finding_id: &str,
    action: &FindingAction,
) -> Result<hound_types::findings::Finding, StoreError> {
    let note = action.note().map(str::trim).filter(|n| !n.is_empty());
    if matches!(
        action,
        FindingAction::Verify { .. } | FindingAction::FalsePositive { .. }
    ) && note.is_none()
    {
        return Err(StoreError::Validation(vec![
            hound_types::ValidationError::new(
                "note",
                "Explain what you checked; the note goes into the report.",
            ),
        ]));
    }
    if note.is_some_and(|n| n.len() > 4000) {
        return Err(StoreError::Validation(vec![
            hound_types::ValidationError::new("note", "At most 4000 characters."),
        ]));
    }
    let to = action.target_state();
    let confidence = match to {
        FindingState::Verified => 1.0,
        FindingState::FalsePositive => 0.0,
        _ => store.get_finding(finding_id)?.confidence,
    };
    store.transition_finding(
        finding_id,
        &Transition {
            to,
            method: "manual",
            method_kind: MethodKind::Manual,
            confidence,
            note,
            limitations: None,
        },
    )
}

/// Create, verify or re-open chain findings from the current findings.
fn sync_chains(store: &Store, project_id: &str, report: &mut SyncReport) -> Result<(), StoreError> {
    let findings = store.list_findings(project_id)?;
    let current = context::chains(&findings);
    let mut live = std::collections::BTreeSet::new();
    for c in &current {
        report.chains += 1;
        let dedup = format!("{}|{}", c.kind, c.host);
        live.insert(dedup.clone());
        let (fid, created) = store.upsert_finding(
            project_id,
            &FindingDraft {
                kind: c.kind.to_owned(),
                title: c.title.to_owned(),
                target: c.host.clone(),
                initial_state: FindingState::Suspected,
                severity: c.severity,
                confidence: 0.6,
                description: format!("Combines: {}.", c.member_titles.join("; ")),
                impact: c.impact.to_owned(),
                remediation: c.remediation.to_owned(),
                dedup_key: dedup,
            },
        )?;
        if created {
            report.findings_created += 1;
        }
        for m in &c.members {
            for e in store.finding_evidence(m)? {
                if store.link_evidence(&fid, &e.id, "context")? {
                    report.evidence_linked += 1;
                }
            }
        }
        let f = store.get_finding(&fid)?;
        if !f.state.is_settled()
            && rank(c.supported) > rank(f.state)
            && f.state.can_move_to(c.supported)
        {
            let note = format!(
                "All combined findings are {}.",
                if c.supported == FindingState::Verified {
                    "verified"
                } else {
                    "at least strong evidence"
                }
            );
            store.transition_finding(
                &fid,
                &Transition {
                    to: c.supported,
                    method: context::CHAIN_RULE,
                    method_kind: MethodKind::Deterministic,
                    confidence: if c.supported == FindingState::Verified { 0.9 } else { 0.75 },
                    note: Some(&note),
                    limitations: Some("A chain is as strong as its weakest member; each member's own limitations apply."),
                },
            )?;
            match c.supported {
                FindingState::Verified => report.verified += 1,
                _ => report.strong_evidence += 1,
            }
        }
    }
    // Chains that no longer hold go back to review (unless a person settled them).
    for f in findings.iter().filter(|f| f.kind.starts_with("context.")) {
        if live.contains(&format!("{}|{}", f.kind, f.target)) {
            continue;
        }
        let by_rule = store
            .finding_history(&f.id)?
            .last()
            .is_none_or(|r| r.method_kind == MethodKind::Deterministic);
        let reopen = matches!(
            f.state,
            FindingState::Suspected | FindingState::StrongEvidence
        ) || (f.state == FindingState::Verified && by_rule);
        if reopen {
            store.transition_finding(
                &f.id,
                &Transition {
                    to: FindingState::NeedsReview,
                    method: context::CHAIN_RULE,
                    method_kind: MethodKind::Deterministic,
                    confidence: 0.3,
                    note: Some("A finding this chain relied on was dismissed or closed."),
                    limitations: None,
                },
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x(text: &str) -> Exchange {
        parse_exchange(text)
    }

    #[test]
    fn parses_worker_exchanges() {
        let e = x("GET http://lab.test/go?next=https%3A%2F%2Fhound-canary.invalid%2Fr%2Fhnd0123456789 HTTP/1.1\nHost: lab.test\n\nHTTP/1.1 302\nLocation: https://hound-canary.invalid/r/hnd0123456789\nContent-Type: text/plain\n\n");
        assert_eq!(e.status, 302);
        assert_eq!(
            e.header("LOCATION"),
            Some("https://hound-canary.invalid/r/hnd0123456789")
        );
        assert_eq!(e.url.unwrap().path(), "/go");
    }

    #[test]
    fn redirect_rule_needs_the_canary_in_request_and_location() {
        let ok = x("GET http://lab.test/go?next=https%3A%2F%2Fhound-canary.invalid%2Fr%2Fx HTTP/1.1\n\nHTTP/1.1 302\nLocation: https://hound-canary.invalid/r/x\n\n");
        let (rule, o) = evaluate("redirect.open", &ok).unwrap();
        assert_eq!((rule, o.to), ("R-REDIRECT-1@1", FindingState::Verified));
        let internal = x("GET http://lab.test/go?next=https%3A%2F%2Fhound-canary.invalid%2Fr%2Fx HTTP/1.1\n\nHTTP/1.1 302\nLocation: /home\n\n");
        assert!(evaluate("redirect.open", &internal).is_none());
        let not_sent = x("GET http://lab.test/go?next=%2F HTTP/1.1\n\nHTTP/1.1 302\nLocation: https://hound-canary.invalid/\n\n");
        assert!(
            evaluate("redirect.open", &not_sent).is_none(),
            "canary must come from our request"
        );
        let ok200 = x("GET http://lab.test/go?next=https%3A%2F%2Fhound-canary.invalid%2F HTTP/1.1\n\nHTTP/1.1 200\nLocation: https://hound-canary.invalid/\n\n");
        assert!(evaluate("redirect.open", &ok200).is_none(), "must be a 3xx");
    }

    #[test]
    fn reflection_is_strong_evidence_never_verified() {
        let e = x("GET http://lab.test/s?q=hnd0123456789%27%22%3C%3E HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: text/html\n\n<p>hnd0123456789'\"<></p>");
        let (_, o) = evaluate("input.reflected_unencoded", &e).unwrap();
        assert_eq!(
            o.to,
            FindingState::StrongEvidence,
            "no browser, so never verified by HOUND"
        );
        let enc = x("GET http://lab.test/s?q=hnd0123456789%27%22%3C%3E HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: text/html\n\n<p>hnd0123456789&#39;&quot;&lt;&gt;</p>");
        assert!(evaluate("input.reflected_unencoded", &enc).is_none());
    }

    #[test]
    fn header_and_cors_rules() {
        let e = x("GET http://lab.test/ HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: text/html\nSet-Cookie: sid=[REDACTED:cookie_value]; Path=/\n\n<html>");
        for k in [
            "header.csp_missing",
            "header.framing_allowed",
            "transport.plain_http",
            "cookie.flags_missing",
        ] {
            assert_eq!(evaluate(k, &e).unwrap().1.to, FindingState::Verified, "{k}");
        }
        assert!(
            evaluate("header.hsts_missing", &e).is_none(),
            "HSTS only applies to HTTPS"
        );
        let with_csp = x("GET https://lab.test/ HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: text/html\nContent-Security-Policy: frame-ancestors 'none'\n\n");
        assert!(evaluate("header.csp_missing", &with_csp).is_none());
        assert!(evaluate("header.framing_allowed", &with_csp).is_none());
        let cors = x("GET http://lab.test/api HTTP/1.1\n\nHTTP/1.1 200\nAccess-Control-Allow-Origin: https://hound-origin.invalid\n\n{}");
        assert_eq!(
            evaluate("cors.origin_reflected", &cors).unwrap().0,
            "R-CORS-1@1"
        );
        assert!(
            evaluate("api.verbose_error", &cors).is_none(),
            "no rule: stays as observed"
        );
    }

    #[test]
    fn every_kind_workers_emit_has_report_text() {
        for k in [
            "redirect.open",
            "redirect.client_side",
            "redirect.reflected_url",
            "input.reflected_unencoded",
            "input.reflected_encoded",
            "cors.origin_reflected",
            "cors.wildcard",
            "api.verbose_error",
            "api.unauthenticated_access",
            "auth.credentials_plain_http",
            "auth.password_in_url",
            "auth.no_csrf_token",
            "auth.login_page_cacheable",
            "header.csp_missing",
            "header.hsts_missing",
            "header.framing_allowed",
            "header.nosniff_missing",
            "header.referrer_policy_missing",
            "header.version_disclosure",
            "transport.plain_http",
            "cookie.flags_missing",
            "meta.security_txt",
            "meta.security_txt_missing",
        ] {
            assert_ne!(
                template(k).impact,
                "See the description.",
                "{k} has no template"
            );
        }
    }
}
