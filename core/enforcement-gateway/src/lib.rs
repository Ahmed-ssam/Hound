//! Policy Enforcement Gateway (ENFORCEMENT.md). The only component that can
//! say yes to a target-facing operation. Deterministic, fail-closed, and with
//! no AI dependency (ADR-0003, CI-checked).
//!
//! Evaluation order (first non-ALLOW outcome wins; cheap checks run before DNS):
//!  1 kill switch → 2 policy version → 3 active policy → 4 authorization →
//!  5 URL canonicalization → 6 host/path scope → 7 prohibited category →
//!  8 risk tier → 9 daily budget → 10 DNS resolution & address classes →
//!  11 rate limit → ALLOW with a sealed `Permit`.
#![forbid(unsafe_code)]

pub mod ip;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use hound_scope::{covers, includes, parse_location, registrable_domain};
use hound_store::{Store, StoreError};
use hound_types::enforcement::{
    DecisionOutcome, DecisionRecord, OperationRequest, Restrictions, RiskTier,
};
use hound_types::policy::CompiledPolicy;
use hound_types::project::{AuthorizationBasis, AuthorizationState};
use tokio::time::Instant;

use crate::ip::{classify, IpClass};

pub const MAX_BODY_BYTES: u64 = 2 * 1024 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const PERMIT_TTL: Duration = Duration::from_secs(30);

/// DNS resolution used by the gateway. Implementations must return every
/// address the system would connect to.
pub trait Resolver: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<Vec<IpAddr>, String>> + Send;
}

/// The operating system resolver.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        let addrs = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| "DNS lookup timed out".to_owned())?
        .map_err(|e| format!("DNS lookup failed: {e}"))?;
        let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        ips.sort();
        ips.dedup();
        Ok(ips)
    }
}

/// Unforgeable token: private field, constructible only inside this crate.
#[derive(Debug, Clone)]
struct Seal;

/// Permission for exactly one request. Only `Gateway::decide` can create one.
#[derive(Debug, Clone)]
pub struct Permit {
    record: DecisionRecord,
    url: url::Url,
    host: String,
    addr: SocketAddr,
    restrictions: Restrictions,
    not_before: Instant,
    expires_at: Instant,
    _seal: Seal,
}

impl Permit {
    pub fn record(&self) -> &DecisionRecord {
        &self.record
    }
    pub fn url(&self) -> &url::Url {
        &self.url
    }
    /// Host name to present (SNI / Host header); the connection goes to `addr`.
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn restrictions(&self) -> &Restrictions {
        &self.restrictions
    }
    pub fn not_before(&self) -> Instant {
        self.not_before
    }
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }
    pub fn method(&self) -> &str {
        &self.record.method
    }
}

#[derive(Debug)]
pub enum Decision {
    /// For dry runs the permit is still returned for inspection, but egress refuses it.
    Allow(Box<Permit>),
    Deny(Box<DecisionRecord>),
}

impl Decision {
    pub fn record(&self) -> &DecisionRecord {
        match self {
            Decision::Allow(p) => &p.record,
            Decision::Deny(r) => r,
        }
    }
}

struct Bucket {
    tokens: f64,
    rps: f64,
    last: Instant,
}

#[derive(Default)]
pub struct Gateway {
    kill: AtomicBool,
    buckets: Mutex<HashMap<String, Bucket>>,
}

/// For URLs rejected before canonicalization: keep scheme, host and path for the
/// audit log, but drop credentials (`user:pass@`), the query and the fragment.
fn sanitize_raw(raw: &str) -> String {
    let cut = raw.find(['?', '#']).map_or(raw, |i| &raw[..i]);
    let cleaned = match cut.find("://") {
        Some(i) => {
            let (scheme, rest) = cut.split_at(i + 3);
            let authority_end = rest.find(['/', '\\']).unwrap_or(rest.len());
            let (authority, path) = rest.split_at(authority_end);
            let host = authority.rsplit('@').next().unwrap_or(authority);
            let marker = if authority.contains('@') {
                "«credentials removed»@"
            } else {
                ""
            };
            format!("{scheme}{marker}{host}{path}")
        }
        None => cut.to_owned(),
    };
    let suffix = if cut.len() < raw.len() {
        "?«removed»"
    } else {
        ""
    };
    let mut out: String = cleaned
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    out.push_str(suffix);
    out
}

/// Replace query values so secrets in URLs never reach the audit log.
fn redact_target(url: &url::Url) -> String {
    let mut u = url.clone();
    u.set_fragment(None);
    if u.query().is_some() {
        let pairs: Vec<(String, String)> = u
            .query_pairs()
            .map(|(k, _)| (k.into_owned(), "«redacted»".to_owned()))
            .collect();
        u.query_pairs_mut().clear().extend_pairs(pairs);
    }
    u.to_string()
}

impl Gateway {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stop every new operation immediately (all decisions become SUSPEND).
    pub fn engage_kill_switch(&self) {
        self.kill.store(true, Ordering::SeqCst);
    }
    pub fn release_kill_switch(&self) {
        self.kill.store(false, Ordering::SeqCst);
    }
    pub fn kill_switch_engaged(&self) -> bool {
        self.kill.load(Ordering::SeqCst)
    }

    /// Take a token for `key`; returns how long to wait (zero if available).
    fn take_token(&self, key: &str, rps: f64, consume: bool) -> Duration {
        let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let bucket = b.entry(key.to_owned()).or_insert(Bucket {
            tokens: rps.max(1.0),
            rps,
            last: now,
        });
        if (bucket.rps - rps).abs() > f64::EPSILON {
            bucket.rps = rps;
            bucket.tokens = bucket.tokens.min(rps.max(1.0));
        }
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rps).min(rps.max(1.0));
        bucket.last = now;
        let wait = if bucket.tokens >= 1.0 {
            0.0
        } else {
            (1.0 - bucket.tokens) / rps
        };
        if consume {
            bucket.tokens -= 1.0; // may go negative: later callers wait longer
        }
        Duration::from_secs_f64(wait.max(0.0))
    }

    /// Evaluate one operation, record the decision in the audit log, and return it.
    pub async fn decide<R: Resolver>(
        &self,
        store: &Store,
        resolver: &R,
        req: &OperationRequest,
    ) -> Result<Decision, StoreError> {
        let decision = self.evaluate(store, resolver, req).await?;
        store.append_decision(decision.record())?;
        Ok(decision)
    }

    async fn evaluate<R: Resolver>(
        &self,
        store: &Store,
        resolver: &R,
        req: &OperationRequest,
    ) -> Result<Decision, StoreError> {
        let mut rec = DecisionRecord {
            id: hound_types::new_id(),
            project_id: req.project_id.clone(),
            outcome: DecisionOutcome::Block,
            step: String::new(),
            explanation: String::new(),
            policy_version: None,
            grant_id: None,
            rule_ids: vec![],
            target: sanitize_raw(&req.url),
            method: req.method.to_ascii_uppercase(),
            tier: req.tier,
            categories: req.categories.clone(),
            dry_run: req.dry_run,
            redirect_from: req.redirect_from.clone(),
            pinned_addr: None,
            restrictions: None,
            wait_ms: None,
            decided_at: hound_types::time::now_rfc3339(),
        };
        macro_rules! deny {
            ($outcome:expr, $step:expr, $($msg:tt)+) => {{
                rec.outcome = $outcome;
                rec.step = $step.into();
                rec.explanation = format!($($msg)+);
                return Ok(Decision::Deny(Box::new(rec)));
            }};
        }
        use DecisionOutcome::{Block, RequireReview, Suspend};

        // 1. Kill switch.
        if self.kill_switch_engaged() {
            deny!(
                Suspend,
                "kill_switch",
                "The kill switch is engaged: all target traffic is stopped."
            );
        }
        if !matches!(
            rec.method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            deny!(
                Block,
                "method",
                "HTTP method {:?} is not supported.",
                rec.method
            );
        }

        // 2–3. Active policy and version.
        let Some((version, policy)) = store.active_policy(&req.project_id)? else {
            deny!(
                Block,
                "policy",
                "This project has no active compiled policy, so nothing is in scope."
            );
        };
        rec.policy_version = Some(version.clone());
        if let Some(expected) = &req.expected_policy_version {
            if *expected != version {
                deny!(Suspend, "policy_version", "The policy changed since this task was planned ({} → {}); re-plan against the new version.", short(expected), short(&version));
            }
        }

        // 4. Authorization.
        let grant = store.governing_grant(&req.project_id)?;
        let Some(grant) = grant else {
            deny!(
                Block,
                "authorization",
                "No authorization has been recorded for this project."
            );
        };
        rec.grant_id = Some(grant.id.clone());
        match grant.state {
            AuthorizationState::Active => {}
            AuthorizationState::NeedsReattestation => deny!(RequireReview, "authorization", "The policy widened since you attested; re-attest the authorization before testing."),
            AuthorizationState::NeedsReview => deny!(RequireReview, "authorization", "The authorization needs review."),
            AuthorizationState::Draft => deny!(Block, "authorization", "The authorization is a draft; activate it against the current policy first."),
            AuthorizationState::Expired => deny!(Block, "authorization", "The authorization window has ended."),
            AuthorizationState::Revoked => deny!(Block, "authorization", "The authorization was revoked."),
            AuthorizationState::None => deny!(Block, "authorization", "No authorization has been recorded for this project."),
        }
        let lab = grant.basis == AuthorizationBasis::Lab;

        // 5. Canonicalize.
        let loc = match parse_location(&req.url) {
            Ok(l) => l,
            Err(e) => deny!(Block, "url", "The URL was rejected: {e}."),
        };
        rec.target = redact_target(&loc.url);

        // 6. Scope: exclusions win; then an explicit inclusion is required.
        let rule_for = |t: &hound_types::policy::ScopeTarget| t.to_string();
        if let Some(t) = policy.exclude.iter().find(|t| covers(t, &loc.target)) {
            rec.rule_ids.push(format!("exclude:{}", rule_for(t)));
            deny!(
                Block,
                "host_scope",
                "{} is excluded by the out-of-scope rule `{}`.",
                loc.target,
                t
            );
        }
        let Some(matched) = policy.include.iter().find(|t| includes(t, &loc.target)) else {
            deny!(
                Block,
                "host_scope",
                "{} is not covered by any in-scope rule (unlisted means out of scope).",
                loc.target
            );
        };
        rec.rule_ids.push(format!("include:{matched}"));
        if loc.is_ip_literal && (matched.wildcard || matched.host != loc.target.host) {
            deny!(
                Block,
                "host_scope",
                "IP-literal URLs are only allowed when that exact address is in scope."
            );
        }

        // 7. Prohibited categories.
        if let Some(c) = req
            .categories
            .iter()
            .find(|c| policy.prohibited.contains(c))
        {
            rec.rule_ids.push(format!("prohibit:{c:?}"));
            deny!(Block, "category", "The policy prohibits {}.", c.label());
        }

        // 8. Risk tier.
        let limits = store.project_limits(&req.project_id)?;
        if req.tier == RiskTier::StateChanging && !lab {
            deny!(
                Block,
                "tier",
                "State-changing operations (T5) are only allowed under a lab authorization."
            );
        }
        if req.tier > limits.max_tier && !(lab && req.tier == RiskTier::StateChanging) {
            deny!(
                Block,
                "tier",
                "Tier T{} exceeds this project's limit (T{}).",
                req.tier.number(),
                limits.max_tier.number()
            );
        }
        if req.tier == RiskTier::ControlledValidation && !req.reviewed && !lab {
            deny!(
                RequireReview,
                "tier",
                "Controlled validation (T4) needs your review of this specific task."
            );
        }

        // 8b. Required headers: the user's values replace the policy's templates;
        // a remaining placeholder (e.g. `<your-handle>`) blocks — HOUND never sends it literally.
        let mut headers = Vec::new();
        for h in &policy.required_headers {
            let value = limits
                .header_values
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case(&h.name))
                .map_or(h.value.clone(), |v| v.value.clone());
            if hound_types::enforcement::is_placeholder(&value) {
                rec.rule_ids.push(format!("header:{}", h.name));
                deny!(
                    Block,
                    "headers",
                    "The policy requires the header `{}: {}`. Fill in your value in the project's Authorization panel before testing.",
                    h.name,
                    h.value
                );
            }
            headers.push(hound_types::policy::RequiredHeader {
                name: h.name.clone(),
                value,
            });
        }

        // 9. Daily budget.
        if let Some(budget) = limits.daily_request_budget {
            if !req.dry_run && store.allows_today(&req.project_id)? >= budget {
                deny!(
                    Suspend,
                    "budget",
                    "The daily request budget ({budget}) for this project is used up."
                );
            }
        }

        // 10. Resolve and check every address.
        let port = loc.url.port_or_known_default().unwrap_or(443);
        let ips: Vec<IpAddr> = if loc.is_ip_literal {
            match loc.url.host() {
                Some(url::Host::Ipv4(a)) => vec![IpAddr::V4(a)],
                Some(url::Host::Ipv6(a)) => vec![IpAddr::V6(a)],
                _ => vec![],
            }
        } else {
            match resolver.resolve(&loc.target.host, port).await {
                Ok(v) if !v.is_empty() => v,
                Ok(_) => {
                    rec.wait_ms = Some(30_000);
                    deny!(
                        Suspend,
                        "resolve",
                        "{} did not resolve to any address; will retry later.",
                        loc.target.host
                    );
                }
                Err(e) => {
                    rec.wait_ms = Some(30_000);
                    deny!(Suspend, "resolve", "{e}; will retry later.");
                }
            }
        };
        // A lab target must be listed explicitly (no wildcard) to reach private addresses.
        let lab_target = lab && !matched.wildcard;
        for ip in &ips {
            match classify(*ip) {
                IpClass::Public => {}
                IpClass::Forbidden(why) => deny!(Block, "resolve", "{} resolves to {ip} ({why}), which HOUND never contacts.", loc.target.host),
                IpClass::LabOnly(why) if !lab_target => deny!(
                    Block,
                    "resolve",
                    "{} resolves to {ip} ({why}). Internal addresses are only reachable for explicitly listed targets under a lab authorization.",
                    loc.target.host
                ),
                IpClass::LabOnly(_) => {}
            }
        }
        let addr = SocketAddr::new(ips[0], port);

        // 11. Rate.
        let settings = store.app_settings()?;
        let rps = effective_rps(&policy, settings.default_rps as f64);
        let wait = self.take_token(
            &format!(
                "{}|{}",
                req.project_id,
                registrable_domain(&loc.target.host)
            ),
            rps,
            !req.dry_run,
        );

        let restrictions = Restrictions {
            required_headers: headers,
            max_body_bytes: MAX_BODY_BYTES,
            timeout_ms: REQUEST_TIMEOUT.as_millis() as u64,
            follow_redirects: false,
            rate_rps: rps,
        };
        rec.outcome = DecisionOutcome::Allow;
        rec.step = "allow".into();
        rec.pinned_addr = Some(addr.to_string());
        rec.restrictions = Some(restrictions.clone());
        rec.wait_ms = (wait > Duration::ZERO).then_some(wait.as_millis() as u64);
        rec.explanation = format!(
            "{} is in scope via `{matched}`, resolved to {} (all addresses checked), tier T{} within limits; connection pinned to {addr}{}.",
            loc.target,
            ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
            req.tier.number(),
            if wait > Duration::ZERO { format!(", rate-limited: wait {} ms", wait.as_millis()) } else { String::new() }
        );
        let not_before = Instant::now() + wait;
        Ok(Decision::Allow(Box::new(Permit {
            record: rec,
            host: loc
                .target
                .host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            url: loc.url,
            addr,
            restrictions,
            not_before,
            expires_at: not_before + PERMIT_TTL,
            _seal: Seal,
        })))
    }
}

/// Lowest of the policy's stated limit and the user's limit.
pub fn effective_rps(policy: &CompiledPolicy, user_rps: f64) -> f64 {
    let user = if user_rps.is_finite() && user_rps > 0.0 {
        user_rps
    } else {
        1.0
    };
    policy.max_rps.map_or(user, |p| p.min(user)).max(0.01)
}

fn short(v: &str) -> &str {
    &v[..12.min(v.len())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_buckets_wait_when_empty() {
        let g = Gateway::new();
        assert_eq!(g.take_token("k", 1.0, true), Duration::ZERO);
        assert!(
            g.take_token("k", 1.0, true) > Duration::from_millis(900),
            "second request within a second waits"
        );
        assert_eq!(
            g.take_token("other", 1.0, true),
            Duration::ZERO,
            "buckets are per site"
        );
        let d = Gateway::new();
        d.take_token("k", 1.0, false);
        assert_eq!(
            d.take_token("k", 1.0, false),
            Duration::ZERO,
            "dry runs consume nothing"
        );
    }

    #[test]
    fn rejected_urls_are_sanitized_before_logging() {
        assert_eq!(
            sanitize_raw("https://user:hunter2@app.example/p?token=abc#x"),
            "https://«credentials removed»@app.example/p?«removed»"
        );
        assert_eq!(sanitize_raw("ftp://a.example/x"), "ftp://a.example/x");
        assert!(!sanitize_raw("https://a.example/\n?k=secret").contains("secret"));
        assert!(!sanitize_raw("https://a.example\\@b.example/?k=1").contains("k=1"));
    }

    #[test]
    fn query_values_are_redacted_in_the_audit_target() {
        let u = url::Url::parse("https://a.example/p?token=secret&x=1#frag").unwrap();
        let r = redact_target(&u);
        assert!(!r.contains("secret") && !r.contains("frag"));
        assert!(r.contains("token=%C2%ABredacted%C2%BB"));
    }

    #[test]
    fn effective_rate_is_the_minimum() {
        let mut p = CompiledPolicy {
            schema: 1,
            include: vec![],
            exclude: vec![],
            prohibited: vec![],
            max_rps: Some(5.0),
            required_headers: vec![],
            rule_ids: vec![],
        };
        assert_eq!(effective_rps(&p, 2.0), 2.0);
        p.max_rps = Some(0.5);
        assert_eq!(effective_rps(&p, 2.0), 0.5);
        p.max_rps = None;
        assert_eq!(effective_rps(&p, 2.0), 2.0);
    }
}
