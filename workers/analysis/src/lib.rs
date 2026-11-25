//! Controlled analysis workers (Phase 6, ARCHITECTURE §3.2).
//!
//! * T1 passive: security headers and cookie flags, security.txt, login-form
//!   review (the form is read, never submitted), unauthenticated API review.
//! * T3 benign probes: redirect handling (inert `.invalid` canary URL) and
//!   input reflection (inert marker plus `'"<>`). GET only, one request per
//!   parameter, never a POST, never a follow-up of a redirect.
//!
//! Every request is a fresh gateway decision and goes out through egress; a
//! worker cannot widen its own scope or tier. Each observation lists the
//! decisions that allowed the requests behind it.
#![forbid(unsafe_code)]

pub mod analyze;

use std::sync::atomic::{AtomicBool, Ordering};

use analyze::Signal;
use hound_egress::{send, CapturedResponse, EgressError, EgressRequest};
use hound_gateway::{Decision, Gateway, Resolver};
use hound_store::observations::NewObservation;
use hound_store::{Store, StoreError};
use hound_types::enforcement::{DecisionOutcome, OperationRequest, RiskTier};
use hound_types::hunt::{HuntTask, TaskCategory};
use hound_types::surface::{EdgeKind, NodeKind, SurfaceNode};
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;

/// Canonical endpoint key, identical to the surface graph's.
pub fn canonical_key(u: &Url) -> String {
    hound_discovery::links::endpoint_key(u)
}

/// At most this many parameters are probed per task.
pub const MAX_PARAMS: usize = 8;
/// Inert Origin sent by API review to detect reflected CORS origins.
pub const ORIGIN_PROBE: &str = "https://hound-origin.invalid";

/// Why a worker stopped early.
#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    Cancelled,
    /// The gateway or egress suspended work (kill switch, policy, authorization).
    Suspended(String),
}

#[derive(Debug, Default)]
pub struct WorkerOutput {
    /// Requests the gateway allowed and egress sent.
    pub sent: u32,
    pub denied: u32,
    pub errors: u32,
    pub observations: Vec<NewObservation>,
    /// The captured exchange behind each observation (same order):
    /// (decision id, summary, raw exchange text; scrubbed when stored).
    pub exchanges: Vec<(String, String, String)>,
    pub stop: Option<Stop>,
    pub note: String,
}

pub struct Worker<'a, R: Resolver> {
    pub gateway: &'a Gateway,
    pub store: &'a Store,
    pub resolver: &'a R,
    pub cancel: &'a AtomicBool,
}

enum Fetched {
    Ok(Box<CapturedResponse>),
    /// Denied for this URL only; the task may continue.
    Denied,
    Failed,
}

fn token_for(seed: &str) -> String {
    let d = Sha256::digest(seed.as_bytes());
    d.iter().take(5).map(|b| format!("{b:02x}")).collect()
}

impl<R: Resolver> Worker<'_, R> {
    /// Run one planned task. Observations are stored (deduplicated) and also
    /// returned in the output.
    pub async fn run(
        &self,
        task: &HuntTask,
        mut progress: impl FnMut(&WorkerOutput),
    ) -> Result<WorkerOutput, StoreError> {
        let mut out = WorkerOutput::default();
        let node = match task.target_node.as_deref() {
            Some(id) => match self.store.node_detail(id) {
                Ok(d) => Some(d),
                Err(StoreError::NotFound(_)) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let Some(detail) = node else {
            out.note = "Its target is no longer in the surface graph.".into();
            return Ok(out);
        };
        match task.category {
            TaskCategory::HeaderReview => {
                self.headers(task, &detail, &mut out, &mut progress).await?
            }
            TaskCategory::AuthReview => self.auth(task, &detail, &mut out, &mut progress).await?,
            TaskCategory::ApiReview => {
                self.api(task, &detail.node, &mut out, &mut progress)
                    .await?
            }
            TaskCategory::RedirectHandling | TaskCategory::InputHandling => {
                self.probes(task, &detail, &mut out, &mut progress).await?
            }
            TaskCategory::Discovery | TaskCategory::AccessControl => {
                out.note = format!("{} is not an analysis task.", task.category.label());
                return Ok(out);
            }
        }
        for (o, (decision, summary, exchange)) in out.observations.iter().zip(&out.exchanges) {
            let (obs_id, _) = self
                .store
                .upsert_observation(&task.project_id, Some(&task.id), o)?;
            self.store.add_evidence(
                &task.project_id,
                Some(&task.id),
                &obs_id,
                decision,
                &o.target,
                summary,
                exchange,
            )?;
        }
        if out.note.is_empty() {
            out.note = format!(
                "{} request(s) sent, {} denied; {} observation(s).",
                out.sent,
                out.denied,
                out.observations.len()
            );
        }
        progress(&out);
        Ok(out)
    }

    /// One gateway decision + one egress request. Global stops set `out.stop`.
    async fn fetch(
        &self,
        task: &HuntTask,
        url: &Url,
        tier: RiskTier,
        headers: Vec<(String, String)>,
        out: &mut WorkerOutput,
    ) -> Result<Option<Fetched>, StoreError> {
        if self.cancel.load(Ordering::SeqCst) {
            out.stop = Some(Stop::Cancelled);
            return Ok(None);
        }
        let op = OperationRequest {
            project_id: task.project_id.clone(),
            url: url.to_string(),
            method: "GET".into(),
            tier,
            categories: task.category.test_categories(),
            expected_policy_version: task.policy_version.clone(),
            reviewed: false,
            redirect_from: None,
            dry_run: false,
        };
        // Never ask for more than the task was planned at.
        debug_assert!(tier <= task.category.tier());
        let permit = match self.gateway.decide(self.store, self.resolver, &op).await? {
            Decision::Allow(p) => p,
            Decision::Deny(r) => {
                out.denied += 1;
                let global = r.outcome == DecisionOutcome::Suspend
                    || matches!(
                        r.step.as_str(),
                        "authorization"
                            | "policy"
                            | "headers"
                            | "kill_switch"
                            | "policy_version"
                            | "budget"
                    );
                if global {
                    out.stop = Some(Stop::Suspended(r.explanation.clone()));
                    return Ok(None);
                }
                return Ok(Some(Fetched::Denied));
            }
        };
        match send(
            self.gateway,
            self.store,
            &permit,
            EgressRequest {
                headers,
                body: None,
            },
        )
        .await
        {
            Ok(resp) => {
                out.sent += 1;
                Ok(Some(Fetched::Ok(Box::new(resp))))
            }
            Err(
                e @ (EgressError::KillSwitch
                | EgressError::PolicyChanged
                | EgressError::AuthorizationChanged),
            ) => {
                out.stop = Some(Stop::Suspended(e.to_string()));
                Ok(None)
            }
            Err(_) => {
                out.errors += 1;
                Ok(Some(Fetched::Failed))
            }
        }
    }

    fn record(
        &self,
        out: &mut WorkerOutput,
        s: Signal,
        target: &str,
        node: Option<&str>,
        resp: &CapturedResponse,
        url: &Url,
    ) {
        out.exchanges.push((
            resp.decision_id.clone(),
            format!("GET {} → HTTP {}", canonical_key(url), resp.status),
            exchange_text(url, resp),
        ));
        let key = match &s.key {
            Some(k) => format!("{}|{target}|{k}", s.kind),
            None => format!("{}|{target}", s.kind),
        };
        out.observations.push(NewObservation {
            kind: s.kind.into(),
            severity: s.severity,
            title: s.title,
            detail: s.detail,
            target: target.to_owned(),
            node_id: node.map(str::to_owned),
            evidence: json!({
                "decision_ids": [resp.decision_id],
                "status": resp.status,
                "response_sha256": resp.body_sha256,
                "excerpt": s.excerpt,
            }),
            dedup_key: key,
        });
    }

    /// T1: security headers and cookies of the host's best page, plus security.txt.
    async fn headers(
        &self,
        task: &HuntTask,
        d: &hound_types::surface::NodeDetail,
        out: &mut WorkerOutput,
        progress: &mut impl FnMut(&WorkerOutput),
    ) -> Result<(), StoreError> {
        // The host's fetched endpoints; prefer the shortest successful path.
        let mut pages: Vec<&SurfaceNode> = d
            .outgoing
            .iter()
            .filter(|(e, n)| e.kind == EdgeKind::Contains && n.kind == NodeKind::Endpoint)
            .map(|(_, n)| n)
            .filter(|n| {
                n.attrs
                    .get("status")
                    .and_then(|s| s.as_u64())
                    .is_some_and(|s| (200..400).contains(&s))
            })
            .collect();
        pages.sort_by_key(|n| (n.label.len(), n.label.clone()));
        let Some(page) = pages.first() else {
            out.note = "No page of this host has been fetched yet; run discovery first.".into();
            return Ok(());
        };
        let Ok(url) = Url::parse(&page.label) else {
            out.note = format!("Cannot parse {}.", page.label);
            return Ok(());
        };
        let host = d.node.label.clone();
        if let Some(Fetched::Ok(r)) = self
            .fetch(task, &url, RiskTier::PassiveFetch, vec![], out)
            .await?
        {
            for s in analyze::security_headers(url.scheme() == "https", r.status, &r.headers) {
                self.record(out, s, &host, Some(&d.node.id), &r, &url);
            }
        }
        progress(out);
        if out.stop.is_some() {
            return Ok(());
        }
        if let Ok(st) = url.join("/.well-known/security.txt") {
            if let Some(Fetched::Ok(r)) = self
                .fetch(task, &st, RiskTier::PassiveFetch, vec![], out)
                .await?
            {
                let s = analyze::security_txt(r.status, &r.body);
                self.record(out, s, &host, Some(&d.node.id), &r, &st);
            }
        }
        Ok(())
    }

    /// T1: read the page that contains the login form; never submit it.
    async fn auth(
        &self,
        task: &HuntTask,
        d: &hound_types::surface::NodeDetail,
        out: &mut WorkerOutput,
        progress: &mut impl FnMut(&WorkerOutput),
    ) -> Result<(), StoreError> {
        let action_key = d.node.canonical_key.clone();
        let pages: Vec<&SurfaceNode> = d
            .incoming
            .iter()
            .filter(|(e, _)| e.kind == EdgeKind::SubmitsTo)
            .map(|(_, n)| n)
            .collect();
        let Some(page) = pages.iter().min_by_key(|n| n.label.clone()) else {
            out.note = "No page containing this form is in the graph.".into();
            return Ok(());
        };
        let Ok(url) = Url::parse(&page.label) else {
            return Ok(());
        };
        if let Some(Fetched::Ok(r)) = self
            .fetch(task, &url, RiskTier::PassiveFetch, vec![], out)
            .await?
        {
            let html = String::from_utf8_lossy(&r.body).into_owned();
            let signals = analyze::login_form(&url, &html, &r.headers, &action_key);
            if signals.is_empty()
                && !html.contains("type=\"password\"")
                && !html.contains("type=password")
            {
                out.note = "The page no longer contains this login form.".into();
            }
            for s in signals {
                self.record(out, s, &action_key, Some(&d.node.id), &r, &url);
            }
        }
        progress(out);
        Ok(())
    }

    /// T1: GET the API endpoint without credentials, with an inert Origin.
    async fn api(
        &self,
        task: &HuntTask,
        node: &SurfaceNode,
        out: &mut WorkerOutput,
        progress: &mut impl FnMut(&WorkerOutput),
    ) -> Result<(), StoreError> {
        let Ok(url) = Url::parse(&node.label) else {
            return Ok(());
        };
        let headers = vec![("Origin".to_owned(), ORIGIN_PROBE.to_owned())];
        if let Some(Fetched::Ok(r)) = self
            .fetch(task, &url, RiskTier::PassiveFetch, headers, out)
            .await?
        {
            for s in analyze::api_response(r.status, &r.headers, &r.body, ORIGIN_PROBE) {
                self.record(out, s, &node.canonical_key, Some(&node.id), &r, &url);
            }
        }
        progress(out);
        Ok(())
    }

    /// T3: one GET per parameter with an inert value; never POST.
    async fn probes(
        &self,
        task: &HuntTask,
        d: &hound_types::surface::NodeDetail,
        out: &mut WorkerOutput,
        progress: &mut impl FnMut(&WorkerOutput),
    ) -> Result<(), StoreError> {
        let node = &d.node;
        let Ok(base) = Url::parse(&node.label) else {
            return Ok(());
        };
        let form = node.attrs.get("form_method").and_then(|m| m.as_str());
        if form.is_some_and(|m| !m.eq_ignore_ascii_case("GET")) {
            out.note = "POST forms are never submitted.".into();
            return Ok(());
        }
        // Parameters: query names from the key, plus GET form fields.
        let mut params: Vec<String> = base.query_pairs().map(|(k, _)| k.into_owned()).collect();
        if form.is_some() {
            params.extend(
                d.outgoing
                    .iter()
                    .filter(|(e, n)| e.kind == EdgeKind::Contains && n.kind == NodeKind::Input)
                    .map(|(_, n)| n.label.clone()),
            );
        }
        params.sort();
        params.dedup();
        let redirect = task.category == TaskCategory::RedirectHandling;
        let wanted: Vec<String> = params
            .iter()
            .filter(|p| {
                // Explicit parameters (AI hypotheses) must exist on the
                // endpoint; they replace the name heuristics but never add
                // parameters the surface graph does not know.
                if let Some(explicit) = &task.params {
                    return explicit.contains(p) && !hound_planner_rules::id_like(p);
                }
                let url_like = hound_planner_rules::url_like(p);
                if redirect {
                    url_like
                } else {
                    !url_like && !hound_planner_rules::id_like(p)
                }
            })
            .take(MAX_PARAMS)
            .cloned()
            .collect();
        if wanted.is_empty() {
            out.note = "No parameter of this kind to probe.".into();
            return Ok(());
        }
        for p in &wanted {
            // Derived from the path, not the host, so lab runs on any port send
            // identical probes (reproducibility).
            let token = format!("hnd{}", token_for(&format!("{}|{p}", base.path())));
            let value = if redirect {
                format!("https://{}/r/{token}", analyze::CANARY_HOST)
            } else {
                format!("{token}'\"<>")
            };
            let mut url = base.clone();
            {
                let mut q = url.query_pairs_mut();
                q.clear();
                for other in &params {
                    q.append_pair(other, if other == p { &value } else { "" });
                }
            }
            match self
                .fetch(task, &url, RiskTier::BenignProbe, vec![], out)
                .await?
            {
                Some(Fetched::Ok(r)) => {
                    let s = if redirect {
                        analyze::redirect_probe(
                            p,
                            &value,
                            r.status,
                            r.redirect_location.as_deref(),
                            &r.body,
                        )
                    } else {
                        analyze::reflection_probe(p, &token, &value, &r.body, &r.headers)
                    };
                    if let Some(s) = s {
                        self.record(out, s, &node.canonical_key, Some(&node.id), &r, &url);
                    }
                }
                Some(Fetched::Denied | Fetched::Failed) => {}
                None => return Ok(()),
            }
            progress(out);
        }
        Ok(())
    }
}

/// Parameter-name heuristics shared with the planner, kept here so the
/// worker probes exactly the parameters the planner explained.
mod hound_planner_rules {
    pub fn id_like(name: &str) -> bool {
        hound_types::hunt::id_like_param(name).is_some()
    }
    pub fn url_like(name: &str) -> bool {
        hound_types::hunt::url_like_param(name).is_some()
    }
}

/// Plain-text record of one request/response. Request headers HOUND sets are
/// not secrets; response cookies were already redacted by egress, and the
/// store scrubs the whole text again before saving it.
pub fn exchange_text(url: &Url, resp: &CapturedResponse) -> String {
    let host = match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_owned(),
    };
    let mut t = format!(
        "GET {url} HTTP/1.1\nHost: {host}\n\nHTTP/1.1 {}\n",
        resp.status
    );
    for (k, v) in &resp.headers {
        t.push_str(&format!("{k}: {v}\n"));
    }
    t.push('\n');
    t.push_str(&String::from_utf8_lossy(&resp.body));
    if resp.truncated {
        t.push_str("\n[body truncated by egress]");
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_deterministic_and_short() {
        assert_eq!(token_for("a"), token_for("a"));
        assert_ne!(token_for("a"), token_for("b"));
        assert_eq!(token_for("a").len(), 10);
    }
}
