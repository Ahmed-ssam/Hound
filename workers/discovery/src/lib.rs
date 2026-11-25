//! Bounded surface discovery (Phase 4).
//!
//! Breadth-first crawl from the policy's in-scope targets (and optional seed
//! URLs). Rules this worker cannot break:
//!
//! * Every request is decided by the gateway and sent by egress — the worker
//!   has no HTTP client of its own (ADR-0002, CI-checked).
//! * Links that the compiled policy puts out of scope are recorded in the
//!   graph but never requested. Workers do not expand scope (spec Rule 9).
//! * robots.txt is honoured; redirects are new candidates, never followed.
//! * Page and depth budgets, cancellation, and the kill switch stop the run.

pub mod links;
pub mod robots;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use hound_egress::{send, EgressRequest};
use hound_gateway::{Decision, Gateway, Resolver};
use hound_scope::{covers, includes, parse_location};
use hound_store::surface::NodeUpsert;
use hound_store::{Store, StoreError};
use hound_types::enforcement::{DecisionOutcome, OperationRequest, RiskTier};
use hound_types::policy::CompiledPolicy;
use hound_types::surface::{
    DiscoveryRequest, DiscoverySession, DiscoveryStats, EdgeKind, NodeAuthz, NodeKind, SessionState,
};
use serde_json::{json, Value};
use url::Url;

use crate::links::{endpoint_key, extract, host_key, query_params, Found};
use crate::robots::Robots;

pub const MAX_PAGES_LIMIT: u32 = 5000;
pub const MAX_DEPTH_LIMIT: u32 = 10;
const MAX_LINKS_PER_PAGE: usize = 500;
const MAX_SITEMAP_URLS: usize = 200;

#[derive(Debug, Clone)]
struct Candidate {
    url: Url,
    depth: u32,
    redirect_from: Option<String>,
    /// Node that linked here (for the graph edge).
    from_node: Option<String>,
    via: EdgeKind,
    /// robots.txt / sitemap fetches are bookkeeping, not page links.
    meta: bool,
}

enum Scope {
    In,
    Out(String),
}

fn scope_of(policy: &CompiledPolicy, u: &Url) -> Scope {
    match parse_location(u.as_str()) {
        Err(e) => Scope::Out(e),
        Ok(loc) => {
            if let Some(t) = policy.exclude.iter().find(|t| covers(t, &loc.target)) {
                Scope::Out(format!("excluded by {t}"))
            } else if policy.include.iter().any(|t| includes(t, &loc.target)) {
                Scope::In
            } else {
                Scope::Out("not covered by any in-scope rule".into())
            }
        }
    }
}

/// Starting URLs derived from exact (non-wildcard) in-scope targets. Wildcards
/// cannot be enumerated without active subdomain discovery, which Phase 4 does not do.
pub fn policy_seeds(policy: &CompiledPolicy) -> Vec<Url> {
    policy
        .include
        .iter()
        .filter(|t| !t.wildcard)
        .filter_map(|t| {
            let scheme = match t.port {
                Some(443) | None => "https",
                Some(_) => "http",
            };
            let port = t.port.map(|p| format!(":{p}")).unwrap_or_default();
            Url::parse(&format!(
                "{scheme}://{}{port}{}",
                t.host,
                t.path_prefix.as_deref().unwrap_or("/")
            ))
            .ok()
        })
        .collect()
}

pub struct Crawler<'a, R: Resolver> {
    pub gateway: &'a Gateway,
    pub store: &'a Store,
    pub resolver: &'a R,
    pub cancel: &'a AtomicBool,
}

impl<R: Resolver> Crawler<'_, R> {
    fn prov(&self, session: &str, extra: Value) -> Value {
        let mut v = json!({"source": "discovery", "session_id": session});
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        v
    }

    // Internal helper; the arguments mirror one graph upsert.
    #[allow(clippy::too_many_arguments)]
    fn node(
        &self,
        pid: &str,
        session: &str,
        stats: &mut DiscoveryStats,
        kind: NodeKind,
        key: &str,
        label: &str,
        attrs: Value,
        authz: Option<NodeAuthz>,
    ) -> Result<String, StoreError> {
        let (id, created) = self.store.upsert_node(&NodeUpsert {
            project_id: pid,
            kind,
            canonical_key: key,
            label,
            attrs,
            authz,
            provenance: self.prov(session, json!({})),
        })?;
        if created {
            stats.nodes_added += 1;
        }
        Ok(id)
    }

    fn edge(
        &self,
        pid: &str,
        session: &str,
        stats: &mut DiscoveryStats,
        src: &str,
        dst: &str,
        kind: EdgeKind,
    ) -> Result<(), StoreError> {
        if self
            .store
            .upsert_edge(pid, src, dst, kind, &self.prov(session, json!({})))?
        {
            stats.edges_added += 1;
        }
        Ok(())
    }

    /// Record a known-but-unvisited endpoint. Only the canonical key (query
    /// values stripped) is stored, so tokens in links never reach the graph.
    #[allow(clippy::too_many_arguments)]
    fn frontier(
        &self,
        pid: &str,
        session: &str,
        stats: &mut DiscoveryStats,
        policy: &CompiledPolicy,
        url: &Url,
        from: Option<&str>,
        via: EdgeKind,
        reason: &str,
    ) -> Result<(), StoreError> {
        let key = endpoint_key(url);
        let authz = match scope_of(policy, url) {
            Scope::In => NodeAuthz::InScope,
            Scope::Out(_) => NodeAuthz::OutOfScope,
        };
        let id = self.node(
            pid,
            session,
            stats,
            NodeKind::Endpoint,
            &key,
            &key,
            json!({ "frontier": reason }),
            Some(authz),
        )?;
        if let Some(from) = from {
            self.edge(pid, session, stats, from, &id, via)?;
        }
        Ok(())
    }

    /// Run one discovery session to completion (or until stopped).
    pub async fn run(
        &self,
        req: &DiscoveryRequest,
        mut progress: impl FnMut(&DiscoveryStats),
    ) -> Result<DiscoverySession, StoreError> {
        let pid = req.project_id.as_str();
        let Some((version, policy)) = self.store.active_policy(pid)? else {
            return Err(StoreError::Validation(vec![
                hound_types::ValidationError::new(
                    "policy",
                    "Compile and activate a policy before running discovery.",
                ),
            ]));
        };
        let max_pages = req.max_pages.clamp(1, MAX_PAGES_LIMIT);
        let max_depth = req.max_depth.min(MAX_DEPTH_LIMIT);
        let session = self.store.create_session(req, &version)?;
        let sid = session.id.clone();
        let mut stats = DiscoveryStats::default();

        // Assets: every in-scope policy target appears in the graph, fetched or not.
        for t in &policy.include {
            self.node(
                pid,
                &sid,
                &mut stats,
                NodeKind::Asset,
                &t.to_string(),
                &t.to_string(),
                json!({"wildcard": t.wildcard}),
                Some(NodeAuthz::InScope),
            )?;
        }

        let mut queue: VecDeque<Candidate> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut robots: HashMap<String, Option<Robots>> = HashMap::new();
        let mut seeds = if req.seed_policy_targets {
            policy_seeds(&policy)
        } else {
            Vec::new()
        };
        seeds.extend(req.seeds.iter().filter_map(|s| Url::parse(s.trim()).ok()));
        for u in seeds {
            if seen.insert(endpoint_key(&u)) {
                queue.push_back(Candidate {
                    url: u,
                    depth: 0,
                    redirect_from: None,
                    from_node: None,
                    via: EdgeKind::LinksTo,
                    meta: false,
                });
            }
        }

        let mut state = SessionState::Completed;
        let mut stop: Option<String> = None;
        while let Some(c) = queue.pop_front() {
            stats.queued = queue.len() as u32;
            if self.cancel.load(Ordering::SeqCst) {
                state = SessionState::Cancelled;
                stop = Some("Cancelled by the user.".into());
                queue.push_front(c);
                break;
            }
            if stats.fetched >= max_pages {
                stop = Some(format!(
                    "Page budget reached ({max_pages}); {} URL(s) left unvisited.",
                    queue.len() + 1
                ));
                queue.push_front(c);
                break;
            }

            // Robots: fetch once per origin before its first page.
            let origin = c.url.origin().ascii_serialization();
            if !c.meta && !robots.contains_key(&origin) {
                robots.insert(origin.clone(), None);
                if let Ok(r) = c.url.join("/robots.txt") {
                    if let Scope::In = scope_of(&policy, &r) {
                        queue.push_front(c.clone());
                        queue.push_front(Candidate {
                            url: r,
                            depth: 0,
                            redirect_from: None,
                            from_node: None,
                            via: EdgeKind::LinksTo,
                            meta: true,
                        });
                        continue;
                    }
                }
            }
            if !c.meta {
                let path = format!(
                    "{}{}",
                    c.url.path(),
                    c.url.query().map(|q| format!("?{q}")).unwrap_or_default()
                );
                if let Some(Some(r)) = robots.get(&origin) {
                    if !r.allowed(&path) {
                        stats.robots_skipped += 1;
                        let key = endpoint_key(&c.url);
                        self.node(
                            pid,
                            &sid,
                            &mut stats,
                            NodeKind::Endpoint,
                            &key,
                            &key,
                            json!({"robots_disallowed": true}),
                            Some(NodeAuthz::InScope),
                        )?;
                        continue;
                    }
                }
            }

            // Out-of-scope candidates are recorded, never requested.
            let key = endpoint_key(&c.url);
            let label = key.clone();
            let target_node = if c.meta {
                None
            } else {
                let authz = match scope_of(&policy, &c.url) {
                    Scope::In => Some(NodeAuthz::InScope),
                    Scope::Out(_) => Some(NodeAuthz::OutOfScope),
                };
                let id = self.node(
                    pid,
                    &sid,
                    &mut stats,
                    NodeKind::Endpoint,
                    &key,
                    &label,
                    json!({}),
                    authz,
                )?;
                if let Some(from) = &c.from_node {
                    self.edge(pid, &sid, &mut stats, from, &id, c.via)?;
                }
                Some(id)
            };
            if let Scope::Out(why) = scope_of(&policy, &c.url) {
                stats.out_of_scope_links += 1;
                if target_node.is_some() {
                    self.store.upsert_node(&NodeUpsert {
                        project_id: pid,
                        kind: NodeKind::Endpoint,
                        canonical_key: &key,
                        label: &label,
                        attrs: json!({"not_requested": why}),
                        authz: None,
                        provenance: json!({}),
                    })?;
                }
                continue;
            }

            // Ask the gateway.
            stats.current_url = Some(c.url.to_string());
            stats.decisions += 1;
            let op = OperationRequest {
                project_id: pid.to_owned(),
                url: c.url.to_string(),
                method: "GET".into(),
                tier: if c.meta {
                    RiskTier::PassiveFetch
                } else {
                    RiskTier::Discovery
                },
                // Crawling is automated: a policy that bans automated
                // scanning bans discovery too (fail closed).
                categories: vec![hound_types::policy::TestCategory::AutomatedScanning],
                expected_policy_version: Some(version.clone()),
                reviewed: false,
                redirect_from: c.redirect_from.clone(),
                dry_run: false,
            };
            let permit = match self.gateway.decide(self.store, self.resolver, &op).await? {
                Decision::Allow(p) => {
                    stats.allowed += 1;
                    p
                }
                Decision::Deny(r) => {
                    stats.denied += 1;
                    if target_node.is_some() {
                        self.store.upsert_node(&NodeUpsert {
                            project_id: pid,
                            kind: NodeKind::Endpoint,
                            canonical_key: &key,
                            label: &label,
                            attrs: json!({"last_decision": r.outcome.as_str(), "decision_id": r.id, "decision": r.explanation}),
                            authz: (r.step == "host_scope").then_some(NodeAuthz::OutOfScope),
                            provenance: json!({}),
                        })?;
                    }
                    // Global stops: the whole session must halt, not just this URL.
                    if r.outcome == DecisionOutcome::Suspend
                        && matches!(r.step.as_str(), "kill_switch" | "policy_version" | "budget")
                    {
                        state = SessionState::Suspended;
                        stop = Some(r.explanation.clone());
                        break;
                    }
                    if r.step == "authorization" || r.step == "policy" || r.step == "headers" {
                        state = SessionState::Suspended;
                        stop = Some(r.explanation.clone());
                        break;
                    }
                    progress(&stats);
                    continue;
                }
            };

            let resp = match send(self.gateway, self.store, &permit, EgressRequest::default()).await
            {
                Ok(r) => r,
                Err(e) => {
                    stats.errors += 1;
                    tracing::warn!(url = %c.url, error = %e, "discovery request failed");
                    if target_node.is_some() {
                        self.store.upsert_node(&NodeUpsert {
                            project_id: pid,
                            kind: NodeKind::Endpoint,
                            canonical_key: &key,
                            label: &label,
                            attrs: json!({"error": e.to_string(), "decision_id": permit.record().id}),
                            authz: None,
                            provenance: json!({}),
                        })?;
                    }
                    if matches!(
                        e,
                        hound_egress::EgressError::KillSwitch
                            | hound_egress::EgressError::PolicyChanged
                            | hound_egress::EgressError::AuthorizationChanged
                    ) {
                        state = SessionState::Suspended;
                        stop = Some(e.to_string());
                        break;
                    }
                    progress(&stats);
                    continue;
                }
            };
            stats.fetched += 1;
            let ctype = resp
                .headers
                .iter()
                .find(|(k, _)| k == "content-type")
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_default();
            let body = String::from_utf8_lossy(&resp.body);

            if c.meta {
                // robots.txt or a sitemap.
                if c.url.path() == "/robots.txt" {
                    let r = (resp.status == 200).then(|| Robots::parse(&body));
                    // A focused (single-seed) crawl still honours robots.txt
                    // but does not spend its budget on site-wide sitemaps.
                    if let Some(r) = r.as_ref().filter(|_| req.seed_policy_targets) {
                        for sm in r.sitemaps.iter().take(5) {
                            if let Ok(u) = Url::parse(sm) {
                                if seen.insert(endpoint_key(&u)) {
                                    queue.push_front(Candidate {
                                        url: u,
                                        depth: 0,
                                        redirect_from: None,
                                        from_node: None,
                                        via: EdgeKind::LinksTo,
                                        meta: true,
                                    });
                                }
                            }
                        }
                    }
                    robots.insert(c.url.origin().ascii_serialization(), r);
                } else if resp.status == 200 {
                    for loc in body.split("<loc>").skip(1).take(MAX_SITEMAP_URLS) {
                        if let Some(Ok(u)) =
                            loc.split("</loc>").next().map(|s| Url::parse(s.trim()))
                        {
                            if seen.insert(endpoint_key(&u)) {
                                queue.push_back(Candidate {
                                    url: u,
                                    depth: 1,
                                    redirect_from: None,
                                    from_node: None,
                                    via: EdgeKind::LinksTo,
                                    meta: false,
                                });
                            }
                        }
                    }
                }
                progress(&stats);
                continue;
            }

            let Some(node_id) = target_node else { continue };
            let host = host_key(&c.url);
            let host_id = self.node(
                pid,
                &sid,
                &mut stats,
                NodeKind::Host,
                &host,
                &host,
                json!({"addr": resp.remote_addr}),
                Some(NodeAuthz::InScope),
            )?;
            self.edge(
                pid,
                &sid,
                &mut stats,
                &host_id,
                &node_id,
                EdgeKind::Contains,
            )?;
            let page = if ctype.contains("html") {
                Some(extract(&body, &c.url, MAX_LINKS_PER_PAGE))
            } else {
                None
            };
            self.store.upsert_node(&NodeUpsert {
                project_id: pid,
                kind: NodeKind::Endpoint,
                canonical_key: &key,
                label: &label,
                attrs: json!({
                    "status": resp.status, "content_type": ctype, "bytes": resp.body.len(), "truncated": resp.truncated,
                    "sha256": resp.body_sha256, "title": page.as_ref().and_then(|p| p.title.clone()),
                    "decision_id": resp.decision_id, "elapsed_ms": resp.elapsed_ms, "depth": c.depth,
                    "last_decision": "allow",
                }),
                authz: None,
                provenance: json!({}),
            })?;
            for name in query_params(&c.url) {
                let k = format!("{key}#{name}");
                let input = self.node(
                    pid,
                    &sid,
                    &mut stats,
                    NodeKind::Input,
                    &k,
                    &name,
                    json!({"location": "query"}),
                    Some(NodeAuthz::InScope),
                )?;
                self.edge(pid, &sid, &mut stats, &node_id, &input, EdgeKind::Contains)?;
            }

            // Redirects are new candidates with their own gateway decision.
            if let Some(loc) = &resp.redirect_location {
                if let Ok(u) = c.url.join(loc) {
                    if seen.insert(endpoint_key(&u)) {
                        queue.push_back(Candidate {
                            url: u,
                            depth: c.depth,
                            redirect_from: Some(resp.decision_id.clone()),
                            from_node: Some(node_id.clone()),
                            via: EdgeKind::RedirectsTo,
                            meta: false,
                        });
                    } else {
                        let k = endpoint_key(&u);
                        let target = self.node(
                            pid,
                            &sid,
                            &mut stats,
                            NodeKind::Endpoint,
                            &k,
                            &k,
                            json!({}),
                            None,
                        )?;
                        self.edge(
                            pid,
                            &sid,
                            &mut stats,
                            &node_id,
                            &target,
                            EdgeKind::RedirectsTo,
                        )?;
                    }
                }
            }

            if let Some(page) = page {
                {
                    for f in page.found {
                        match f {
                            Found::Link(u) => {
                                if c.depth >= max_depth {
                                    // Depth limit: record where the crawl could
                                    // continue, without requesting it.
                                    if seen.insert(endpoint_key(&u)) {
                                        self.frontier(
                                            pid,
                                            &sid,
                                            &mut stats,
                                            &policy,
                                            &u,
                                            Some(&node_id),
                                            EdgeKind::LinksTo,
                                            "depth",
                                        )?;
                                    }
                                } else if seen.insert(endpoint_key(&u)) {
                                    queue.push_back(Candidate {
                                        url: u,
                                        depth: c.depth + 1,
                                        redirect_from: None,
                                        from_node: Some(node_id.clone()),
                                        via: EdgeKind::LinksTo,
                                        meta: false,
                                    });
                                } else {
                                    // Already known: still record the relationship.
                                    let k = endpoint_key(&u);
                                    let target = self.node(
                                        pid,
                                        &sid,
                                        &mut stats,
                                        NodeKind::Endpoint,
                                        &k,
                                        &k,
                                        json!({}),
                                        None,
                                    )?;
                                    self.edge(
                                        pid,
                                        &sid,
                                        &mut stats,
                                        &node_id,
                                        &target,
                                        EdgeKind::LinksTo,
                                    )?;
                                }
                            }
                            Found::Form {
                                action,
                                method,
                                fields,
                            } => {
                                let k = endpoint_key(&action);
                                let authz = match scope_of(&policy, &action) {
                                    Scope::In => NodeAuthz::InScope,
                                    Scope::Out(_) => NodeAuthz::OutOfScope,
                                };
                                // Forms are mapped, not submitted: submitting is a T3+ action.
                                let target = self.node(
                                    pid,
                                    &sid,
                                    &mut stats,
                                    NodeKind::Endpoint,
                                    &k,
                                    &k,
                                    json!({"form_method": method}),
                                    Some(authz),
                                )?;
                                self.edge(
                                    pid,
                                    &sid,
                                    &mut stats,
                                    &node_id,
                                    &target,
                                    EdgeKind::SubmitsTo,
                                )?;
                                for name in fields {
                                    let ik = format!("{k}#{name}");
                                    let input = self.node(
                                        pid,
                                        &sid,
                                        &mut stats,
                                        NodeKind::Input,
                                        &ik,
                                        &name,
                                        json!({"location": "form", "method": method}),
                                        Some(authz),
                                    )?;
                                    self.edge(
                                        pid,
                                        &sid,
                                        &mut stats,
                                        &target,
                                        &input,
                                        EdgeKind::Contains,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
            stats.queued = queue.len() as u32;
            progress(&stats);
            if stats.fetched % 10 == 0 {
                self.store
                    .update_session(&sid, SessionState::Running, &stats, None)?;
            }
        }
        // Whatever was queued but never visited becomes frontier for later tasks.
        let reason = if state == SessionState::Completed {
            "budget"
        } else {
            "stopped"
        };
        for c in queue.iter().filter(|c| !c.meta) {
            self.frontier(
                pid,
                &sid,
                &mut stats,
                &policy,
                &c.url,
                c.from_node.as_deref(),
                c.via,
                reason,
            )?;
        }
        stats.current_url = None;
        stats.queued = queue.len() as u32;
        self.store
            .update_session(&sid, state, &stats, stop.as_deref())?;
        progress(&stats);
        self.store.get_session(&sid)
    }
}
