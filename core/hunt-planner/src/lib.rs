//! Hunt planner (ARCHITECTURE §7.7). Turns the surface graph into a ranked,
//! explained list of investigation tasks. Pure and deterministic: the same
//! graph, policy and history always give the same plan.
//!
//! The planner never authorizes anything. It only decides what is worth
//! looking at and whether a task is *eligible to be proposed to the gateway*;
//! every request a task makes is still decided by the gateway.
#![forbid(unsafe_code)]

pub mod hypotheses;

use std::collections::{BTreeMap, HashMap};

use hound_store::tasks::TaskDraft;
use hound_types::enforcement::{ProjectLimits, RiskTier};
use hound_types::hunt::{
    id_like_param as id_like, url_like_param as url_like, Explanation, Factor, HuntTask,
    TaskCategory, TaskState,
};
use hound_types::policy::CompiledPolicy;
use hound_types::surface::{EdgeKind, NodeAuthz, NodeKind, SurfaceGraph, SurfaceNode};

/// Weights of the scoring model. Kept in one place so they can be versioned
/// and ablated in research runs.
pub const W_IMPACT: f32 = 0.45;
pub const W_SIGNAL: f32 = 0.35;
pub const W_NOVELTY: f32 = 0.20;
pub const W_COST: f32 = -0.25;
pub const MODEL_VERSION: &str = "planner-v1";
const MAX_DISCOVERY_TASKS: usize = 50;

fn impact(c: TaskCategory) -> (f32, &'static str) {
    match c {
        TaskCategory::AccessControl => (0.9, "access-control flaws often expose other users' data"),
        TaskCategory::InputHandling => (0.7, "input handling flaws can lead to injection or XSS"),
        TaskCategory::RedirectHandling => (0.6, "URL parameters can enable open redirects or SSRF"),
        TaskCategory::AuthReview => (0.6, "authentication weaknesses affect every account"),
        TaskCategory::ApiReview => (0.5, "APIs often expose more than the UI"),
        TaskCategory::Discovery => (0.45, "unexplored surface may hide the rest"),
        TaskCategory::HeaderReview => {
            (0.3, "missing security headers are usually low impact alone")
        }
    }
}

fn params_of(key: &str) -> Vec<String> {
    key.split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn host_of(label: &str) -> String {
    label
        .split("://")
        .nth(1)
        .unwrap_or(label)
        .split(['/', '?'])
        .next()
        .unwrap_or("")
        .to_owned()
}

struct Candidate {
    category: TaskCategory,
    node: Option<String>,
    label: String,
    signal: f32,
    signal_note: String,
    detail: String,
    key: String,
}

pub struct PlanInput<'a> {
    pub graph: &'a SurfaceGraph,
    pub policy: &'a CompiledPolicy,
    pub limits: &'a ProjectLimits,
    pub existing: &'a [HuntTask],
}

pub fn plan(input: &PlanInput<'_>) -> Vec<TaskDraft> {
    let g = input.graph;
    let by_id: HashMap<&str, &SurfaceNode> = g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut inputs_of: HashMap<&str, Vec<&SurfaceNode>> = HashMap::new();
    for e in &g.edges {
        if e.kind == EdgeKind::Contains {
            if let (Some(src), Some(dst)) = (by_id.get(e.src.as_str()), by_id.get(e.dst.as_str())) {
                if dst.kind == NodeKind::Input {
                    inputs_of.entry(src.id.as_str()).or_default().push(dst);
                }
            }
        }
    }

    let mut cands: Vec<Candidate> = Vec::new();
    // Candidates worth showing that must not run, with the reason.
    let mut blockers: HashMap<String, String> = HashMap::new();
    let mut discovery = 0;
    for n in g.nodes.iter().filter(|n| n.authz == NodeAuthz::InScope) {
        match n.kind {
            NodeKind::Host => cands.push(Candidate {
                category: TaskCategory::HeaderReview,
                node: Some(n.id.clone()),
                label: n.label.clone(),
                signal: 0.5,
                signal_note: "every reachable host has response headers to review".into(),
                detail: format!(
                    "Review security headers and cookie flags served by {}.",
                    n.label
                ),
                key: format!("header_review|{}", n.canonical_key),
            }),
            NodeKind::Endpoint => {
                let a = &n.attrs;
                let fetched = a.get("status").is_some();
                let form_method = a.get("form_method").and_then(|v| v.as_str());
                let skipped = a.get("robots_disallowed").is_some()
                    || a.get("not_requested").is_some()
                    || a.get("error").is_some();
                let frontier = a
                    .get("frontier")
                    .and_then(|v| v.as_str())
                    .filter(|_| !fetched);
                if let Some(why) = frontier.filter(|_| {
                    form_method.is_none()
                        && !skipped
                        && a.get("last_decision").is_none()
                        && discovery < MAX_DISCOVERY_TASKS
                }) {
                    discovery += 1;
                    cands.push(Candidate {
                        category: TaskCategory::Discovery,
                        node: Some(n.id.clone()),
                        label: n.label.clone(),
                        signal: 0.6,
                        signal_note: match why {
                            "depth" => "linked beyond the last crawl's depth limit".into(),
                            "budget" => "queued when the last crawl's page budget ran out".into(),
                            _ => "queued when the last crawl was stopped".into(),
                        },
                        detail: format!(
                            "Continue discovery from {}, which was found but not yet visited.",
                            n.label
                        ),
                        key: format!("discovery|{}", n.canonical_key),
                    });
                }
                // Query-string parameters.
                let params = params_of(&n.canonical_key);
                let id_params: Vec<(&String, f32)> = params
                    .iter()
                    .filter_map(|p| id_like(p).map(|s| (p, s)))
                    .collect();
                let url_params: Vec<(&String, f32)> = params
                    .iter()
                    .filter_map(|p| url_like(p).map(|s| (p, s)))
                    .collect();
                if let Some(best) = id_params.iter().map(|(_, s)| *s).reduce(f32::max) {
                    let names: Vec<&str> = id_params.iter().map(|(p, _)| p.as_str()).collect();
                    cands.push(Candidate {
                        category: TaskCategory::AccessControl,
                        node: Some(n.id.clone()),
                        label: n.label.clone(),
                        signal: best,
                        signal_note: format!("parameter(s) {} look like object identifiers", names.join(", ")),
                        detail: format!("Check whether {} lets one account read objects that belong to another by changing {}.", n.label, names.join(", ")),
                        key: format!("access_control|{}", n.canonical_key),
                    });
                }
                if let Some(best) = url_params.iter().map(|(_, s)| *s).reduce(f32::max) {
                    let names: Vec<&str> = url_params.iter().map(|(p, _)| p.as_str()).collect();
                    cands.push(Candidate {
                        category: TaskCategory::RedirectHandling,
                        node: Some(n.id.clone()),
                        label: n.label.clone(),
                        signal: best,
                        signal_note: format!(
                            "parameter(s) {} look like URLs or redirect targets",
                            names.join(", ")
                        ),
                        detail: format!(
                            "Check how {} validates {} (open redirect, server-side requests).",
                            n.label,
                            names.join(", ")
                        ),
                        key: format!("redirect_handling|{}", n.canonical_key),
                    });
                }
                let other: Vec<&String> = params
                    .iter()
                    .filter(|p| id_like(p).is_none() && url_like(p).is_none())
                    .collect();
                if fetched && !other.is_empty() {
                    let names: Vec<&str> = other.iter().map(|p| p.as_str()).collect();
                    cands.push(Candidate {
                        category: TaskCategory::InputHandling,
                        node: Some(n.id.clone()),
                        label: n.label.clone(),
                        signal: 0.45,
                        signal_note: format!("free-form query parameter(s): {}", names.join(", ")),
                        detail: format!(
                            "Check how {} handles the values of {}.",
                            n.label,
                            names.join(", ")
                        ),
                        key: format!("input_handling|{}", n.canonical_key),
                    });
                }
                // Forms.
                if let Some(method) = form_method {
                    let fields: Vec<String> = inputs_of
                        .get(n.id.as_str())
                        .map(|v| v.iter().map(|i| i.label.clone()).collect())
                        .unwrap_or_default();
                    let has_password = fields
                        .iter()
                        .any(|f| f.to_ascii_lowercase().contains("pass"));
                    if has_password {
                        cands.push(Candidate {
                            category: TaskCategory::AuthReview,
                            node: Some(n.id.clone()),
                            label: n.label.clone(),
                            signal: 0.9,
                            signal_note: "a login form (password field) submits here".into(),
                            detail: format!("Review the login form for {} without submitting it: transport security, form method, anti-CSRF token, caching of the login page.", n.label),
                            key: format!("auth_review|{}", n.canonical_key),
                        });
                    } else if !fields.is_empty() {
                        if method != "GET" {
                            blockers.insert(
                                format!("input_handling|{}", n.canonical_key),
                                format!("Submitting a {method} form may change server state. HOUND maps it but does not submit it (state-changing tests are lab-only, T5)."),
                            );
                        }
                        cands.push(Candidate {
                            category: TaskCategory::InputHandling,
                            node: Some(n.id.clone()),
                            label: n.label.clone(),
                            signal: if method == "POST" { 0.6 } else { 0.5 },
                            signal_note: format!(
                                "{method} form with field(s): {}",
                                fields.join(", ")
                            ),
                            detail: format!(
                                "Check how {} handles the form fields {}.",
                                n.label,
                                fields.join(", ")
                            ),
                            key: format!("input_handling|{}", n.canonical_key),
                        });
                    }
                }
                if n.label.contains("/api/")
                    || a.get("content_type")
                        .and_then(|v| v.as_str())
                        .is_some_and(|c| c.contains("json"))
                {
                    cands.push(Candidate {
                        category: TaskCategory::ApiReview,
                        node: Some(n.id.clone()),
                        label: n.label.clone(),
                        signal: 0.6,
                        signal_note: "API path or JSON response".into(),
                        detail: format!("Review the API at {}: authentication requirements, verbose errors, documentation exposure.", n.label),
                        key: format!("api_review|{}", n.canonical_key),
                    });
                }
            }
            _ => {}
        }
    }

    // Novelty: how much of this kind of work was already done on the same host.
    let mut done: HashMap<(TaskCategory, String), u32> = HashMap::new();
    for t in input.existing.iter().filter(|t| t.state.is_terminal()) {
        *done
            .entry((t.category, host_of(&t.target_label)))
            .or_default() += 1;
    }
    // Deterministic order regardless of graph order.
    let mut unique: BTreeMap<String, Candidate> = BTreeMap::new();
    for c in cands {
        unique.entry(c.key.clone()).or_insert(c);
    }

    unique
        .into_values()
        .map(|c| {
            let (imp, imp_note) = impact(c.category);
            let prior = done
                .get(&(c.category, host_of(&c.label)))
                .copied()
                .unwrap_or(0);
            let novelty = 1.0 / (1.0 + prior as f32);
            let tier = c.category.tier();
            let cost = tier.number() as f32 / 5.0;
            let factors = vec![
                Factor {
                    name: "impact".into(),
                    value: imp,
                    weight: W_IMPACT,
                    note: imp_note.into(),
                },
                Factor {
                    name: "signal".into(),
                    value: c.signal,
                    weight: W_SIGNAL,
                    note: c.signal_note.clone(),
                },
                Factor {
                    name: "novelty".into(),
                    value: novelty,
                    weight: W_NOVELTY,
                    note: if prior == 0 {
                        "no similar work done on this host yet".into()
                    } else {
                        format!("{prior} similar task(s) already finished on this host")
                    },
                },
                Factor {
                    name: "cost".into(),
                    value: cost,
                    weight: W_COST,
                    note: format!("risk tier T{} ({:?})", tier.number(), tier),
                },
            ];
            let priority = factors
                .iter()
                .map(|f| f.value * f.weight)
                .sum::<f32>()
                .clamp(0.0, 1.0);
            let (state, eligibility) = eligibility(
                c.category,
                input.policy,
                input.limits,
                blockers.get(&c.key).map(String::as_str),
            );
            TaskDraft {
                category: c.category,
                target_node: c.node,
                target_label: c.label,
                state,
                priority: (priority * 1000.0).round() / 1000.0,
                est_cost: cost,
                explanation: Explanation {
                    summary: format!("{} {}", c.detail, format_args!("[{MODEL_VERSION}]")),
                    factors,
                    eligibility,
                },
                dedup_key: c.key,
                provenance: "planner".into(),
                params: None,
            }
        })
        .collect()
}

/// Whether a task may be proposed to the gateway, and why not.
/// Order mirrors the gateway: policy prohibitions, then tier limits, then
/// per-task review, then whether a worker exists.
pub fn eligibility(
    c: TaskCategory,
    policy: &CompiledPolicy,
    limits: &ProjectLimits,
    blocker: Option<&str>,
) -> (TaskState, Option<String>) {
    if let Some(p) = c
        .test_categories()
        .into_iter()
        .find(|t| policy.prohibited.contains(t))
    {
        return (
            TaskState::Blocked,
            Some(format!("The policy prohibits {}.", p.label())),
        );
    }
    let tier = c.tier();
    if tier > limits.max_tier {
        return (
            TaskState::Blocked,
            Some(format!(
                "Tier T{} is above this project's limit (T{}).",
                tier.number(),
                limits.max_tier.number()
            )),
        );
    }
    if let Some(b) = blocker {
        return (TaskState::Deferred, Some(b.to_owned()));
    }
    if !c.executable() {
        return (
            TaskState::Deferred,
            Some(
                "No worker can validate access control yet: it needs two authorized test accounts (planned for Phase 8)."
                    .into(),
            ),
        );
    }
    if tier == RiskTier::ControlledValidation {
        return (TaskState::NeedsReview, Some("Controlled validation (T4) needs your review of this specific task before it can run.".into()));
    }
    (TaskState::Eligible, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::policy::TestCategory;
    use hound_types::surface::SurfaceEdge;
    use serde_json::json;

    fn node(
        id: &str,
        kind: NodeKind,
        key: &str,
        authz: NodeAuthz,
        attrs: serde_json::Value,
    ) -> SurfaceNode {
        SurfaceNode {
            id: id.into(),
            project_id: "p".into(),
            kind,
            canonical_key: key.into(),
            label: key.into(),
            attrs,
            authz,
            first_seen: "n".into(),
            last_seen: "n".into(),
            provenance: json!({}),
        }
    }

    fn graph() -> SurfaceGraph {
        use NodeAuthz::*;
        use NodeKind::*;
        let nodes = vec![
            node("h", Host, "a.example", InScope, json!({})),
            node(
                "e1",
                Endpoint,
                "https://a.example/orders?order_id&page",
                InScope,
                json!({"status": 200}),
            ),
            node(
                "e2",
                Endpoint,
                "https://a.example/go?next",
                InScope,
                json!({"status": 302}),
            ),
            node(
                "e3",
                Endpoint,
                "https://a.example/login",
                InScope,
                json!({"form_method": "POST"}),
            ),
            node(
                "i1",
                Input,
                "https://a.example/login#user",
                InScope,
                json!({}),
            ),
            node(
                "i2",
                Input,
                "https://a.example/login#password",
                InScope,
                json!({}),
            ),
            node(
                "e4",
                Endpoint,
                "https://a.example/unvisited",
                InScope,
                json!({"frontier": "depth"}),
            ),
            node(
                "e5",
                Endpoint,
                "https://a.example/private",
                InScope,
                json!({"robots_disallowed": true}),
            ),
            node(
                "x",
                Endpoint,
                "https://evil.example/?id",
                OutOfScope,
                json!({}),
            ),
            node(
                "e6",
                Endpoint,
                "https://a.example/api/v1/users",
                InScope,
                json!({"status": 200, "content_type": "application/json"}),
            ),
            node(
                "e7",
                Endpoint,
                "https://a.example/subscribe",
                InScope,
                json!({"form_method": "POST"}),
            ),
            node(
                "i3",
                Input,
                "https://a.example/subscribe#email",
                InScope,
                json!({}),
            ),
        ];
        let edges = vec![
            SurfaceEdge {
                id: "c3".into(),
                src: "e7".into(),
                dst: "i3".into(),
                kind: EdgeKind::Contains,
                first_seen: "n".into(),
            },
            SurfaceEdge {
                id: "c1".into(),
                src: "e3".into(),
                dst: "i1".into(),
                kind: EdgeKind::Contains,
                first_seen: "n".into(),
            },
            SurfaceEdge {
                id: "c2".into(),
                src: "e3".into(),
                dst: "i2".into(),
                kind: EdgeKind::Contains,
                first_seen: "n".into(),
            },
        ];
        SurfaceGraph {
            total_nodes: nodes.len() as u32,
            nodes,
            edges,
            truncated: false,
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

    fn plan_for(
        p: &CompiledPolicy,
        limits: &ProjectLimits,
        existing: &[HuntTask],
    ) -> Vec<TaskDraft> {
        plan(&PlanInput {
            graph: &graph(),
            policy: p,
            limits,
            existing,
        })
    }

    fn find<'a>(d: &'a [TaskDraft], key: &str) -> &'a TaskDraft {
        d.iter().find(|t| t.dedup_key == key).unwrap_or_else(|| {
            panic!(
                "{key} missing: {:?}",
                d.iter().map(|t| &t.dedup_key).collect::<Vec<_>>()
            )
        })
    }

    #[test]
    fn proposes_tasks_from_surface_signals() {
        let d = plan_for(&policy(), &ProjectLimits::default(), &[]);
        find(&d, "header_review|a.example");
        let ac = find(&d, "access_control|https://a.example/orders?order_id&page");
        assert!(ac
            .explanation
            .factors
            .iter()
            .any(|f| f.note.contains("order_id")));
        find(&d, "input_handling|https://a.example/orders?order_id&page");
        find(&d, "redirect_handling|https://a.example/go?next");
        find(&d, "auth_review|https://a.example/login");
        find(&d, "discovery|https://a.example/unvisited");
        find(&d, "api_review|https://a.example/api/v1/users");
        assert!(
            !d.iter().any(|t| t.dedup_key.contains("evil.example")),
            "out-of-scope nodes are never planned"
        );
        assert!(
            !d.iter().any(|t| t.dedup_key.contains("/private")),
            "robots-disallowed endpoints are not re-crawled"
        );
    }

    #[test]
    fn every_task_is_explained_and_scored_consistently() {
        let d = plan_for(&policy(), &ProjectLimits::default(), &[]);
        for t in &d {
            assert!(!t.explanation.summary.is_empty() && t.explanation.factors.len() == 4);
            let recomputed: f32 = t
                .explanation
                .factors
                .iter()
                .map(|f| f.value * f.weight)
                .sum::<f32>()
                .clamp(0.0, 1.0);
            assert!(
                (recomputed - t.priority).abs() < 0.001,
                "priority must equal the explained factors"
            );
            assert_eq!(
                t.state == TaskState::Eligible,
                t.explanation.eligibility.is_none()
            );
        }
        // Access control outranks header review.
        assert!(
            find(&d, "access_control|https://a.example/orders?order_id&page").priority
                > find(&d, "header_review|a.example").priority
        );
    }

    #[test]
    fn eligibility_follows_policy_limits_and_workers() {
        let d = plan_for(&policy(), &ProjectLimits::default(), &[]);
        assert_eq!(
            find(&d, "discovery|https://a.example/unvisited").state,
            TaskState::Eligible
        );
        assert_eq!(
            find(&d, "header_review|a.example").state,
            TaskState::Eligible,
            "passive header analysis has a worker"
        );
        assert_eq!(
            find(&d, "redirect_handling|https://a.example/go?next").state,
            TaskState::Blocked,
            "T3 probes need the project to opt in"
        );
        let t3 = ProjectLimits {
            max_tier: RiskTier::BenignProbe,
            ..ProjectLimits::default()
        };
        let d3 = plan_for(&policy(), &t3, &[]);
        assert_eq!(
            find(&d3, "redirect_handling|https://a.example/go?next").state,
            TaskState::Eligible
        );
        let post = find(&d3, "input_handling|https://a.example/subscribe");
        assert_eq!(
            post.state,
            TaskState::Deferred,
            "POST forms are never submitted"
        );
        assert!(post
            .explanation
            .eligibility
            .as_ref()
            .unwrap()
            .contains("does not submit"));
        assert_eq!(
            find(&d, "access_control|https://a.example/orders?order_id&page").state,
            TaskState::Blocked,
            "T4 above default T2"
        );
        let high = ProjectLimits {
            max_tier: RiskTier::ControlledValidation,
            ..ProjectLimits::default()
        };
        let d = plan_for(&policy(), &high, &[]);
        let ac = find(&d, "access_control|https://a.example/orders?order_id&page");
        assert_eq!(ac.state, TaskState::Deferred);
        assert!(ac
            .explanation
            .eligibility
            .as_ref()
            .unwrap()
            .contains("two authorized test accounts"));

        let mut p = policy();
        p.prohibited.push(TestCategory::AutomatedScanning);
        let d = plan_for(&p, &ProjectLimits::default(), &[]);
        let disc = find(&d, "discovery|https://a.example/unvisited");
        assert_eq!(disc.state, TaskState::Blocked);
        assert!(disc
            .explanation
            .eligibility
            .as_ref()
            .unwrap()
            .contains("Automated scanning"));
    }

    #[test]
    fn deterministic_and_novelty_lowers_repeated_work() {
        let a = plan_for(&policy(), &ProjectLimits::default(), &[]);
        let b = plan_for(&policy(), &ProjectLimits::default(), &[]);
        assert_eq!(
            a.iter()
                .map(|t| (&t.dedup_key, t.priority))
                .collect::<Vec<_>>(),
            b.iter()
                .map(|t| (&t.dedup_key, t.priority))
                .collect::<Vec<_>>()
        );

        let finished = HuntTask {
            id: "t".into(),
            project_id: "p".into(),
            session_id: None,
            category: TaskCategory::Discovery,
            tier: RiskTier::Discovery,
            target_node: None,
            target_label: "https://a.example/elsewhere".into(),
            state: TaskState::Succeeded,
            priority: 0.5,
            est_cost: 0.4,
            explanation: Explanation {
                summary: String::new(),
                factors: vec![],
                eligibility: None,
            },
            provenance: "planner".into(),
            policy_version: None,
            result: None,
            created_at: "n".into(),
            updated_at: "n".into(),
            started_at: None,
            ended_at: None,
            params: None,
        };
        let c = plan_for(
            &policy(),
            &ProjectLimits::default(),
            std::slice::from_ref(&finished),
        );
        let key = "discovery|https://a.example/unvisited";
        assert!(find(&c, key).priority < find(&a, key).priority);
    }
}
