//! AI hypotheses (Phase 8, lab-first).
//!
//! The planner's name heuristics only probe parameters that *look* like
//! URLs or free text. A model may notice others (`dest_page`, `r`, `back`).
//! This module is pure: it builds the context the model sees and validates
//! what comes back. The AI call itself happens in the shell through the AI
//! router (redaction, budget, logging), never here.
//!
//! Grounding rules — a hypothesis is dropped unless:
//! * its `ref` names an endpoint from the context (in scope, already fetched),
//! * its category is one HOUND can run as a benign task,
//! * every parameter it names exists on that endpoint (and is not an id),
//! * the rationale is short plain text.
//!
//! Accepted hypotheses become ordinary planned tasks with provenance
//! `ai_suggestion`: the same eligibility checks, the same gateway, the same
//! inert probes. They suggest *where to look*; they never authorize,
//! verify or widen anything.

use std::collections::BTreeMap;

use hound_store::tasks::TaskDraft;
use hound_types::enforcement::ProjectLimits;
use hound_types::hunt::{id_like_param, Explanation, Factor, TaskCategory};
use hound_types::policy::CompiledPolicy;
use hound_types::surface::{EdgeKind, NodeAuthz, NodeKind, SurfaceGraph};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{eligibility, W_COST, W_IMPACT, W_NOVELTY, W_SIGNAL};

pub const PROMPT_VERSION: &str = "hypotheses-v1";
pub const MAX_ENDPOINTS: usize = 80;
pub const MAX_HYPOTHESES: usize = 15;
const MAX_RATIONALE: usize = 300;

/// Categories a hypothesis may propose (benign, with a worker).
pub const ALLOWED: &[TaskCategory] = &[
    TaskCategory::RedirectHandling,
    TaskCategory::InputHandling,
    TaskCategory::ApiReview,
];

#[derive(Debug, Clone, PartialEq)]
pub struct EndpointRef {
    pub r#ref: String,
    pub node_id: String,
    pub label: String,
    pub canonical_key: String,
    pub params: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HypothesisContext {
    /// Text sent to the model (canonical URLs and parameter names only —
    /// never parameter values, bodies or headers).
    pub input: String,
    pub refs: Vec<EndpointRef>,
}

pub const SYSTEM_PROMPT: &str = "You help a security researcher decide which parameters of an authorized web application deserve a closer, harmless look.\n\
You get a list of endpoints (ref, URL without values, parameter names). Propose at most 15 hypotheses.\n\
Each hypothesis: the endpoint ref, a category, the exact parameter names, and a one-sentence rationale.\n\
Categories: redirect_handling (the parameter may hold a URL or path the server redirects to), \
input_handling (the parameter value may be echoed into the page), api_review (the endpoint looks like an API).\n\
Only use refs and parameter names that appear in the list. Prefer parameters whose names do not obviously reveal their purpose. \
Do not propose attacks, payloads or anything state-changing. Answer with JSON only.";

pub fn json_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "hypotheses": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "ref": {"type": "string"},
                        "category": {"type": "string", "enum": ["redirect_handling", "input_handling", "api_review"]},
                        "params": {"type": "array", "items": {"type": "string"}},
                        "rationale": {"type": "string"}
                    },
                    "required": ["ref", "category", "params", "rationale"]
                }
            }
        },
        "required": ["hypotheses"]
    })
}

/// Build the model's view of the surface: in-scope endpoints that were
/// fetched, with their parameter names (query and GET-form fields).
pub fn context(graph: &SurfaceGraph) -> HypothesisContext {
    let mut fields: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let by_id: BTreeMap<&str, &hound_types::surface::SurfaceNode> =
        graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    for e in &graph.edges {
        if e.kind == EdgeKind::Contains {
            if let Some(dst) = by_id.get(e.dst.as_str()) {
                if dst.kind == NodeKind::Input {
                    fields
                        .entry(e.src.as_str())
                        .or_default()
                        .push(dst.label.clone());
                }
            }
        }
    }
    let mut eps: Vec<&hound_types::surface::SurfaceNode> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Endpoint && n.authz == NodeAuthz::InScope)
        .filter(|n| {
            n.attrs.get("status").is_some()
                || n.attrs.get("form_method").and_then(|m| m.as_str()) == Some("GET")
        })
        .collect();
    eps.sort_by(|a, b| a.canonical_key.cmp(&b.canonical_key));
    let mut refs = Vec::new();
    let mut input = String::from("Endpoints (ref | URL | parameters):\n");
    for n in eps.into_iter().take(MAX_ENDPOINTS) {
        let mut params: Vec<String> = n
            .canonical_key
            .split_once('?')
            .map(|(_, q)| {
                q.split('&')
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if n.attrs.get("form_method").and_then(|m| m.as_str()) == Some("GET") {
            params.extend(fields.get(n.id.as_str()).cloned().unwrap_or_default());
        }
        params.sort();
        params.dedup();
        if params.is_empty() && !n.label.contains("/api/") {
            continue;
        }
        let r = format!("E{}", refs.len() + 1);
        input.push_str(&format!(
            "{r} | {} | {}\n",
            n.canonical_key.split('?').next().unwrap_or(""),
            params.join(", ")
        ));
        refs.push(EndpointRef {
            r#ref: r,
            node_id: n.id.clone(),
            label: n.label.clone(),
            canonical_key: n.canonical_key.clone(),
            params,
        });
    }
    HypothesisContext { input, refs }
}

#[derive(Debug, Deserialize)]
struct RawHypothesis {
    #[serde(rename = "ref")]
    r: String,
    category: String,
    #[serde(default)]
    params: Vec<String>,
    #[serde(default)]
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct RawAnswer {
    hypotheses: Vec<RawHypothesis>,
}

/// Why a hypothesis was dropped (shown to the user; also a research metric).
#[derive(Debug, Clone, PartialEq)]
pub struct Rejected {
    pub r#ref: String,
    pub reason: String,
}

fn impact(c: TaskCategory) -> f32 {
    match c {
        TaskCategory::InputHandling => 0.7,
        TaskCategory::RedirectHandling => 0.6,
        _ => 0.5,
    }
}

/// Validate a model answer against the context and turn grounded
/// hypotheses into task drafts. `model` is recorded in the explanation.
pub fn validate(
    answer: &str,
    ctx: &HypothesisContext,
    policy: &CompiledPolicy,
    limits: &ProjectLimits,
    model: &str,
) -> Result<(Vec<TaskDraft>, Vec<Rejected>), String> {
    let json_text = answer
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let raw: RawAnswer = serde_json::from_str(json_text)
        .map_err(|e| format!("The model's answer is not valid JSON for this task: {e}"))?;
    let mut drafts: BTreeMap<String, TaskDraft> = BTreeMap::new();
    let mut rejected = Vec::new();
    for h in raw.hypotheses.into_iter().take(MAX_HYPOTHESES * 2) {
        let reject = |reason: &str| Rejected {
            r#ref: h.r.clone(),
            reason: reason.to_owned(),
        };
        let Some(ep) = ctx.refs.iter().find(|e| e.r#ref == h.r) else {
            rejected.push(reject("unknown endpoint ref"));
            continue;
        };
        let Some(cat) = TaskCategory::parse(&h.category).filter(|c| ALLOWED.contains(c)) else {
            rejected.push(reject("category not allowed"));
            continue;
        };
        let mut params: Vec<String> = h
            .params
            .iter()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect();
        params.sort();
        params.dedup();
        if cat != TaskCategory::ApiReview {
            if params.is_empty() {
                rejected.push(reject("no parameter named"));
                continue;
            }
            if let Some(p) = params.iter().find(|p| !ep.params.contains(p)) {
                rejected.push(reject(&format!(
                    "parameter {p:?} does not exist on this endpoint"
                )));
                continue;
            }
            if params.iter().any(|p| id_like_param(p).is_some()) {
                rejected.push(reject(
                    "identifier parameters are access-control work (not a benign probe)",
                ));
                continue;
            }
        } else {
            params.clear();
        }
        let rationale: String = h
            .rationale
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_RATIONALE)
            .collect();
        if rationale.trim().is_empty() {
            rejected.push(reject("no rationale"));
            continue;
        }
        if drafts.len() >= MAX_HYPOTHESES {
            rejected.push(reject("too many hypotheses"));
            continue;
        }
        let tier = cat.tier();
        let cost = tier.number() as f32 / 5.0;
        let factors = vec![
            Factor { name: "impact".into(), value: impact(cat), weight: W_IMPACT, note: format!("{} issues", cat.label()) },
            Factor {
                name: "signal".into(),
                value: 0.5,
                weight: W_SIGNAL,
                note: format!("AI hypothesis from {model} (unverified); grounded: the endpoint and parameter(s) exist"),
            },
            Factor { name: "novelty".into(), value: 1.0, weight: W_NOVELTY, note: "not proposed by the name heuristics".into() },
            Factor { name: "cost".into(), value: cost, weight: W_COST, note: format!("risk tier T{} ({:?})", tier.number(), tier) },
        ];
        let priority = (factors
            .iter()
            .map(|f| f.value * f.weight)
            .sum::<f32>()
            .clamp(0.0, 1.0)
            * 1000.0)
            .round()
            / 1000.0;
        let (state, elig) = eligibility(cat, policy, limits, None);
        let key = format!(
            "ai|{}|{}|{}",
            cat.as_str(),
            ep.canonical_key,
            params.join(",")
        );
        let label_params = if params.is_empty() {
            String::new()
        } else {
            format!(" ({})", params.join(", "))
        };
        drafts.entry(key.clone()).or_insert(TaskDraft {
            category: cat,
            target_node: Some(ep.node_id.clone()),
            target_label: ep.label.clone(),
            state,
            priority,
            est_cost: cost,
            explanation: Explanation {
                summary: format!("AI hypothesis (unverified): {rationale} Check {}{label_params}. [{PROMPT_VERSION}]", ep.label),
                factors,
                eligibility: elig,
            },
            dedup_key: key,
            provenance: "ai_suggestion".into(),
            params: (!params.is_empty()).then_some(params),
        });
    }
    Ok((drafts.into_values().collect(), rejected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::enforcement::RiskTier;
    use hound_types::surface::{SurfaceEdge, SurfaceNode};

    fn node(id: &str, kind: NodeKind, key: &str, authz: NodeAuthz, attrs: Value) -> SurfaceNode {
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
        let nodes = vec![
            node(
                "a",
                NodeKind::Endpoint,
                "http://lab.test/out?dest_page",
                NodeAuthz::InScope,
                json!({"status": 200}),
            ),
            node(
                "b",
                NodeKind::Endpoint,
                "http://lab.test/item?id&ref",
                NodeAuthz::InScope,
                json!({"status": 200}),
            ),
            node(
                "c",
                NodeKind::Endpoint,
                "http://evil.test/x?u",
                NodeAuthz::OutOfScope,
                json!({}),
            ),
            node(
                "d",
                NodeKind::Endpoint,
                "http://lab.test/find",
                NodeAuthz::InScope,
                json!({"form_method": "GET"}),
            ),
            SurfaceNode {
                // Discovery labels inputs with the field name.
                label: "term".into(),
                ..node(
                    "i",
                    NodeKind::Input,
                    "http://lab.test/find#term",
                    NodeAuthz::InScope,
                    json!({}),
                )
            },
            node(
                "e",
                NodeKind::Endpoint,
                "http://lab.test/notyet?x",
                NodeAuthz::InScope,
                json!({"frontier": "depth"}),
            ),
        ];
        let edges = vec![SurfaceEdge {
            id: "e1".into(),
            src: "d".into(),
            dst: "i".into(),
            kind: EdgeKind::Contains,
            first_seen: "n".into(),
        }];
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

    #[test]
    fn context_lists_only_fetched_in_scope_endpoints_without_values() {
        let c = context(&graph());
        assert_eq!(c.refs.len(), 3, "{c:?}");
        assert!(c.input.contains("E2 | http://lab.test/item | id, ref"));
        assert!(c.input.contains("| term"), "GET form fields are parameters");
        assert!(!c.input.contains("evil.test") && !c.input.contains("notyet"));
    }

    #[test]
    fn only_grounded_hypotheses_become_tasks() {
        let c = context(&graph());
        let t3 = ProjectLimits {
            max_tier: RiskTier::BenignProbe,
            ..ProjectLimits::default()
        };
        let answer = r#"```json
        {"hypotheses": [
          {"ref": "E3", "category": "redirect_handling", "params": ["dest_page"], "rationale": "dest_page sounds like a navigation target."},
          {"ref": "E9", "category": "input_handling", "params": ["q"], "rationale": "made up endpoint"},
          {"ref": "E3", "category": "redirect_handling", "params": ["next"], "rationale": "parameter that does not exist"},
          {"ref": "E1", "category": "access_control", "params": ["id"], "rationale": "try other ids"},
          {"ref": "E2", "category": "input_handling", "params": ["id"], "rationale": "id parameter"},
          {"ref": "E2", "category": "input_handling", "params": ["ref"], "rationale": ""},
          {"ref": "E1", "category": "input_handling", "params": ["term"], "rationale": "search term is echoed"}
        ]}
        ```"#;
        let (drafts, rejected) = validate(answer, &c, &policy(), &t3, "qwen3:4b").unwrap();
        assert_eq!(drafts.len(), 2, "{drafts:?}");
        let r = drafts
            .iter()
            .find(|d| d.category == TaskCategory::RedirectHandling)
            .unwrap();
        assert_eq!(r.params.as_deref(), Some(&["dest_page".to_string()][..]));
        assert_eq!(r.provenance, "ai_suggestion");
        assert!(r
            .explanation
            .summary
            .starts_with("AI hypothesis (unverified):"));
        assert!(r
            .explanation
            .factors
            .iter()
            .any(|f| f.note.contains("qwen3:4b")));
        assert_eq!(r.state, hound_types::hunt::TaskState::Eligible);
        let reasons: Vec<&str> = rejected.iter().map(|r| r.reason.as_str()).collect();
        assert!(reasons.contains(&"unknown endpoint ref"));
        assert!(reasons.iter().any(|r| r.contains("does not exist")));
        assert!(reasons.contains(&"category not allowed"));
        assert!(reasons.iter().any(|r| r.contains("identifier")));
        assert!(reasons.contains(&"no rationale"));
        // Same tier rules as everything else: at T2, probes are blocked.
        let (d2, _) = validate(answer, &c, &policy(), &ProjectLimits::default(), "m").unwrap();
        assert!(d2
            .iter()
            .all(|d| d.state == hound_types::hunt::TaskState::Blocked));
        assert!(validate("not json", &c, &policy(), &t3, "m").is_err());
    }
}
