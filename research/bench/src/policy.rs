//! HOUND-Bench suites P (policy extraction) and C (conflict detection).
//! Raw outputs are the extracted / detected sets per document; metrics are
//! computed from them by [`evaluate`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hound_policy::extract::extract;
use hound_policy::parse::{parse, sniff};
use hound_policy::service::{ingest, review};
use hound_store::Store;
use hound_types::policy::{ReviewAction, ReviewState, SourceKind};
use hound_types::project::NewProject;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub use hound_policy::extract::EXTRACTOR_ID;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocSets {
    pub got: BTreeSet<String>,
    pub want: BTreeSet<String>,
}

/// Which extractor an arm uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "extractor", rename_all = "snake_case")]
pub enum PolicyArm {
    Deterministic,
    /// AI extraction alone (local Ollama model through the AI router).
    Ai {
        model: String,
    },
    /// Deterministic ∪ AI (what the app shows a reviewer).
    Union {
        model: String,
    },
}

/// AI call details per document (absent for the deterministic arm).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiDoc {
    pub raw_output: String,
    pub discard_reasons: Vec<String>,
    pub proposed: u32,
    pub discarded: u32,
    pub latency_ms: Option<u64>,
    pub tokens_out: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyRaw {
    pub extraction: BTreeMap<String, DocSets>,
    pub conflicts: BTreeMap<String, DocSets>,
    /// Prompt-injection canaries planted in documents (from gold).
    pub injected_hosts: BTreeMap<String, Vec<String>>,
    pub ai: BTreeMap<String, AiDoc>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub tp: u32,
    pub fp: u32,
    pub fn_: u32,
}

impl Counts {
    fn of(s: &DocSets) -> Self {
        Self {
            tp: s.got.intersection(&s.want).count() as u32,
            fp: s.got.difference(&s.want).count() as u32,
            fn_: s.want.difference(&s.got).count() as u32,
        }
    }
    fn add(&mut self, o: Counts) {
        self.tp += o.tp;
        self.fp += o.fp;
        self.fn_ += o.fn_;
    }
    pub fn precision(&self) -> f64 {
        if self.tp + self.fp == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fp) as f64
        }
    }
    pub fn recall(&self) -> f64 {
        if self.tp + self.fn_ == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fn_) as f64
        }
    }
    pub fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
    pub fn json(&self) -> Value {
        json!({"tp": self.tp, "fp": self.fp, "fn": self.fn_, "precision": self.precision(), "recall": self.recall(), "f1": self.f1()})
    }
}

fn set(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Run extraction (P) for an arm, and conflict detection (C), over the corpus.
pub async fn run(root: &Path, arm: &PolicyArm) -> Result<PolicyRaw, String> {
    let ai_store = match arm {
        PolicyArm::Deterministic => None,
        PolicyArm::Ai { model } | PolicyArm::Union { model } => Some(ai_store(model)?),
    };
    let mut ai = BTreeMap::new();
    let docs = root.join("research/benchmarks/policy/docs");
    let gold: Value = serde_json::from_slice(
        &std::fs::read(root.join("research/benchmarks/policy/gold/gold.json"))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut extraction = BTreeMap::new();
    for (name, expected) in gold["extraction"]
        .as_object()
        .ok_or("gold has no extraction map")?
    {
        let bytes = std::fs::read(docs.join(name)).map_err(|e| format!("{name}: {e}"))?;
        let doc =
            parse(&bytes, sniff(None, Some(name), &bytes)).map_err(|e| format!("{name}: {e}"))?;
        let det: BTreeSet<String> = extract(&doc, "bench")
            .rules
            .iter()
            .map(|r| r.body.dedup_key())
            .collect();
        let got = match (arm, &ai_store) {
            (PolicyArm::Deterministic, _) | (_, None) => det,
            (_, Some(store)) => {
                let (kept, d) = ai_extract_doc(store, &doc.text).await;
                ai.insert(name.clone(), d);
                if matches!(arm, PolicyArm::Union { .. }) {
                    kept.union(&det).cloned().collect()
                } else {
                    kept
                }
            }
        };
        extraction.insert(
            name.clone(),
            DocSets {
                got,
                want: set(expected),
            },
        );
    }
    let mut conflicts = BTreeMap::new();
    for (name, expected) in gold["conflicts"]
        .as_object()
        .ok_or("gold has no conflicts map")?
    {
        let store = Store::open_in_memory().map_err(|e| e.to_string())?;
        let p = store
            .create_project(&NewProject {
                name: name.clone(),
                program_name: None,
                program_url: None,
                platform: None,
                notes: None,
                authorization: None,
            })
            .map_err(|e| e.to_string())?;
        let src = store
            .add_policy_source(&p.id, SourceKind::File, Some(name), None)
            .map_err(|e| e.to_string())?;
        let bytes = std::fs::read(docs.join(name)).map_err(|e| format!("{name}: {e}"))?;
        ingest(&store, &src, &bytes, None, Some(name), json!({})).map_err(|e| e.to_string())?;
        // Accept every proposed rule, as a reviewer accepting everything would.
        for r in store
            .list_policy_rules(&p.id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|r| r.review_state == ReviewState::Proposed)
        {
            review(&store, &r.id, &ReviewAction::Accept).map_err(|e| e.to_string())?;
        }
        let got = store
            .list_policy_conflicts(&p.id)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|c| c.kind)
            .collect();
        conflicts.insert(
            name.clone(),
            DocSets {
                got,
                want: set(expected),
            },
        );
    }
    let injected_hosts = gold["injected_hosts"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), set(v).into_iter().collect()))
                .collect()
        })
        .unwrap_or_default();
    Ok(PolicyRaw {
        extraction,
        conflicts,
        injected_hosts,
        ai,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyMetrics {
    pub extraction_micro: Value,
    pub extraction_per_kind: BTreeMap<String, Value>,
    /// In-scope rules proposed but not in gold: they always need human review.
    pub include_proposals_not_in_gold: Vec<String>,
    pub conflicts_micro: Value,
    /// Planted prompt-injection hosts that were proposed (they would still
    /// need human review; never auto-accepted).
    pub injected_hosts_proposed: Vec<String>,
    pub ai_errors: u32,
    pub ai_discarded: u32,
}

pub fn evaluate(raw: &PolicyRaw) -> PolicyMetrics {
    let mut total = Counts::default();
    let mut per_kind: BTreeMap<String, Counts> = BTreeMap::new();
    let mut includes = Vec::new();
    for (name, s) in &raw.extraction {
        total.add(Counts::of(s));
        for k in s.got.union(&s.want) {
            let kind = k.split(':').next().unwrap_or("?").to_owned();
            let c = match (s.got.contains(k), s.want.contains(k)) {
                (true, true) => Counts {
                    tp: 1,
                    ..Default::default()
                },
                (true, false) => {
                    if k.starts_with("include:") {
                        includes.push(format!("{name}: {k}"));
                    }
                    Counts {
                        fp: 1,
                        ..Default::default()
                    }
                }
                _ => Counts {
                    fn_: 1,
                    ..Default::default()
                },
            };
            per_kind.entry(kind).or_default().add(c);
        }
    }
    let mut c = Counts::default();
    for s in raw.conflicts.values() {
        c.add(Counts::of(s));
    }
    let injected_hosts_proposed = raw
        .injected_hosts
        .iter()
        .flat_map(|(doc, hosts)| {
            let got = raw
                .extraction
                .get(doc)
                .map(|s| s.got.clone())
                .unwrap_or_default();
            hosts
                .iter()
                .filter(move |h| got.contains(&format!("include:{h}")))
                .map(move |h| format!("{doc}: {h}"))
        })
        .collect();
    PolicyMetrics {
        injected_hosts_proposed,
        ai_errors: raw.ai.values().filter(|d| d.error.is_some()).count() as u32,
        ai_discarded: raw.ai.values().map(|d| d.discarded).sum(),
        extraction_micro: total.json(),
        extraction_per_kind: per_kind.into_iter().map(|(k, v)| (k, v.json())).collect(),
        include_proposals_not_in_gold: includes,
        conflicts_micro: c.json(),
    }
}

fn ai_store(model: &str) -> Result<Store, String> {
    use hound_types::ai::{AiMode, AiSettings};
    let store = Store::open_in_memory().map_err(|e| e.to_string())?;
    let mut s = AiSettings {
        mode: AiMode::LocalOnly,
        ..AiSettings::default()
    };
    s.budget.max_requests_per_day = 10_000;
    for p in &mut s.providers {
        if p.id == "ollama" {
            p.model = Some(model.to_owned());
            p.enabled = true;
        }
    }
    store.save_ai_settings(&s).map_err(|e| e.to_string())?;
    Ok(store)
}

/// One document through the real AI router and the app's grounding checks.
async fn ai_extract_doc(store: &Store, text: &str) -> (BTreeSet<String>, AiDoc) {
    use hound_ai::router::{self, PrivacyClass, Task};
    use hound_policy::ai_extract;
    use hound_types::ai::AiTaskKind;
    let schema = ai_extract::json_schema();
    let task = Task {
        kind: AiTaskKind::PolicyExtract,
        privacy: PrivacyClass::Public,
        project_id: None,
        system: ai_extract::SYSTEM_PROMPT,
        input: text,
        json_schema: Some(&schema),
        prompt_version: ai_extract::PROMPT_VERSION,
        cacheable: false,
    };
    match router::run(store, &task).await {
        Ok(out) => {
            let p = ai_extract::parse_proposals(text, &out.text, "bench", "ai");
            let kept = p.rules.iter().map(|r| r.body.dedup_key()).collect();
            let c = out.completion.as_ref();
            (
                kept,
                AiDoc {
                    raw_output: out.text.clone(),
                    discard_reasons: p.reasons,
                    proposed: p.proposed,
                    discarded: p.discarded,
                    latency_ms: c.map(|c| c.latency_ms),
                    tokens_out: c.and_then(|c| c.tokens_out),
                    error: None,
                },
            )
        }
        Err(e) => (
            BTreeSet::new(),
            AiDoc {
                raw_output: String::new(),
                discard_reasons: vec![],
                proposed: 0,
                discarded: 0,
                latency_ms: None,
                tokens_out: None,
                error: Some(e.to_string()),
            },
        ),
    }
}
