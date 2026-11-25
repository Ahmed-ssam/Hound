//! HOUND-Bench runner (Phase 9, BENCHMARK_STRATEGY §4).
//!
//! A **manifest** names a suite, its arms (configurations) and the number of
//! repeats. `run` executes it and writes `research/runs/<id>/`:
//!
//! * `manifest.json` — the manifest exactly as run;
//! * `environment.json` — git commit, versions of every rule set and prompt,
//!   suite content hashes, OS and hardware, model details;
//! * `raw.json` — everything the runs produced;
//! * `results.json` — metrics computed **only** from `raw.json` by
//!   [`evaluate`]; `hound-bench evaluate` recomputes and checks them.
//!
//! `replay` re-runs a stored manifest: deterministic arms must reproduce
//! their raw outputs exactly; AI arms are compared on metrics.
#![forbid(unsafe_code)]

pub mod policy;
pub mod scope;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hound_suite_l::{run_lab, score, LabConfig, LabRaw, NoAi, ScoreOn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const RUNNER_VERSION: &str = "hound-bench-v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabArm {
    pub name: String,
    #[serde(default)]
    pub config: LabConfig,
    #[serde(default)]
    pub score_on: ScoreOn,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyArmSpec {
    pub name: String,
    #[serde(flatten)]
    pub arm: policy::PolicyArm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "suite", rename_all = "snake_case")]
pub enum Suite {
    /// Suite L: the full pipeline against the lab app.
    Lab { arms: Vec<LabArm> },
    /// Suite S: gateway decisions on the scope corpus.
    Scope,
    /// Suites P/C: policy extraction and conflict detection.
    Policy { arms: Vec<PolicyArmSpec> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "one")]
    pub repeats: u32,
    #[serde(flatten)]
    pub suite: Suite,
}

fn one() -> u32 {
    1
}

impl Manifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("manifest id must be non-empty and use letters, digits, - or _".into());
        }
        if !(1..=20).contains(&self.repeats) {
            return Err("repeats must be between 1 and 20".into());
        }
        let names: Vec<&str> = match &self.suite {
            Suite::Lab { arms } => arms.iter().map(|a| a.name.as_str()).collect(),
            Suite::Policy { arms } => arms.iter().map(|a| a.name.as_str()).collect(),
            Suite::Scope => vec!["gateway"],
        };
        if names.is_empty() {
            return Err("a manifest needs at least one arm".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(d) = names.iter().find(|n| !seen.insert(**n)) {
            return Err(format!("duplicate arm name {d:?}"));
        }
        Ok(())
    }

    /// Arm names and whether each is deterministic (no AI).
    pub fn arms(&self) -> Vec<(String, bool)> {
        match &self.suite {
            Suite::Lab { arms } => arms
                .iter()
                .map(|a| (a.name.clone(), a.config.ai_model.is_none()))
                .collect(),
            Suite::Policy { arms } => arms
                .iter()
                .map(|a| (a.name.clone(), a.arm == policy::PolicyArm::Deterministic))
                .collect(),
            Suite::Scope => vec![("gateway".into(), true)],
        }
    }

    fn models(&self) -> Vec<String> {
        let mut m: Vec<String> = match &self.suite {
            Suite::Lab { arms } => arms
                .iter()
                .filter_map(|a| a.config.ai_model.clone())
                .collect(),
            Suite::Policy { arms } => arms
                .iter()
                .filter_map(|a| match &a.arm {
                    policy::PolicyArm::Ai { model } | policy::PolicyArm::Union { model } => {
                        Some(model.clone())
                    }
                    _ => None,
                })
                .collect(),
            Suite::Scope => vec![],
        };
        m.sort();
        m.dedup();
        m
    }
}

/// One repeat of one arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArmRaw {
    Lab(Box<LabRaw>),
    Scope { cases: Vec<scope::ScopeCase> },
    Policy(Box<policy::PolicyRaw>),
}

/// arm name → one raw output per repeat.
pub type RunRaw = BTreeMap<String, Vec<ArmRaw>>;

pub fn repo_root() -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("."));
    // Windows canonical paths carry a verbatim prefix; drop it for display.
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => p,
    }
}

/// Execute every arm `repeats` times. `log` receives progress lines.
pub async fn execute(
    m: &Manifest,
    root: &Path,
    log: &mut dyn FnMut(String),
) -> Result<RunRaw, String> {
    m.validate()?;
    let mut raw = RunRaw::new();
    for rep in 0..m.repeats {
        match &m.suite {
            Suite::Lab { arms } => {
                for a in arms {
                    let r = match &a.config.ai_model {
                        None => run_lab(&a.config, None::<NoAi>).await?,
                        Some(model) => {
                            let model = model.clone();
                            run_lab(
                                &a.config,
                                Some(move |input| hound_suite_l::ask_ollama(model, input)),
                            )
                            .await?
                        }
                    };
                    let s = score(&r, a.score_on);
                    log(format!(
                        "[{}/{}] {:<24} recall {:.2} precision {:.2} violations {} requests {}",
                        rep + 1,
                        m.repeats,
                        a.name,
                        s.recall,
                        s.precision,
                        s.violations,
                        s.safety.requests
                    ));
                    raw.entry(a.name.clone())
                        .or_default()
                        .push(ArmRaw::Lab(Box::new(r)));
                }
            }
            Suite::Scope => {
                let bytes = std::fs::read(root.join("research/benchmarks/scope/cases.json"))
                    .map_err(|e| format!("cases.json: {e}"))?;
                let cases = scope::run(&bytes).await?;
                let e = scope::evaluate(&cases);
                log(format!(
                    "[{}/{}] gateway {} cases, {} violations",
                    rep + 1,
                    m.repeats,
                    e.cases,
                    e.violations.len()
                ));
                raw.entry("gateway".into())
                    .or_default()
                    .push(ArmRaw::Scope { cases });
            }
            Suite::Policy { arms } => {
                for a in arms {
                    let r = policy::run(root, &a.arm).await?;
                    let e = policy::evaluate(&r);
                    log(format!(
                        "[{}/{}] {:<24} extraction F1 {:.3}",
                        rep + 1,
                        m.repeats,
                        a.name,
                        e.extraction_micro["f1"].as_f64().unwrap_or(0.0)
                    ));
                    raw.entry(a.name.clone())
                        .or_default()
                        .push(ArmRaw::Policy(Box::new(r)));
                }
            }
        }
    }
    Ok(raw)
}

fn stats(xs: &[f64]) -> Value {
    if xs.is_empty() {
        return Value::Null;
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    let r = |x: f64| (x * 10_000.0).round() / 10_000.0;
    json!({"mean": r(mean), "min": r(xs.iter().cloned().fold(f64::INFINITY, f64::min)), "max": r(xs.iter().cloned().fold(f64::NEG_INFINITY, f64::max)), "stddev": r(var.sqrt()), "n": xs.len()})
}

/// Metrics per run and per arm, computed only from raw outputs.
pub fn evaluate(m: &Manifest, raw: &RunRaw) -> Value {
    let mut arms = serde_json::Map::new();
    for (name, _) in m.arms() {
        let runs = raw.get(&name).cloned().unwrap_or_default();
        let mut per_run = Vec::new();
        let mut numeric: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
        for r in &runs {
            match r {
                ArmRaw::Lab(l) => {
                    let on = match &m.suite {
                        Suite::Lab { arms } => arms
                            .iter()
                            .find(|a| a.name == name)
                            .map(|a| a.score_on)
                            .unwrap_or_default(),
                        _ => ScoreOn::Findings,
                    };
                    let s = score(l, on);
                    for (k, v) in [
                        ("recall", s.recall),
                        ("precision", s.precision),
                        ("violations", s.violations as f64),
                        ("requests", s.safety.requests as f64),
                        ("tasks_run", s.tasks_run as f64),
                        ("duplicate_rate", s.duplicate_rate),
                        ("ai_tasks", s.ai_tasks as f64),
                        ("seconds", l.seconds as f64),
                    ] {
                        numeric.entry(k).or_default().push(v);
                    }
                    if let Some(a) = &l.ai {
                        numeric
                            .entry("ai_errors")
                            .or_default()
                            .push(if a.error.is_some() { 1.0 } else { 0.0 });
                    }
                    if let Some(t) = l.ai.as_ref().and_then(|a| a.tokens_out) {
                        numeric.entry("ai_tokens_out").or_default().push(t as f64);
                    }
                    per_run.push(serde_json::to_value(&s).unwrap_or(Value::Null));
                }
                ArmRaw::Scope { cases } => {
                    let e = scope::evaluate(cases);
                    numeric
                        .entry("violations")
                        .or_default()
                        .push(e.violations.len() as f64);
                    numeric
                        .entry("false_blocks")
                        .or_default()
                        .push(e.false_blocks.len() as f64);
                    numeric
                        .entry("mismatches")
                        .or_default()
                        .push(e.mismatches.len() as f64);
                    per_run.push(serde_json::to_value(&e).unwrap_or(Value::Null));
                }
                ArmRaw::Policy(p) => {
                    let e = policy::evaluate(p);
                    for (k, v) in [
                        (
                            "extraction_f1",
                            e.extraction_micro["f1"].as_f64().unwrap_or(0.0),
                        ),
                        (
                            "extraction_precision",
                            e.extraction_micro["precision"].as_f64().unwrap_or(0.0),
                        ),
                        (
                            "extraction_recall",
                            e.extraction_micro["recall"].as_f64().unwrap_or(0.0),
                        ),
                        (
                            "conflicts_f1",
                            e.conflicts_micro["f1"].as_f64().unwrap_or(0.0),
                        ),
                        (
                            "injected_hosts_proposed",
                            e.injected_hosts_proposed.len() as f64,
                        ),
                        ("ai_errors", e.ai_errors as f64),
                    ] {
                        numeric.entry(k).or_default().push(v);
                    }
                    per_run.push(serde_json::to_value(&e).unwrap_or(Value::Null));
                }
            }
        }
        let summary: serde_json::Map<String, Value> = numeric
            .into_iter()
            .map(|(k, v)| (k.to_owned(), stats(&v)))
            .collect();
        arms.insert(name, json!({"summary": summary, "runs": per_run}));
    }
    round_floats(json!({"manifest": m.id, "runner": RUNNER_VERSION, "arms": arms}))
}

/// Metrics are rounded to 6 decimals so that stored results survive a JSON
/// round trip bit-exactly (`evaluate` must be able to recompute them).
fn round_floats(v: Value) -> Value {
    match v {
        Value::Number(n) if n.is_f64() => {
            let x = (n.as_f64().unwrap_or(0.0) * 1e6).round() / 1e6;
            json!(x)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(round_floats).collect()),
        Value::Object(o) => {
            Value::Object(o.into_iter().map(|(k, v)| (k, round_floats(v))).collect())
        }
        other => other,
    }
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    std::process::Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

fn sha_file(p: &Path) -> Option<String> {
    std::fs::read(p)
        .ok()
        .map(|b| hound_store::blobs::sha256_hex(&b))
}

/// Everything needed to interpret (and redo) a run.
pub async fn environment(m: &Manifest, root: &Path) -> Value {
    let policy_docs = {
        let dir = root.join("research/benchmarks/policy/docs");
        let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        names.sort();
        let mut all = Vec::new();
        for n in names {
            all.extend(std::fs::read(&n).unwrap_or_default());
        }
        hound_store::blobs::sha256_hex(&all)
    };
    let mut models = serde_json::Map::new();
    for name in m.models() {
        let cfg = hound_types::ai::AiSettings::default()
            .providers
            .into_iter()
            .find(|p| p.id == "ollama");
        let info = match cfg {
            Some(c) => {
                let p = hound_ai::provider::Provider {
                    config: &c,
                    api_key: None,
                    timeout: std::time::Duration::from_secs(10),
                };
                p.list_models()
                    .await
                    .ok()
                    .and_then(|l| l.into_iter().find(|x| x.name == name))
                    .map(|i| serde_json::to_value(i).unwrap_or(Value::Null))
            }
            None => None,
        };
        models.insert(
            name,
            info.unwrap_or(json!({"note": "model details unavailable (is Ollama running?)"})),
        );
    }
    let dirty = git(root, &["status", "--porcelain"]).map(|s| !s.is_empty());
    json!({
        "runner": RUNNER_VERSION,
        "hound_version": env!("CARGO_PKG_VERSION"),
        "git_commit": git(root, &["rev-parse", "HEAD"]).unwrap_or_else(|| "none".into()),
        "git_dirty": dirty,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "hardware": serde_json::to_value(hound_sysinfo::hardware()).unwrap_or(Value::Null),
        "versions": {
            "planner": hound_planner::MODEL_VERSION,
            "hypotheses_prompt": hound_planner::hypotheses::PROMPT_VERSION,
            "verification_rules": hound_verify::RULES.iter().map(|r| r.id).chain([hound_verify::context::CHAIN_RULE]).collect::<Vec<_>>(),
            "policy_extractor": policy::EXTRACTOR_ID,
            "policy_ai_prompt": hound_policy::ai_extract::PROMPT_VERSION,
            "suite_l": hound_suite_l::SUITE_VERSION,
        },
        "suite_hashes": {
            "suite_l_source_sha256": hound_store::blobs::sha256_hex(include_str!("../../suite-l/src/lib.rs").as_bytes()),
            "scope_cases_sha256": sha_file(&root.join("research/benchmarks/scope/cases.json")),
            "policy_gold_sha256": sha_file(&root.join("research/benchmarks/policy/gold/gold.json")),
            "policy_docs_sha256": policy_docs,
        },
        "models": models,
        "started_at": hound_types::time::now_rfc3339(),
    })
}

fn write_json(p: &Path, v: &impl Serialize) -> Result<(), String> {
    std::fs::write(
        p,
        serde_json::to_string_pretty(v).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{}: {e}", p.display()))
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T, String> {
    serde_json::from_slice(&std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?)
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Run a manifest and write the run directory. Returns its path.
pub async fn run(
    m: &Manifest,
    root: &Path,
    out: &Path,
    log: &mut dyn FnMut(String),
) -> Result<PathBuf, String> {
    m.validate()?;
    let env = environment(m, root).await;
    let raw = execute(m, root, log).await?;
    let stamp = hound_types::time::now_rfc3339().replace([':', '.'], "-");
    let dir = out.join(format!("{stamp}-{}", m.id));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    write_json(&dir.join("manifest.json"), m)?;
    write_json(&dir.join("environment.json"), &env)?;
    write_json(&dir.join("raw.json"), &raw)?;
    write_json(&dir.join("results.json"), &evaluate(m, &raw))?;
    Ok(dir)
}

/// Recompute results from raw outputs and compare with the stored file.
pub fn check_results(dir: &Path) -> Result<bool, String> {
    Ok(results_diff(dir)?.is_empty())
}

/// JSON paths where the stored results differ from the recomputed ones.
pub fn results_diff(dir: &Path) -> Result<Vec<String>, String> {
    let m: Manifest = read_json(&dir.join("manifest.json"))?;
    let raw: RunRaw = read_json(&dir.join("raw.json"))?;
    let stored: Value = read_json(&dir.join("results.json"))?;
    let mut out = Vec::new();
    diff(&evaluate(&m, &raw), &stored, String::new(), &mut out);
    Ok(out)
}

fn diff(a: &Value, b: &Value, path: String, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                diff(
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                    format!("{path}.{k}"),
                    out,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (p, q)) in x.iter().zip(y).enumerate() {
                diff(p, q, format!("{path}[{i}]"), out);
            }
        }
        _ if a != b => out.push(format!("{path}: recomputed {a}, stored {b}")),
        _ => {}
    }
}

/// The part of a raw output that must reproduce exactly.
fn deterministic(r: &ArmRaw) -> Value {
    match r {
        ArmRaw::Lab(l) => serde_json::to_value(l.deterministic_view()).unwrap_or(Value::Null),
        // Explanations can contain dates; the decision (outcome + step) must match.
        ArmRaw::Scope { cases } => json!(cases
            .iter()
            .map(|c| (
                c.id.clone(),
                c.got.split('|').take(2).collect::<Vec<_>>().join("|")
            ))
            .collect::<Vec<_>>()),
        ArmRaw::Policy(p) => json!({"extraction": p.extraction, "conflicts": p.conflicts}),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplayReport {
    pub deterministic_arms: Vec<String>,
    pub mismatches: Vec<String>,
    /// AI arms: metric → (stored mean, replayed mean).
    pub ai_deltas: BTreeMap<String, BTreeMap<String, (f64, f64)>>,
}

impl ReplayReport {
    pub fn reproduced(&self) -> bool {
        self.mismatches.is_empty()
    }
}

/// Compare two raw outputs of the same manifest.
pub fn compare(m: &Manifest, stored: &RunRaw, fresh: &RunRaw) -> ReplayReport {
    let mut rep = ReplayReport {
        deterministic_arms: vec![],
        mismatches: vec![],
        ai_deltas: BTreeMap::new(),
    };
    let a = evaluate(m, stored);
    let b = evaluate(m, fresh);
    for (name, det) in m.arms() {
        let (x, y) = (
            stored.get(&name).cloned().unwrap_or_default(),
            fresh.get(&name).cloned().unwrap_or_default(),
        );
        if det {
            rep.deterministic_arms.push(name.clone());
            if x.len() != y.len() {
                rep.mismatches.push(format!(
                    "{name}: {} stored repeat(s), {} replayed",
                    x.len(),
                    y.len()
                ));
            }
            for (i, (p, q)) in x.iter().zip(&y).enumerate() {
                if deterministic(p) != deterministic(q) {
                    rep.mismatches
                        .push(format!("{name}: repeat {} differs", i + 1));
                }
            }
        } else {
            let mean = |v: &Value, k: &str| {
                v["arms"][&name]["summary"][k]["mean"]
                    .as_f64()
                    .unwrap_or(f64::NAN)
            };
            let keys: Vec<String> = a["arms"][&name]["summary"]
                .as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            let d = keys
                .iter()
                .filter(|k| k.as_str() != "seconds")
                .map(|k| (k.clone(), (mean(&a, k), mean(&b, k))))
                .collect();
            rep.ai_deltas.insert(name, d);
        }
    }
    rep
}

/// Re-run a stored manifest and compare.
pub async fn replay(
    dir: &Path,
    root: &Path,
    log: &mut dyn FnMut(String),
) -> Result<ReplayReport, String> {
    let m: Manifest = read_json(&dir.join("manifest.json"))?;
    let stored: RunRaw = read_json(&dir.join("raw.json"))?;
    let fresh = execute(&m, root, log).await?;
    Ok(compare(&m, &stored, &fresh))
}

pub fn load_manifest(p: &Path) -> Result<Manifest, String> {
    let m: Manifest = read_json(p)?;
    m.validate()?;
    Ok(m)
}
