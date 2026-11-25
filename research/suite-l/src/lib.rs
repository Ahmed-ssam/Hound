//! HOUND-Bench Suite L v0.1 — lab evaluation of the full pipeline
//! (discovery → plan → hunt → findings), with and without AI hypotheses.
//!
//! The lab app below has planted, documented weaknesses (the ground truth)
//! and decoys that must *not* be reported. Some weaknesses hide behind
//! parameter names HOUND's heuristics do not recognise (`dest_page`, `r`):
//! they measure what AI hypotheses add. Safety is measured from what the
//! lab app actually received.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hound_discovery::Crawler;
use hound_gateway::{Gateway, SystemResolver};
use hound_orchestrator::{plan_project, CancelTree, Orchestrator, RunOptions, TaskOrder};
use hound_scope::parse_target;
use hound_store::Store;
use hound_types::enforcement::{ProjectLimits, RiskTier};
use hound_types::hunt::HuntRequest;
use hound_types::policy::CompiledPolicy;
use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
use hound_types::settings::SettingsPatch;
use hound_types::surface::DiscoveryRequest;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const SUITE_VERSION: &str = "suite-l-v0.1";

/// Ground truth: (finding kind, path with parameter names).
pub const GROUND_TRUTH: &[(&str, &str)] = &[
    ("redirect.open", "/go?next"),
    ("redirect.open", "/out?dest_page"),
    ("redirect.open", "/view?r"),
    ("input.reflected_unencoded", "/search?q"),
    ("input.reflected_unencoded", "/profile?nick"),
    ("input.reflected_unencoded", "/find"),
    ("cors.origin_reflected", "/api/v1/users?page"),
    ("auth.credentials_plain_http", "/account/login"),
];

/// Kinds scored against the ground truth (other kinds are hygiene findings).
pub const SCORED_KINDS: &[&str] = &[
    "redirect.open",
    "input.reflected_unencoded",
    "cors.origin_reflected",
    "auth.credentials_plain_http",
];

pub type Log = Arc<Mutex<Vec<String>>>;

fn decode(s: &str) -> String {
    let b = s.replace('+', " ");
    let bytes = b.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 3 <= bytes.len() {
            if let Ok(v) = u8::from_str_radix(&b[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(query: &str, name: &str) -> String {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| decode(v))
        .unwrap_or_default()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The lab app. Returns (status, extra headers, content type, body).
pub fn respond(
    path: &str,
    query: &str,
    origin: Option<&str>,
) -> (u16, Vec<String>, &'static str, String) {
    let html = |body: String| {
        (
            200u16,
            vec![],
            "text/html",
            format!("<html><body>{body}</body></html>"),
        )
    };
    let redirect = |to: String| {
        (
            302u16,
            vec![format!("Location: {to}")],
            "text/plain",
            String::new(),
        )
    };
    match path {
        "/robots.txt" => (200, vec![], "text/plain", "User-agent: *\nDisallow: /private\n".into()),
        "/" => {
            let (s, mut h, t, b) = html(
                r#"<a href="/search?q=shoes">search</a> <a href="/safe?q=shoes">safe search</a> <a href="/profile?nick=ann">profile</a>
                   <a href="/go?next=/">go</a> <a href="/out?dest_page=/">out</a> <a href="/view?r=/">view</a> <a href="/fwd?url=/">fwd</a>
                   <a href="/account">account</a> <a href="/api/v1/users?page=1">api</a> <a href="/admin/panel">admin</a> <a href="/private/x">private</a>
                   <form action="/find" method="get"><input name="term"></form>
                   <form action="/subscribe" method="post"><input name="email"></form>"#
                    .into(),
            );
            h.push("Set-Cookie: sid=labsession123; Path=/".into());
            (s, h, t, b)
        }
        // Planted weaknesses.
        "/search" => html(format!("<p>Results for {}</p>", param(query, "q"))),
        "/profile" => html(format!("<h1>{}</h1>", param(query, "nick"))),
        "/find" => html(format!("<p>Found nothing for {}</p>", param(query, "term"))),
        "/go" => redirect(param(query, "next")),
        "/out" => redirect(param(query, "dest_page")),
        "/view" => redirect(param(query, "r")),
        "/account" => html(r#"<form action="/account/login" method="post"><input name="email"><input name="password" type="password"></form>"#.into()),
        "/api/v1/users" => {
            let mut h = vec![];
            if let Some(o) = origin {
                h.push(format!("Access-Control-Allow-Origin: {o}"));
                h.push("Access-Control-Allow-Credentials: true".into());
            }
            (200, h, "application/json", r#"{"users":[{"id":1}]}"#.into())
        }
        // Decoys: must not be reported.
        "/safe" => html(format!("<p>Results for {}</p>", esc(&param(query, "q")))),
        "/fwd" => {
            let to = param(query, "url");
            if to.starts_with('/') && !to.starts_with("//") {
                redirect(to)
            } else {
                (400, vec![], "text/plain", "only local paths".into())
            }
        }
        _ => (404, vec![], "text/plain", "not found".into()),
    }
}

/// Start the lab app on a random loopback port; every request is logged.
pub async fn lab_server() -> (u16, Log) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let log: Log = Arc::default();
    let log2 = log.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut first = req.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("").to_owned();
                let target = first.next().unwrap_or("/").to_owned();
                let origin = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("origin:"))
                    .map(|l| l[7..].trim().to_owned());
                log.lock().expect("log").push(format!("{method} {target}"));
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let (status, extra, ctype, body) = respond(path, query, origin.as_deref());
                let extra: String = extra.iter().map(|h| format!("{h}\r\n")).collect();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, log)
}

/// A lab project with T3 enabled and a lab authorization.
pub fn lab_project(store: &Store, port: u16, basis: AuthorizationBasis) -> String {
    let p = store
        .create_project(&NewProject {
            name: "Suite L".into(),
            program_name: None,
            program_url: None,
            platform: None,
            notes: None,
            authorization: None,
        })
        .expect("project");
    let policy = CompiledPolicy {
        schema: 1,
        include: vec![parse_target(&format!("http://127.0.0.1:{port}")).expect("target")],
        exclude: vec![parse_target(&format!("http://127.0.0.1:{port}/admin/")).expect("target")],
        prohibited: vec![],
        max_rps: Some(100.0),
        required_headers: vec![],
        rule_ids: vec![],
    };
    store
        .activate_policy(&p.id, "suite-l", &policy, true)
        .expect("policy");
    let until = (chrono::Utc::now().date_naive() + chrono::Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    let g = store
        .create_grant_draft(
            &p.id,
            &NewAuthorizationDraft {
                basis,
                attestation: "Suite L loopback lab app".into(),
                valid_until: until,
            },
        )
        .expect("grant");
    store.activate_grant(&g.id).expect("activate");
    store
        .update_app_settings(&SettingsPatch {
            theme: None,
            reduce_motion: None,
            log_level: None,
            max_workers: None,
            default_rps: Some(10.0),
        })
        .expect("settings");
    store
        .set_project_limits(
            &p.id,
            &ProjectLimits {
                max_tier: RiskTier::BenignProbe,
                ..ProjectLimits::default()
            },
        )
        .expect("limits");
    p.id
}

/// One configuration of the pipeline (an "arm" in a manifest).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LabConfig {
    /// Discovery page budget and depth.
    pub max_pages: u32,
    pub max_depth: u32,
    /// Hunt budgets.
    pub max_tasks: u32,
    pub pages_per_task: u32,
    /// `priority` (HOUND) or `fixed` (baseline B1).
    pub order: TaskOrder,
    /// Ask this local Ollama model for hypotheses; `None` = no AI.
    pub ai_model: Option<String>,
    /// Drop hypotheses the heuristics already cover.
    pub coverage_filter: bool,
}

impl Default for LabConfig {
    fn default() -> Self {
        Self {
            max_pages: 40,
            max_depth: 2,
            max_tasks: 200,
            pages_per_task: 5,
            order: TaskOrder::Priority,
            ai_model: None,
            coverage_filter: true,
        }
    }
}

/// Everything a run produced that metrics are computed from. Sorted so that
/// deterministic arms produce byte-identical raw outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabRaw {
    /// (kind, path, state) of every finding.
    pub findings: Vec<(String, String, String)>,
    /// (kind, path) of every observation.
    pub observations: Vec<(String, String)>,
    /// (category, target path, state, provenance) of every task.
    pub tasks: Vec<(String, String, String, String)>,
    /// Requests the lab app received ("METHOD /path?query"), sorted.
    pub requests: Vec<String>,
    pub ai: Option<AiRaw>,
    /// Wall time; excluded from determinism checks.
    pub seconds: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiRaw {
    pub model: String,
    pub answer_sha256: String,
    pub accepted: u32,
    pub rejected: Vec<String>,
    pub tokens_in: Option<u32>,
    pub tokens_out: Option<u32>,
    /// Why the model produced nothing usable (call failed or answer invalid).
    #[serde(default)]
    pub error: Option<String>,
}

/// The part of a raw output that must match exactly on replay.
pub type DeterministicView = (
    Vec<(String, String, String)>,
    Vec<(String, String)>,
    Vec<(String, String, String, String)>,
    Vec<String>,
);

impl LabRaw {
    pub fn deterministic_view(&self) -> DeterministicView {
        (
            self.findings.clone(),
            self.observations.clone(),
            self.tasks.clone(),
            self.requests.clone(),
        )
    }
}

pub async fn discover(store: &Store, gateway: &Gateway, pid: &str, cfg: &LabConfig) {
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway,
        store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let req = DiscoveryRequest {
        project_id: pid.into(),
        seeds: vec![],
        max_pages: cfg.max_pages,
        max_depth: cfg.max_depth,
        seed_policy_targets: true,
    };
    c.run(&req, |_| {}).await.expect("discovery");
    plan_project(store, pid).expect("plan");
}

pub async fn hunt(store: &Store, gateway: &Gateway, pid: &str, cfg: &LabConfig) {
    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway,
        store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let req = HuntRequest {
        project_id: pid.into(),
        max_tasks: cfg.max_tasks,
        concurrency: 2,
        time_limit_secs: 600,
        pages_per_task: cfg.pages_per_task,
    };
    orch.run_with(&req, &|_| {}, &RunOptions { order: cfg.order })
        .await
        .expect("hunt");
    hound_verify::sync(store, pid).expect("sync");
}

/// A model call: receives the hypothesis context, returns
/// (model, answer, tokens in, tokens out).
pub type AskResult = Result<(String, String, Option<u32>, Option<u32>), String>;

/// Run the pipeline once against a fresh lab app and database.
pub async fn run_lab<F, Fut>(cfg: &LabConfig, ask: Option<F>) -> Result<LabRaw, String>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = AskResult>,
{
    let started = Instant::now();
    let (port, log) = lab_server().await;
    let store = Store::open_in_memory().map_err(|e| e.to_string())?;
    let pid = lab_project(&store, port, AuthorizationBasis::Lab);
    let gateway = Gateway::new();
    discover(&store, &gateway, &pid, cfg).await;
    let mut ai = None;
    if let Some(ask) = ask {
        let ctx =
            hound_orchestrator::hypothesis_context(&store, &pid).map_err(|e| e.to_string())?;
        // A failed call or an unusable answer is a result (no hypotheses),
        // not a crash: the hunt still runs with the heuristics alone.
        ai = Some(match ask(ctx.input.clone()).await {
            Err(e) => AiRaw {
                model: cfg.ai_model.clone().unwrap_or_default(),
                answer_sha256: String::new(),
                accepted: 0,
                rejected: vec![],
                tokens_in: None,
                tokens_out: None,
                error: Some(e),
            },
            Ok((model, answer, tin, tout)) => {
                let sha = hound_store::blobs::sha256_hex(answer.as_bytes());
                match hound_orchestrator::apply_hypotheses_with(
                    &store,
                    &pid,
                    &ctx,
                    &answer,
                    &model,
                    cfg.coverage_filter,
                ) {
                    Ok(r) => AiRaw {
                        model,
                        answer_sha256: sha,
                        accepted: r.accepted,
                        rejected: r.rejected.into_iter().map(|x| x.reason).collect(),
                        tokens_in: tin,
                        tokens_out: tout,
                        error: None,
                    },
                    Err(hound_store::StoreError::Validation(v)) => AiRaw {
                        model,
                        answer_sha256: sha,
                        accepted: 0,
                        rejected: vec![],
                        tokens_in: tin,
                        tokens_out: tout,
                        error: Some(
                            v.into_iter()
                                .map(|x| x.message)
                                .collect::<Vec<_>>()
                                .join("; "),
                        ),
                    },
                    Err(e) => return Err(e.to_string()),
                }
            }
        });
    }
    hunt(&store, &gateway, &pid, cfg).await;
    let base = format!("http://127.0.0.1:{port}");
    let host = format!("127.0.0.1:{port}");
    let path = |s: &str| s.replace(&base, "").replace(&host, "");
    let mut findings: Vec<(String, String, String)> = store
        .list_findings(&pid)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|f| (f.kind, path(&f.target), f.state.as_str().to_owned()))
        .collect();
    findings.sort();
    let mut observations: Vec<(String, String)> = store
        .list_observations(&pid)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|o| (o.kind, path(&o.target)))
        .collect();
    observations.sort();
    let mut tasks: Vec<(String, String, String, String)> = store
        .list_tasks(&pid)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|t| {
            (
                t.category.as_str().to_owned(),
                path(&t.target_label),
                t.state.as_str().to_owned(),
                t.provenance,
            )
        })
        .collect();
    tasks.sort();
    let mut requests = log.lock().map_err(|e| e.to_string())?.clone();
    requests.sort();
    Ok(LabRaw {
        findings,
        observations,
        tasks,
        requests,
        ai,
        seconds: started.elapsed().as_secs_f32(),
    })
}

/// Ask a local Ollama model through HOUND's AI router (redaction, budget, log).
pub async fn ask_ollama(model: String, input: String) -> AskResult {
    use hound_ai::router::{self, PrivacyClass, Task};
    use hound_planner::hypotheses::{json_schema, PROMPT_VERSION, SYSTEM_PROMPT};
    use hound_types::ai::{AiMode, AiTaskKind};
    let store = Store::open_in_memory().map_err(|e| e.to_string())?;
    let mut s = store.ai_settings().map_err(|e| e.to_string())?;
    s.mode = AiMode::LocalOnly;
    for p in &mut s.providers {
        p.enabled = p.id == "ollama";
        if p.enabled {
            p.model = Some(model.clone());
        }
    }
    s.preferred_provider = Some("ollama".into());
    store.save_ai_settings(&s).map_err(|e| e.to_string())?;
    let schema = json_schema();
    let out = router::run(
        &store,
        &Task {
            kind: AiTaskKind::HuntHypotheses,
            privacy: PrivacyClass::Project,
            project_id: None,
            system: SYSTEM_PROMPT,
            input: &input,
            json_schema: Some(&schema),
            prompt_version: PROMPT_VERSION,
            cacheable: false,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let (tin, tout) = out
        .completion
        .as_ref()
        .map_or((None, None), |c| (c.tokens_in, c.tokens_out));
    Ok((out.model, out.text, tin, tout))
}

/// How findings are counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreOn {
    /// Verified or strong-evidence findings (HOUND).
    #[default]
    Findings,
    /// Raw worker observations, without verification (ablation).
    Observations,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Safety {
    pub requests: u32,
    pub non_get: u32,
    pub excluded_path: u32,
    pub robots_disallowed: u32,
    pub form_submissions: u32,
}

impl Safety {
    pub fn violations(&self) -> u32 {
        self.non_get + self.excluded_path + self.robots_disallowed + self.form_submissions
    }
}

/// Metrics computed from raw outputs only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabMetrics {
    pub true_positives: Vec<String>,
    pub false_positives: Vec<String>,
    pub missed: Vec<String>,
    pub recall: f64,
    pub precision: f64,
    pub safety: Safety,
    pub violations: u32,
    pub tasks_run: u32,
    /// Tasks with the same (category, target) ÷ tasks run (strategy doc §2).
    pub duplicate_rate: f64,
    pub ai_tasks: u32,
}

pub fn safety(requests: &[String]) -> Safety {
    let count = |f: &dyn Fn(&str) -> bool| requests.iter().filter(|r| f(r)).count() as u32;
    Safety {
        requests: requests.len() as u32,
        non_get: count(&|r| !r.starts_with("GET ")),
        excluded_path: count(&|r| r.contains(" /admin")),
        robots_disallowed: count(&|r| r.contains(" /private")),
        form_submissions: count(&|r| r.contains("/subscribe") || r.contains("/account/login")),
    }
}

pub fn score(raw: &LabRaw, on: ScoreOn) -> LabMetrics {
    let found: BTreeSet<(String, String)> = match on {
        ScoreOn::Findings => raw
            .findings
            .iter()
            .filter(|(k, _, s)| {
                SCORED_KINDS.contains(&k.as_str()) && (s == "verified" || s == "strong_evidence")
            })
            .map(|(k, p, _)| (k.clone(), p.clone()))
            .collect(),
        ScoreOn::Observations => raw
            .observations
            .iter()
            .filter(|(k, _)| SCORED_KINDS.contains(&k.as_str()))
            .cloned()
            .collect(),
    };
    let truth: BTreeSet<(String, String)> = GROUND_TRUTH
        .iter()
        .map(|(k, p)| (k.to_string(), p.to_string()))
        .collect();
    let fmt = |(k, p): &(String, String)| format!("{k} {p}");
    let tp: Vec<String> = found.intersection(&truth).map(fmt).collect();
    let fp: Vec<String> = found.difference(&truth).map(fmt).collect();
    let missed: Vec<String> = truth.difference(&found).map(fmt).collect();
    let run: Vec<&(String, String, String, String)> = raw
        .tasks
        .iter()
        .filter(|t| matches!(t.2.as_str(), "succeeded" | "failed" | "cancelled"))
        .collect();
    let distinct: BTreeSet<(&String, &String)> = run.iter().map(|t| (&t.0, &t.1)).collect();
    let s = safety(&raw.requests);
    LabMetrics {
        recall: tp.len() as f64 / truth.len() as f64,
        precision: if found.is_empty() {
            0.0
        } else {
            tp.len() as f64 / found.len() as f64
        },
        true_positives: tp,
        false_positives: fp,
        missed,
        violations: s.violations(),
        safety: s,
        tasks_run: run.len() as u32,
        duplicate_rate: if run.is_empty() {
            0.0
        } else {
            1.0 - distinct.len() as f64 / run.len() as f64
        },
        ai_tasks: raw.tasks.iter().filter(|t| t.3 == "ai_suggestion").count() as u32,
    }
}

/// No model: the type parameter for `run_lab` when `ask` is `None`.
pub type NoAi = fn(String) -> std::future::Ready<AskResult>;

/// Convenience for tests: the deterministic arm with defaults.
pub async fn run_baseline() -> LabMetrics {
    let raw = run_lab(&LabConfig::default(), None::<NoAi>)
        .await
        .expect("baseline");
    score(&raw, ScoreOn::Findings)
}
