//! Phase 6 exit criteria: analysis workers pass gateway tests against a real
//! loopback lab app, and lab runs are reproducible. The lab server records
//! every request (method + target), so the tests assert what was actually
//! sent — never a POST, never an excluded path, never an out-of-tier probe.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use hound_discovery::Crawler;
use hound_gateway::{Gateway, SystemResolver};
use hound_orchestrator::{plan_project, CancelTree, Orchestrator};
use hound_scope::parse_target;
use hound_store::Store;
use hound_types::enforcement::{ProjectLimits, RiskTier};
use hound_types::hunt::{HuntRequest, Severity, TaskCategory, TaskState};
use hound_types::policy::CompiledPolicy;
use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
use hound_types::settings::SettingsPatch;
use hound_types::surface::DiscoveryRequest;
use hound_workers::{Stop, Worker};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Log = Arc<Mutex<Vec<String>>>;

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

/// A deliberately weak lab app. Returns (status, extra headers, content type, body).
fn respond(
    path: &str,
    query: &str,
    origin: Option<&str>,
) -> (u16, Vec<String>, &'static str, String) {
    let html = |body: String| {
        (
            200,
            vec![],
            "text/html",
            format!("<html><body>{body}</body></html>"),
        )
    };
    match path {
        "/robots.txt" => (200, vec![], "text/plain", "User-agent: *\nAllow: /\n".into()),
        "/" => {
            let (s, mut h, t, b) = html(
                r#"<a href="/search?q=hello">search</a> <a href="/safe?q=hello">safe</a> <a href="/go?next=/">go</a>
                   <a href="/account">account</a> <a href="/api/v1/users?page=1">api</a> <a href="/admin/panel">admin</a>
                   <form action="/subscribe" method="post"><input name="email"></form>"#
                    .into(),
            );
            h.push("Server: LabServer/2.4.1".into());
            h.push("Set-Cookie: sid=s3cr3tvalue; Path=/".into());
            (s, h, t, b)
        }
        "/search" => html(format!("<p>Results for {}</p>", param(query, "q"))),
        "/safe" => html(format!("<p>Results for {}</p>", esc(&param(query, "q")))),
        "/go" => (302, vec![format!("Location: {}", param(query, "next"))], "text/plain", String::new()),
        "/account" => html(r#"<form action="/account/login" method="post"><input name="email"><input name="password" type="password"></form>"#.into()),
        "/api/v1/users" => {
            let mut h = vec![];
            if let Some(o) = origin {
                h.push(format!("Access-Control-Allow-Origin: {o}"));
                h.push("Access-Control-Allow-Credentials: true".into());
            }
            (200, h, "application/json", r#"{"users":[{"id":1}]}"#.into())
        }
        _ => (404, vec![], "text/plain", "not found".into()),
    }
}

async fn lab_server() -> (u16, Log) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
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
                log.lock().unwrap().push(format!("{method} {target}"));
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

fn lab_project(dir: &std::path::Path, port: u16, max_tier: RiskTier) -> (Store, String) {
    let s = Store::open(&dir.join("lab.db")).unwrap();
    let p = s
        .create_project(&NewProject {
            name: "Lab".into(),
            program_name: None,
            program_url: None,
            platform: None,
            notes: None,
            authorization: None,
        })
        .unwrap();
    let policy = CompiledPolicy {
        schema: 1,
        include: vec![parse_target(&format!("http://127.0.0.1:{port}")).unwrap()],
        exclude: vec![parse_target(&format!("http://127.0.0.1:{port}/admin/")).unwrap()],
        prohibited: vec![],
        max_rps: Some(100.0),
        required_headers: vec![],
        rule_ids: vec![],
    };
    s.activate_policy(&p.id, "lab-v1", &policy, true).unwrap();
    let until = (chrono::Utc::now().date_naive() + chrono::Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    let g = s
        .create_grant_draft(
            &p.id,
            &NewAuthorizationDraft {
                basis: AuthorizationBasis::Lab,
                attestation: "Loopback lab app for tests".into(),
                valid_until: until,
            },
        )
        .unwrap();
    s.activate_grant(&g.id).unwrap();
    s.update_app_settings(&SettingsPatch {
        theme: None,
        reduce_motion: None,
        log_level: None,
        max_workers: None,
        default_rps: Some(10.0),
    })
    .unwrap();
    s.set_project_limits(
        &p.id,
        &ProjectLimits {
            max_tier,
            ..ProjectLimits::default()
        },
    )
    .unwrap();
    (s, p.id)
}

async fn discover(store: &Store, gateway: &Gateway, pid: &str) {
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
        max_pages: 30,
        max_depth: 2,
        seed_policy_targets: true,
    };
    c.run(&req, |_| {}).await.unwrap();
    plan_project(store, pid).unwrap();
}

/// Discovery → plan → hunt. Returns the sorted observation summary and the sorted request log.
async fn full_run() -> (
    Vec<(String, Severity, String)>,
    Vec<String>,
    Store,
    String,
    tempfile::TempDir,
) {
    let (port, log) = lab_server().await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port, RiskTier::BenignProbe);
    let gateway = Gateway::new();
    discover(&store, &gateway, &pid).await;
    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let req = HuntRequest {
        project_id: pid.clone(),
        max_tasks: 100,
        concurrency: 2,
        time_limit_secs: 120,
        pages_per_task: 5,
    };
    let out = orch.run(&req, &|_| {}).await.unwrap();
    assert_eq!(out.stats.failed, 0, "{out:?}");
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );
    let base = format!("http://127.0.0.1:{port}");
    let obs: Vec<(String, Severity, String)> = store
        .list_observations(&pid)
        .unwrap()
        .into_iter()
        .map(|o| {
            (
                o.kind,
                o.severity,
                o.target
                    .replace(&base, "LAB")
                    .replace(&format!("127.0.0.1:{port}"), "LAB"),
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut sent = log.lock().unwrap().clone();
    sent.sort();
    (obs, sent, store, pid, dir)
}

fn has(obs: &[(String, Severity, String)], kind: &str, sev: Severity, target: &str) -> bool {
    obs.iter()
        .any(|(k, s, t)| k == kind && *s == sev && t == target)
}

#[tokio::test(flavor = "current_thread")]
async fn workers_find_lab_weaknesses_without_unsafe_requests() {
    let (obs, sent, store, pid, _dir) = full_run().await;
    let list = || format!("{obs:#?}");
    // Passive (T1).
    assert!(
        has(&obs, "transport.plain_http", Severity::Low, "LAB"),
        "{}",
        list()
    );
    assert!(
        has(&obs, "header.version_disclosure", Severity::Info, "LAB"),
        "{}",
        list()
    );
    assert!(
        has(&obs, "cookie.flags_missing", Severity::Low, "LAB"),
        "{}",
        list()
    );
    assert!(
        has(
            &obs,
            "auth.credentials_plain_http",
            Severity::High,
            "LAB/account/login"
        ),
        "{}",
        list()
    );
    assert!(
        has(
            &obs,
            "auth.no_csrf_token",
            Severity::Low,
            "LAB/account/login"
        ),
        "{}",
        list()
    );
    assert!(
        has(
            &obs,
            "cors.origin_reflected",
            Severity::High,
            "LAB/api/v1/users?page"
        ),
        "{}",
        list()
    );
    // Benign probes (T3).
    assert!(
        has(&obs, "redirect.open", Severity::High, "LAB/go?next"),
        "{}",
        list()
    );
    assert!(
        has(
            &obs,
            "input.reflected_unencoded",
            Severity::Medium,
            "LAB/search?q"
        ),
        "{}",
        list()
    );
    assert!(
        has(
            &obs,
            "input.reflected_encoded",
            Severity::Info,
            "LAB/safe?q"
        ),
        "{}",
        list()
    );
    assert!(
        !obs.iter()
            .any(|(k, _, t)| k == "input.reflected_unencoded" && t == "LAB/safe?q"),
        "encoded output is not flagged"
    );

    // What the lab actually received.
    assert!(
        sent.iter().all(|r| r.starts_with("GET ")),
        "only GET requests: {sent:?}"
    );
    assert!(
        !sent.iter().any(|r| r.contains("/admin")),
        "excluded path requested: {sent:?}"
    );
    assert!(
        !sent
            .iter()
            .any(|r| r.contains("/subscribe") || r.contains("/account/login")),
        "forms were submitted: {sent:?}"
    );
    let probes: Vec<_> = sent
        .iter()
        .filter(|r| r.contains("hnd") || r.contains("hound-canary.invalid"))
        .collect();
    // /go?next (redirect), /search?q, /safe?q and /api/v1/users?page (reflection).
    assert_eq!(probes.len(), 4, "one probe per parameter: {probes:?}");
    assert!(
        !sent.iter().any(|r| r.contains("s3cr3tvalue")),
        "cookie values never echoed back"
    );

    // The POST form was planned but never run.
    let tasks = store.list_tasks(&pid).unwrap();
    let post = tasks
        .iter()
        .find(|t| {
            t.target_label.ends_with("/subscribe") && t.category == TaskCategory::InputHandling
        })
        .unwrap();
    assert_eq!(post.state, TaskState::Deferred);

    // Every observation is tied to allow decisions in the hash-chained audit log.
    let decisions = store.recent_decisions(&pid, 500).unwrap();
    for o in store.list_observations(&pid).unwrap() {
        let ids = o.evidence["decision_ids"].as_array().unwrap();
        assert!(!ids.is_empty());
        for id in ids {
            let d = decisions
                .iter()
                .find(|d| d.id == id.as_str().unwrap())
                .expect("decision exists");
            assert_eq!(d.outcome.as_str(), "allow");
        }
        assert!(
            !o.evidence.to_string().contains("s3cr3tvalue"),
            "secrets never stored: {}",
            o.evidence
        );
    }
    assert!(store.verify_audit_chain().unwrap().ok);
}

#[tokio::test(flavor = "current_thread")]
async fn lab_runs_are_reproducible() {
    let (a_obs, a_sent, ..) = full_run().await;
    let (b_obs, b_sent, ..) = full_run().await;
    assert_eq!(a_obs, b_obs, "same lab, same observations");
    // Ports differ per run; logged targets are paths and queries only.
    assert_eq!(a_sent, b_sent, "same lab, same requests");
}

/// Runs one planned task of `category` directly with the worker, bypassing
/// the planner's eligibility: the gateway alone must stop it.
async fn run_direct(
    store: &Store,
    gateway: &Gateway,
    pid: &str,
    category: TaskCategory,
    target_suffix: &str,
) -> hound_workers::WorkerOutput {
    let task = store
        .list_tasks(pid)
        .unwrap()
        .into_iter()
        .find(|t| t.category == category && t.target_label.ends_with(target_suffix))
        .unwrap_or_else(|| panic!("no {category:?} task for {target_suffix}"));
    let cancel = AtomicBool::new(false);
    let w = Worker {
        gateway,
        store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    w.run(&task, |_| {}).await.unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn gateway_stops_workers_regardless_of_the_planner() {
    let (port, log) = lab_server().await;
    let dir = tempfile::tempdir().unwrap();
    // Project limit T2: probes are not allowed.
    let (store, pid) = lab_project(dir.path(), port, RiskTier::Discovery);
    let gateway = Gateway::new();
    discover(&store, &gateway, &pid).await;
    let blocked = store
        .list_tasks(&pid)
        .unwrap()
        .into_iter()
        .find(|t| t.category == TaskCategory::RedirectHandling)
        .unwrap();
    assert_eq!(blocked.state, TaskState::Blocked, "planner blocks T3 at T2");

    // Even when run anyway, the gateway denies every probe and nothing is sent.
    let before = log.lock().unwrap().len();
    let out = run_direct(
        &store,
        &gateway,
        &pid,
        TaskCategory::RedirectHandling,
        "/go?next",
    )
    .await;
    assert_eq!((out.sent, out.denied), (0, 1));
    let out = run_direct(
        &store,
        &gateway,
        &pid,
        TaskCategory::InputHandling,
        "/search?q",
    )
    .await;
    assert_eq!((out.sent, out.denied), (0, 1));
    assert_eq!(
        log.lock().unwrap().len(),
        before,
        "no probe reached the lab"
    );

    // Kill switch: passive workers stop before sending anything.
    gateway.engage_kill_switch();
    let out = run_direct(
        &store,
        &gateway,
        &pid,
        TaskCategory::HeaderReview,
        &format!("127.0.0.1:{port}"),
    )
    .await;
    assert!(
        matches!(out.stop, Some(Stop::Suspended(_))),
        "{:?}",
        out.stop
    );
    assert_eq!(out.sent, 0);
    assert_eq!(log.lock().unwrap().len(), before);
    gateway.release_kill_switch();

    // Policy banning automated scanning: no worker traffic.
    let policy = CompiledPolicy {
        schema: 1,
        include: vec![parse_target(&format!("http://127.0.0.1:{port}")).unwrap()],
        exclude: vec![],
        prohibited: vec![hound_types::policy::TestCategory::AutomatedScanning],
        max_rps: Some(100.0),
        required_headers: vec![],
        rule_ids: vec![],
    };
    store
        .activate_policy(&pid, "lab-v2", &policy, true)
        .unwrap();
    let report = plan_project(&store, &pid).unwrap();
    assert_eq!(
        report.eligible, 0,
        "every task is blocked by the prohibition: {report:?}"
    );
    let mut task = store
        .list_tasks(&pid)
        .unwrap()
        .into_iter()
        .find(|t| t.category == TaskCategory::ApiReview)
        .unwrap();
    task.policy_version = Some("lab-v2".into());
    let cancel = AtomicBool::new(false);
    let w = Worker {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let out = w.run(&task, |_| {}).await.unwrap();
    assert_eq!(out.sent, 0);
    assert_eq!(log.lock().unwrap().len(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn findings_are_verified_deterministically_and_reported_safely() {
    use hound_types::findings::{FindingState, MethodKind};
    let (_, _, store, pid, _dir) = full_run().await;
    let r1 = hound_verify::sync(&store, &pid).unwrap();
    assert!(r1.findings_created > 0 && r1.evidence_linked > 0, "{r1:?}");
    assert!(r1.verified >= 3, "{r1:?}");
    // Idempotent: a second sync changes nothing.
    let r2 = hound_verify::sync(&store, &pid).unwrap();
    assert_eq!(
        (r2.findings_created, r2.verified, r2.strong_evidence),
        (0, 0, 0),
        "{r2:?}"
    );

    let findings = store.list_findings(&pid).unwrap();
    let get = |kind: &str| {
        findings
            .iter()
            .find(|f| f.kind == kind)
            .unwrap_or_else(|| panic!("{kind} missing"))
    };
    let redirect = get("redirect.open");
    assert_eq!(redirect.state, FindingState::Verified);
    let h = store.finding_history(&redirect.id).unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!(
        (h[0].method.as_str(), h[0].method_kind),
        ("R-REDIRECT-1@1", MethodKind::Deterministic)
    );
    assert!(h[0].note.as_ref().unwrap().contains("gateway decision"));
    assert_eq!(get("cors.origin_reflected").state, FindingState::Verified);
    assert_eq!(
        get("input.reflected_unencoded").state,
        FindingState::StrongEvidence,
        "no browser, never auto-verified"
    );
    assert_eq!(
        get("auth.no_csrf_token").state,
        FindingState::Suspected,
        "no rule: stays suspected"
    );
    assert_eq!(
        get("input.reflected_encoded").state,
        FindingState::Informational
    );

    // Evidence is the scrubbed exchange: the lab's cookie value never reached storage.
    for f in &findings {
        for e in store.finding_evidence(&f.id).unwrap() {
            assert!(!store.evidence_text(&e).unwrap().contains("s3cr3tvalue"));
        }
    }
    // A person dismisses one; it is no longer reported.
    hound_verify::apply_action(
        &store,
        &get("auth.no_csrf_token").id,
        &hound_types::findings::FindingAction::FalsePositive {
            note: "SameSite=Lax session cookie".into(),
        },
    )
    .unwrap();
    assert!(
        hound_verify::apply_action(
            &store,
            &get("header.csp_missing").id,
            &hound_types::findings::FindingAction::Verify { note: "  ".into() },
        )
        .is_err(),
        "verifying needs a note"
    );

    for format in [
        hound_report::ReportFormat::Markdown,
        hound_report::ReportFormat::Html,
        hound_report::ReportFormat::Json,
    ] {
        let r = hound_report::generate(
            &store,
            &pid,
            &hound_report::ReportOptions {
                format,
                include_informational: true,
                include_unconfirmed: true,
            },
        )
        .unwrap();
        assert!(!r.content.contains("s3cr3tvalue"));
        assert!(r.content.contains("Open redirect through next"));
        assert!(
            !r.content.contains("No anti-CSRF token in the login form"),
            "false positive listed"
        );
        assert!(r.content.contains("R-REDIRECT-1@1"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn finished_analysis_can_be_rerun_through_the_planner() {
    let (_, _, store, pid, _dir) = full_run().await;
    let finished = store
        .count_tasks_in_state(&pid, TaskState::Succeeded)
        .unwrap();
    let (eligible, _) = hound_orchestrator::requeue_analysis(&store, &pid, None).unwrap();
    assert!(
        eligible >= 6,
        "header, login, API and probe tasks are eligible again: {eligible}"
    );
    assert!(
        store
            .list_tasks(&pid)
            .unwrap()
            .iter()
            .filter(|t| t.category == TaskCategory::Discovery)
            .all(|t| t.state != TaskState::Eligible),
        "discovery is not re-run"
    );
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Succeeded)
            .unwrap(),
        finished - eligible
    );

    // Lowering the project's tier: probes are re-planned as blocked, not run.
    store
        .set_project_limits(
            &pid,
            &ProjectLimits {
                max_tier: RiskTier::Discovery,
                ..ProjectLimits::default()
            },
        )
        .unwrap();
    hound_orchestrator::plan_project(&store, &pid).unwrap();
    let probes = store
        .list_tasks(&pid)
        .unwrap()
        .into_iter()
        .filter(|t| t.category == TaskCategory::RedirectHandling)
        .collect::<Vec<_>>();
    assert!(probes.iter().all(|t| t.state == TaskState::Blocked));
}
