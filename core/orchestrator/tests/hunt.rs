//! Hunts against a real loopback lab site. The server records every request,
//! so these tests check what was actually sent, and the store is checked for
//! the Phase 5 exit criteria: every task is explained, and cancelling leaves
//! zero running tasks.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hound_discovery::Crawler;
use hound_gateway::{Gateway, SystemResolver};
use hound_orchestrator::{plan_project, CancelTree, Orchestrator};
use hound_scope::parse_target;
use hound_store::Store;
use hound_types::hunt::{HuntEvent, HuntRequest, HuntStop, TaskCategory, TaskState};
use hound_types::policy::CompiledPolicy;
use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
use hound_types::settings::SettingsPatch;
use hound_types::surface::DiscoveryRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Log = Arc<Mutex<Vec<String>>>;

/// "/" links to /s0../s9; each /sN links to /sN/a and /sN/b; /admin is excluded.
fn page(path: &str) -> (u16, String) {
    let links: Vec<String> = match path {
        "/robots.txt" => return (200, "User-agent: *\nDisallow: /private\n".into()),
        "/" => (0..10)
            .map(|i| format!("/s{i}"))
            .chain(["/admin/x".into()])
            .collect(),
        p if p.starts_with("/s") && p.matches('/').count() == 1 => {
            vec![format!("{p}/a"), format!("{p}/b")]
        }
        p if p.starts_with("/s") => vec![],
        _ => return (404, "not found".into()),
    };
    let body: String = links
        .iter()
        .map(|l| format!("<a href=\"{l}\">{l}</a> "))
        .collect();
    (200, format!("<html><body>{body}</body></html>"))
}

/// `delay_ms` slows every response so a hunt can be caught mid-flight.
async fn lab_server(delay_ms: Arc<AtomicU64>) -> (u16, Log) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let log2 = log.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log2.clone();
            let delay = delay_ms.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();
                log.lock().unwrap().push(target.clone());
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let (status, body) = page(target.split('?').next().unwrap_or("/"));
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, log)
}

fn lab_project(dir: &std::path::Path, port: u16) -> (Store, String) {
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
        max_rps: Some(500.0),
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
                attestation: "Loopback lab site for tests".into(),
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
    (s, p.id)
}

/// A tiny first crawl (robots + home page) leaves /s0../s9 as frontier.
async fn seed_and_plan(store: &Store, gateway: &Gateway, pid: &str) {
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
        max_pages: 2,
        max_depth: 3,
        seed_policy_targets: true,
    };
    c.run(&req, |_| {}).await.unwrap();
    let report = plan_project(store, pid).unwrap();
    assert_eq!(
        report.eligible, 11,
        "one discovery task per unvisited link, plus the host header review: {report:?}"
    );
}

fn hunt(pid: &str, concurrency: u32, time_limit_secs: u32) -> HuntRequest {
    HuntRequest {
        project_id: pid.into(),
        max_tasks: 50,
        concurrency,
        time_limit_secs,
        pages_per_task: 3,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn hunt_runs_explained_tasks_and_stays_in_scope() {
    let (port, log) = lab_server(Arc::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();
    seed_and_plan(&store, &gateway, &pid).await;

    // Exit criterion: every task carries an explanation.
    let tasks = store.list_tasks(&pid).unwrap();
    assert!(tasks
        .iter()
        .any(|t| t.category == TaskCategory::HeaderReview && t.state == TaskState::Eligible));
    for t in &tasks {
        assert!(
            !t.explanation.summary.is_empty() && t.explanation.factors.len() == 4,
            "{t:?}"
        );
        assert_eq!(
            t.state == TaskState::Eligible,
            t.explanation.eligibility.is_none()
        );
    }

    let tree = CancelTree::new();
    let events = Mutex::new(Vec::new());
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let out = orch
        .run(&hunt(&pid, 3, 60), &|e| events.lock().unwrap().push(e))
        .await
        .unwrap();
    assert_eq!(out.stop, HuntStop::Exhausted, "{out:?}");
    assert_eq!(
        out.stats.succeeded + out.stats.failed + out.stats.cancelled,
        out.stats.started
    );
    assert_eq!(out.stats.succeeded, 11);
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );

    let sent = log.lock().unwrap().clone();
    for i in 0..10 {
        assert!(
            sent.contains(&format!("/s{i}")),
            "task for /s{i} ran: {sent:?}"
        );
    }
    assert!(
        !sent.iter().any(|p| p.starts_with("/admin")),
        "excluded path requested: {sent:?}"
    );
    let ev = events.lock().unwrap();
    assert!(matches!(
        ev.first(),
        Some(HuntEvent::Started {
            concurrency: 3,
            queued: 11,
            ..
        })
    ));
    assert!(matches!(
        ev.last(),
        Some(HuntEvent::Finished {
            stop: HuntStop::Exhausted,
            ..
        })
    ));
    assert!(store.verify_audit_chain().unwrap().ok);

    // Re-planning picks up the new frontier (/sN/a, /sN/b) and lowers novelty.
    let report = plan_project(&store, &pid).unwrap();
    assert!(report.eligible > 0, "{report:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_leaves_zero_running_tasks() {
    let delay = Arc::new(AtomicU64::new(0));
    let (port, log) = lab_server(delay.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();
    seed_and_plan(&store, &gateway, &pid).await;
    delay.store(300, Ordering::SeqCst);

    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let saw_running = AtomicBool::new(false);
    let req = hunt(&pid, 3, 60);
    let (out, sent_at_cancel) = tokio::join!(orch.run(&req, &|_| {}), async {
        tokio::time::sleep(Duration::from_millis(450)).await;
        saw_running.store(
            store
                .count_tasks_in_state(&pid, TaskState::Running)
                .unwrap()
                == 3,
            Ordering::SeqCst,
        );
        assert_eq!(tree.running().len(), 3);
        tree.cancel_all();
        log.lock().unwrap().len()
    });
    let out = out.unwrap();
    assert!(
        saw_running.load(Ordering::SeqCst),
        "three tasks were running when cancelled"
    );
    assert_eq!(out.stop, HuntStop::Cancelled);
    assert_eq!(out.stats.started, 3, "nothing new starts after cancel");
    assert_eq!(out.stats.cancelled, 3);
    // Exit criterion.
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );
    assert!(tree.running().is_empty());
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Cancelled)
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Eligible)
            .unwrap(),
        8,
        "unstarted tasks stay eligible"
    );
    // At most the requests already in flight complete; nothing new is sent.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        log.lock().unwrap().len() <= sent_at_cancel,
        "no request after cancel"
    );
    // Partial crawls of cancelled tasks leave frontier for the next plan;
    // re-planning never resurrects work whose target was already fetched.
    plan_project(&store, &pid).unwrap();
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );
    assert!(
        store
            .count_tasks_in_state(&pid, TaskState::Eligible)
            .unwrap()
            >= 10
    );
}

#[tokio::test(flavor = "current_thread")]
async fn time_limit_and_kill_switch_stop_the_hunt() {
    let delay = Arc::new(AtomicU64::new(0));
    let (port, log) = lab_server(delay.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();
    seed_and_plan(&store, &gateway, &pid).await;

    delay.store(1500, Ordering::SeqCst);
    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let out = orch.run(&hunt(&pid, 2, 1), &|_| {}).await.unwrap();
    assert_eq!(out.stop, HuntStop::TimeLimit);
    assert_eq!(out.stats.started, 2);
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );

    // Kill switch: tasks are suspended (blocked), the hunt stops, nothing is sent.
    delay.store(0, Ordering::SeqCst);
    plan_project(&store, &pid).unwrap();
    gateway.engage_kill_switch();
    let before = log.lock().unwrap().len();
    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let out = orch.run(&hunt(&pid, 1, 60), &|_| {}).await.unwrap();
    assert_eq!(out.stop, HuntStop::Suspended);
    assert_eq!(out.stats.started, 1);
    assert_eq!(log.lock().unwrap().len(), before);
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Running)
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .count_tasks_in_state(&pid, TaskState::Blocked)
            .unwrap(),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn concurrency_is_capped_by_settings() {
    let (port, _log) = lab_server(Arc::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    store
        .update_app_settings(&SettingsPatch {
            theme: None,
            reduce_motion: None,
            log_level: None,
            max_workers: Some(2),
            default_rps: None,
        })
        .unwrap();
    let gateway = Gateway::new();
    seed_and_plan(&store, &gateway, &pid).await;
    let tree = CancelTree::new();
    let orch = Orchestrator {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &tree,
    };
    let peak = Mutex::new(0u32);
    let out = orch
        .run(
            &HuntRequest {
                max_tasks: 4,
                ..hunt(&pid, 8, 60)
            },
            &|e| {
                if let HuntEvent::Stats { stats } = &e {
                    let mut p = peak.lock().unwrap();
                    *p = (*p).max(stats.running);
                }
                if let HuntEvent::Started { concurrency, .. } = e {
                    assert_eq!(concurrency, 2);
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(out.stop, HuntStop::TaskBudget);
    assert_eq!(out.stats.started, 4);
    assert_eq!(*peak.lock().unwrap(), 2);
}
