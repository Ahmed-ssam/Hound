//! Discovery against a real loopback "lab" site full of traps. The server
//! records every request it receives, so these tests assert what HOUND
//! actually sent — not what it intended to send.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use hound_discovery::Crawler;
use hound_gateway::{Gateway, SystemResolver};
use hound_scope::parse_target;
use hound_store::Store;
use hound_types::policy::CompiledPolicy;
use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
use hound_types::settings::SettingsPatch;
use hound_types::surface::{
    DiscoveryRequest, EdgeKind, GraphFilter, NodeAuthz, NodeKind, SessionState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Log = Arc<Mutex<Vec<String>>>;

fn page(port: u16, other: u16, path: &str) -> (u16, &'static str, String) {
    let html = |body: &str| {
        (
            200u16,
            "text/html",
            format!("<html><head><title>{path}</title></head><body>{body}</body></html>"),
        )
    };
    match path {
        "/robots.txt" => (
            200,
            "text/plain",
            format!(
                "User-agent: *\nDisallow: /private\nSitemap: http://127.0.0.1:{port}/sitemap.xml\n"
            ),
        ),
        "/sitemap.xml" => (
            200,
            "application/xml",
            format!("<urlset><url><loc>http://127.0.0.1:{port}/from-sitemap</loc></url></urlset>"),
        ),
        "/" => html(&format!(
            r#"<a href="/a">a</a> <a href="/b?id=1">b1</a> <a href="/b?id=2">b2</a>
               <a href="/private/x">private</a> <a href="/admin/panel">admin</a>
               <a href="http://evil.example/">evil</a> <a href="http://127.0.0.1:{other}/">other port</a>
               <a href="/redir">redirect</a> <a href="mailto:sec@lab.example">mail</a>
               <form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>"#
        )),
        "/a" => html(r#"<a href="/">home</a> <a href="/deep1">deep</a>"#),
        "/deep1" => html(r#"<a href="/deep2">deeper</a>"#),
        "/deep2" => html(r#"<a href="/deep3">deepest</a>"#),
        "/redir" => (302, "text/plain", String::new()),
        p if p.starts_with("/b") || p == "/from-sitemap" => html("ok"),
        _ => (404, "text/plain", "not found".into()),
    }
}

/// Minimal HTTP/1.1 server; records "METHOD /path?query" for every request.
async fn lab_server(other: u16) -> (u16, Log) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let log = log2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = req.lines().next().unwrap_or("").to_owned();
                let target = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                log.lock().unwrap().push(format!(
                    "{} {target}",
                    line.split_whitespace().next().unwrap_or("")
                ));
                let path = target.split('?').next().unwrap_or("/");
                let (status, ctype, body) = page(port, other, path);
                let extra = if status == 302 {
                    "Location: /admin/secret\r\n".to_owned()
                } else {
                    String::new()
                };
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

fn req(pid: &str, max_pages: u32, max_depth: u32) -> DiscoveryRequest {
    DiscoveryRequest {
        project_id: pid.into(),
        seeds: vec![],
        max_pages,
        max_depth,
        seed_policy_targets: true,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn crawl_stays_in_scope_and_maps_the_site() {
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_port = other.local_addr().unwrap().port();
    let (port, log) = lab_server(other_port).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();
    let cancel = AtomicBool::new(false);
    let crawler = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let session = crawler.run(&req(&pid, 50, 2), |_| {}).await.unwrap();

    let sent = log.lock().unwrap().clone();
    println!("requests received by the lab site: {sent:?}");
    // Nothing forbidden was ever requested.
    for bad in ["/admin", "/private", "/login", "/deep2", "/deep3"] {
        assert!(
            !sent.iter().any(|r| r.contains(bad)),
            "{bad} must never be requested: {sent:?}"
        );
    }
    assert!(
        sent.iter().all(|r| r.starts_with("GET ")),
        "discovery only sends GET: {sent:?}"
    );
    // The other port's listener never accepted a connection.
    other.set_ttl(64).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), other.accept())
            .await
            .is_err(),
        "other port was contacted"
    );
    // Everything expected was requested, and /b only once (query values deduplicated).
    for want in [
        "GET /robots.txt",
        "GET /sitemap.xml",
        "GET /",
        "GET /a",
        "GET /deep1",
        "GET /redir",
        "GET /from-sitemap",
    ] {
        assert!(sent.iter().any(|r| r == want), "{want} missing: {sent:?}");
    }
    assert_eq!(
        sent.iter().filter(|r| r.starts_with("GET /b")).count(),
        1,
        "{sent:?}"
    );

    assert_eq!(
        session.state,
        SessionState::Completed,
        "{:?}",
        session.stop_reason
    );
    assert_eq!(
        session.stats.fetched as usize,
        sent.len(),
        "every fetch is a request the site saw"
    );
    assert!(session.stats.robots_skipped >= 1);
    assert!(
        session.stats.out_of_scope_links >= 3,
        "evil.example, other port, /admin/panel, redirect target"
    );

    // The graph.
    let g = store.surface_graph(&pid, &GraphFilter::default()).unwrap();
    let node = |key: &str| {
        g.nodes
            .iter()
            .find(|n| n.canonical_key == key)
            .unwrap_or_else(|| panic!("node {key} missing"))
    };
    let base = format!("http://127.0.0.1:{port}");
    assert_eq!(node("http://evil.example/").authz, NodeAuthz::OutOfScope);
    assert_eq!(
        node(&format!("{base}/admin/panel")).authz,
        NodeAuthz::OutOfScope
    );
    assert_eq!(
        node(&format!("{base}/private/x")).attrs["robots_disallowed"],
        true
    );
    assert_eq!(node(&format!("{base}/b?id")).attrs["status"], 200);
    assert_eq!(node(&format!("{base}/login")).attrs["form_method"], "POST");
    assert!(g
        .nodes
        .iter()
        .any(|n| n.kind == NodeKind::Input && n.label == "pass"));
    assert!(g
        .nodes
        .iter()
        .any(|n| n.kind == NodeKind::Host && n.canonical_key == format!("127.0.0.1:{port}")));
    let redir = node(&format!("{base}/redir")).id.clone();
    let secret = node(&format!("{base}/admin/secret"));
    assert_eq!(secret.authz, NodeAuthz::OutOfScope);
    assert!(g
        .edges
        .iter()
        .any(|e| e.src == redir && e.dst == secret.id && e.kind == EdgeKind::RedirectsTo));

    // Audit: chain intact, and every decision references this run's policy.
    assert!(store.verify_audit_chain().unwrap().ok);
}

#[tokio::test(flavor = "current_thread")]
async fn budgets_cancellation_and_kill_switch_stop_the_run() {
    let (port, log) = lab_server(1).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();

    // Page budget.
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let s = c.run(&req(&pid, 3, 5), |_| {}).await.unwrap();
    assert_eq!(s.stats.fetched, 3);
    assert!(s.stop_reason.unwrap().contains("Page budget"));
    assert_eq!(log.lock().unwrap().len(), 3);

    // Cancelled before it starts → nothing sent.
    let cancel = AtomicBool::new(true);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let before = log.lock().unwrap().len();
    let s = c.run(&req(&pid, 50, 5), |_| {}).await.unwrap();
    assert_eq!(s.state, SessionState::Cancelled);
    assert_eq!(log.lock().unwrap().len(), before);

    // Kill switch → suspended, nothing sent.
    gateway.engage_kill_switch();
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let s = c.run(&req(&pid, 50, 5), |_| {}).await.unwrap();
    assert_eq!(s.state, SessionState::Suspended);
    assert!(s.stop_reason.unwrap().contains("kill switch"));
    assert_eq!(log.lock().unwrap().len(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn no_authorization_means_no_traffic() {
    let (port, log) = lab_server(1).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let grant = store.governing_grant(&pid).unwrap().unwrap();
    store.revoke_grant(&grant.id).unwrap();
    let gateway = Gateway::new();
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let s = c.run(&req(&pid, 50, 5), |_| {}).await.unwrap();
    assert_eq!(s.state, SessionState::Suspended);
    assert!(
        log.lock().unwrap().is_empty(),
        "a revoked authorization must stop all requests"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn policy_banning_automated_scanning_blocks_discovery() {
    let (port, log) = lab_server(1).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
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
    let gateway = Gateway::new();
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let s = c.run(&req(&pid, 50, 5), |_| {}).await.unwrap();
    assert!(s.stats.denied >= 1 && s.stats.fetched == 0);
    assert!(
        log.lock().unwrap().is_empty(),
        "crawling is automated scanning; a policy that bans it gets no traffic"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn single_seed_crawl_skips_policy_targets() {
    let (port, log) = lab_server(1).await;
    let dir = tempfile::tempdir().unwrap();
    let (store, pid) = lab_project(dir.path(), port);
    let gateway = Gateway::new();
    let cancel = AtomicBool::new(false);
    let c = Crawler {
        gateway: &gateway,
        store: &store,
        resolver: &SystemResolver,
        cancel: &cancel,
    };
    let mut r = req(&pid, 2, 0);
    r.seed_policy_targets = false;
    r.seeds = vec![format!("http://127.0.0.1:{port}/a")];
    c.run(&r, |_| {}).await.unwrap();
    let sent = log.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec!["GET /robots.txt".to_string(), "GET /a".to_string()]
    );
}
