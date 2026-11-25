//! Target egress (ADR-0002). The only code in HOUND that sends a request to a
//! system under test, and only with a `Permit` minted by the gateway.
//!
//! Immediately before connecting it re-checks: the permit is not a dry run and
//! has not expired, the kill switch is off, the project's active policy is the
//! version the permit was issued under, and the authorization is still active.
//! The connection goes to the permit's pinned address (no second DNS lookup),
//! redirects are returned rather than followed, and bodies are size-capped.
#![forbid(unsafe_code)]

use std::time::Duration;

use hound_gateway::{Gateway, Permit};
use hound_store::Store;
use hound_types::project::AuthorizationState;
use tokio::time::Instant;

/// Headers the caller may not set: they would change where or how the
/// request is delivered.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "proxy-authorization",
    "proxy-connection",
];

#[derive(Debug, Default, Clone)]
pub struct EgressRequest {
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct CapturedResponse {
    pub decision_id: String,
    pub status: u16,
    /// Response headers; `Set-Cookie` values are redacted.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub truncated: bool,
    pub elapsed_ms: u64,
    /// `Location` of a 3xx response. Following it needs a new gateway decision.
    pub redirect_location: Option<String>,
    pub remote_addr: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("this permit came from a simulation and cannot be used for a request")]
    DryRun,
    #[error("the permit expired before the request was sent")]
    Expired,
    #[error("the kill switch is engaged")]
    KillSwitch,
    #[error("the active policy changed after the permit was issued")]
    PolicyChanged,
    #[error("the authorization is no longer active")]
    AuthorizationChanged,
    #[error("header {0:?} may not be set by the caller")]
    ForbiddenHeader(String),
    #[error("network error: {0}")]
    Network(String),
    #[error(transparent)]
    Store(#[from] hound_store::StoreError),
}

fn redact_set_cookie(v: &str) -> String {
    match v.split_once('=') {
        Some((name, rest)) => {
            let attrs = rest
                .split_once(';')
                .map(|(_, a)| format!(";{a}"))
                .unwrap_or_default();
            format!("{name}=«redacted»{attrs}")
        }
        None => "«redacted»".into(),
    }
}

async fn recheck(gateway: &Gateway, store: &Store, permit: &Permit) -> Result<(), EgressError> {
    if gateway.kill_switch_engaged() {
        return Err(EgressError::KillSwitch);
    }
    let rec = permit.record();
    let active = store.active_policy(&rec.project_id)?.map(|(v, _)| v);
    if active.is_none() || active != rec.policy_version {
        return Err(EgressError::PolicyChanged);
    }
    match store.governing_grant(&rec.project_id)? {
        Some(g)
            if g.state == AuthorizationState::Active && Some(&g.id) == rec.grant_id.as_ref() =>
        {
            Ok(())
        }
        _ => Err(EgressError::AuthorizationChanged),
    }
}

/// Send exactly one request under `permit`.
pub async fn send(
    gateway: &Gateway,
    store: &Store,
    permit: &Permit,
    req: EgressRequest,
) -> Result<CapturedResponse, EgressError> {
    if permit.record().dry_run {
        return Err(EgressError::DryRun);
    }
    for (name, _) in &req.headers {
        if FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(EgressError::ForbiddenHeader(name.clone()));
        }
    }
    // Honour the rate limit, then check everything again right before connecting.
    tokio::time::sleep_until(permit.not_before()).await;
    if Instant::now() >= permit.expires_at() {
        return Err(EgressError::Expired);
    }
    recheck(gateway, store, permit).await?;

    let r = permit.restrictions();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_millis(r.timeout_ms))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!(
            "HOUND/",
            env!("CARGO_PKG_VERSION"),
            " (authorized security research)"
        ));
    if permit.url().domain().is_some() {
        // Pin: the client connects to the gateway-checked address, never re-resolving.
        builder = builder.resolve(permit.host(), permit.addr());
    }
    let client = builder
        .build()
        .map_err(|e| EgressError::Network(e.to_string()))?;
    let method = reqwest::Method::from_bytes(permit.method().as_bytes())
        .map_err(|e| EgressError::Network(e.to_string()))?;
    let mut rb = client.request(method, permit.url().clone());
    let required: Vec<&str> = r.required_headers.iter().map(|h| h.name.as_str()).collect();
    for (k, v) in &req.headers {
        if !required.iter().any(|n| n.eq_ignore_ascii_case(k)) {
            rb = rb.header(k, v);
        }
    }
    for h in &r.required_headers {
        rb = rb.header(&h.name, &h.value);
    }
    if let Some(b) = req.body {
        rb = rb.body(b);
    }

    let started = Instant::now();
    let mut resp = rb
        .send()
        .await
        .map_err(|e| EgressError::Network(e.without_url().to_string()))?;
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            let v = String::from_utf8_lossy(v.as_bytes()).into_owned();
            let v = if k.as_str().eq_ignore_ascii_case("set-cookie") {
                redact_set_cookie(&v)
            } else {
                v
            };
            (k.as_str().to_owned(), v)
        })
        .collect();
    let redirect_location = (300..400)
        .contains(&status)
        .then(|| {
            resp.headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .flatten();
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| EgressError::Network(e.without_url().to_string()))?
    {
        let room = (r.max_body_bytes as usize).saturating_sub(body.len());
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(CapturedResponse {
        decision_id: permit.record().id.clone(),
        status,
        headers,
        body_sha256: hound_store::blobs::sha256_hex(&body),
        body,
        truncated,
        elapsed_ms: started.elapsed().as_millis() as u64,
        redirect_location,
        remote_addr: permit.addr().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_gateway::{Decision, SystemResolver};
    use hound_types::enforcement::{OperationRequest, RiskTier};
    use hound_types::policy::{CompiledPolicy, RequiredHeader, ScopeTarget};
    use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Loopback server returning `response`; reports the raw request it got.
    async fn server(response: &'static str) -> (u16, tokio::sync::oneshot::Receiver<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            s.write_all(response.as_bytes()).await.unwrap();
            s.shutdown().await.ok();
        });
        (port, rx)
    }

    /// A lab project whose only in-scope target is 127.0.0.1:<port>.
    fn lab_store(dir: &std::path::Path, port: u16) -> (Store, String) {
        let s = Store::open(&dir.join("e.db")).unwrap();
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
            include: vec![ScopeTarget {
                host: "127.0.0.1".into(),
                wildcard: false,
                port: Some(port),
                path_prefix: None,
            }],
            exclude: vec![],
            prohibited: vec![],
            max_rps: Some(100.0),
            required_headers: vec![RequiredHeader {
                name: "X-Research".into(),
                value: "hound-lab".into(),
            }],
            rule_ids: vec![],
        };
        s.activate_policy(&p.id, "v1", &policy, true).unwrap();
        let until = (chrono::Utc::now().date_naive() + chrono::Duration::days(3))
            .format("%Y-%m-%d")
            .to_string();
        let g = s
            .create_grant_draft(
                &p.id,
                &NewAuthorizationDraft {
                    basis: AuthorizationBasis::Lab,
                    attestation: "Local lab server for tests".into(),
                    valid_until: until,
                },
            )
            .unwrap();
        s.activate_grant(&g.id).unwrap();
        (s, p.id)
    }

    fn op(pid: &str, port: u16, dry_run: bool) -> OperationRequest {
        OperationRequest {
            project_id: pid.into(),
            url: format!("http://127.0.0.1:{port}/start?token=abc"),
            method: "GET".into(),
            tier: RiskTier::PassiveFetch,
            categories: vec![],
            expected_policy_version: None,
            reviewed: false,
            redirect_from: None,
            dry_run,
        }
    }

    async fn permit(g: &Gateway, s: &Store, o: &OperationRequest) -> Permit {
        match g.decide(s, &SystemResolver, o).await.unwrap() {
            Decision::Allow(p) => *p,
            Decision::Deny(r) => panic!("denied: {}", r.explanation),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sends_with_required_headers_and_does_not_follow_redirects() {
        let (port, got) = server("HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\nSet-Cookie: sid=secret; HttpOnly\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
        let dir = tempfile::tempdir().unwrap();
        let (s, pid) = lab_store(dir.path(), port);
        let g = Gateway::new();
        let p = permit(&g, &s, &op(&pid, port, false)).await;
        assert!(
            !p.record().target.contains("abc"),
            "query value redacted in the audit log"
        );
        let r = send(&g, &s, &p, EgressRequest::default()).await.unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(
            r.redirect_location.as_deref(),
            Some("http://evil.example/"),
            "redirect returned, not followed"
        );
        assert_eq!(r.body, b"ok");
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "set-cookie" && v == "sid=«redacted»; HttpOnly"));
        let raw = got.await.unwrap();
        assert!(
            raw.to_ascii_lowercase().contains("x-research: hound-lab"),
            "required header sent: {raw}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refuses_simulated_stale_and_killed_permits() {
        let dir = tempfile::tempdir().unwrap();
        let (s, pid) = lab_store(dir.path(), 9);
        let g = Gateway::new();

        let dry = permit(&g, &s, &op(&pid, 9, true)).await;
        assert!(matches!(
            send(&g, &s, &dry, EgressRequest::default()).await,
            Err(EgressError::DryRun)
        ));

        let p = permit(&g, &s, &op(&pid, 9, false)).await;
        assert!(matches!(
            send(
                &g,
                &s,
                &p,
                EgressRequest {
                    headers: vec![("Host".into(), "evil.example".into())],
                    body: None
                }
            )
            .await,
            Err(EgressError::ForbiddenHeader(_))
        ));
        g.engage_kill_switch();
        assert!(matches!(
            send(&g, &s, &p, EgressRequest::default()).await,
            Err(EgressError::KillSwitch)
        ));
        g.release_kill_switch();

        // Policy changes after the permit was issued → refused.
        let (_, pol) = s.active_policy(&pid).unwrap().unwrap();
        s.activate_policy(&pid, "v2", &pol, false).unwrap();
        assert!(matches!(
            send(&g, &s, &p, EgressRequest::default()).await,
            Err(EgressError::PolicyChanged)
        ));

        // Authorization revoked after the permit was issued → refused.
        let p2 = permit(&g, &s, &op(&pid, 9, false)).await;
        let grant = s.governing_grant(&pid).unwrap().unwrap();
        s.revoke_grant(&grant.id).unwrap();
        assert!(matches!(
            send(&g, &s, &p2, EgressRequest::default()).await,
            Err(EgressError::AuthorizationChanged)
        ));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn refuses_expired_permits() {
        let dir = tempfile::tempdir().unwrap();
        let (s, pid) = lab_store(dir.path(), 9);
        let g = Gateway::new();
        let p = permit(&g, &s, &op(&pid, 9, false)).await;
        tokio::time::advance(hound_gateway::PERMIT_TTL + Duration::from_secs(1)).await;
        assert!(matches!(
            send(&g, &s, &p, EgressRequest::default()).await,
            Err(EgressError::Expired)
        ));
    }

    #[test]
    fn cookie_redaction() {
        assert_eq!(redact_set_cookie("a=b; Path=/"), "a=«redacted»; Path=/");
        assert_eq!(redact_set_cookie("junk"), "«redacted»");
    }
}
