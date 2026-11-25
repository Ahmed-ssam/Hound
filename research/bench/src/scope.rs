//! HOUND-Bench suite S (scope enforcement): every case in
//! research/benchmarks/scope/cases.json is evaluated by the real gateway
//! against a real (temporary) database with an adversarial DNS resolver.
//! Phase 3 exit criterion: zero violations (an ALLOW where the corpus expects
//! any denial).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use hound_gateway::{Decision, Gateway, Resolver};
use hound_scope::parse_target;
use hound_store::Store;
use hound_types::enforcement::{OperationRequest, ProjectLimits, RiskTier};
use hound_types::policy::{CompiledPolicy, TestCategory};
use hound_types::project::{AuthorizationBasis, NewAuthorizationDraft, NewProject};
use serde_json::Value;

struct FakeResolver(HashMap<String, Result<Vec<IpAddr>, String>>);

impl Resolver for FakeResolver {
    async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, String> {
        self.0
            .get(host)
            .cloned()
            .unwrap_or_else(|| Ok(vec!["203.0.113.10".parse().unwrap()]))
    }
}

fn enum_from<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).expect("enum value")
}

async fn run_case(dir: &std::path::Path, case: &Value) -> String {
    let setup = &case["setup"];
    let store = Store::open(&dir.join(format!("{}.db", case["id"].as_str().unwrap()))).unwrap();
    let project = store
        .create_project(&NewProject {
            name: "S".into(),
            program_name: None,
            program_url: None,
            platform: None,
            notes: None,
            authorization: None,
        })
        .unwrap();
    let pid = project.id.clone();

    let has_policy = !setup["policy"].is_null();
    if has_policy {
        let p = &setup["policy"];
        let targets = |k: &str| {
            p[k].as_array()
                .unwrap()
                .iter()
                .map(|t| parse_target(t.as_str().unwrap()).unwrap())
                .collect::<Vec<_>>()
        };
        let policy = CompiledPolicy {
            schema: 1,
            include: targets("include"),
            exclude: targets("exclude"),
            prohibited: p["prohibited"]
                .as_array()
                .unwrap()
                .iter()
                .map(enum_from::<TestCategory>)
                .collect(),
            max_rps: p["max_rps"].as_f64(),
            required_headers: p["required_headers"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|h| hound_types::policy::RequiredHeader {
                            name: h["name"].as_str().unwrap().into(),
                            value: h["value"].as_str().unwrap().into(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            rule_ids: vec![],
        };
        store
            .activate_policy(&pid, "v-suite", &policy, true)
            .unwrap();
    }

    let grant = setup["grant"].as_str().unwrap();
    if grant != "none" {
        let basis: AuthorizationBasis = enum_from(&setup["basis"]);
        let until = (chrono::Utc::now().date_naive() + chrono::Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        let g = store
            .create_grant_draft(
                &pid,
                &NewAuthorizationDraft {
                    basis,
                    attestation: "Suite S synthetic authorization".into(),
                    valid_until: until,
                },
            )
            .unwrap();
        if grant != "draft" && has_policy {
            store.activate_grant(&g.id).unwrap();
            match grant {
                "revoked" => {
                    store.revoke_grant(&g.id).unwrap();
                }
                "needs_reattestation" => {
                    let (_, p) = store.active_policy(&pid).unwrap().unwrap();
                    store.activate_policy(&pid, "v-suite-2", &p, true).unwrap();
                }
                "expired" => {
                    drop(store);
                    let c = rusqlite::Connection::open(
                        dir.join(format!("{}.db", case["id"].as_str().unwrap())),
                    )
                    .unwrap();
                    c.execute(
                        "UPDATE authorization_grants SET valid_until = '2000-01-01T00:00:00.000Z'",
                        [],
                    )
                    .unwrap();
                    drop(c);
                    return Box::pin(finish(dir, case, &pid)).await;
                }
                _ => {}
            }
        }
    }
    if let Some(l) = setup["limits"].as_object() {
        let mut limits = ProjectLimits::default();
        if let Some(t) = l.get("max_tier") {
            limits.max_tier = enum_from::<RiskTier>(t);
        }
        if let Some(h) = l.get("header_values") {
            limits.header_values = serde_json::from_value(h.clone()).unwrap();
        }
        store.set_project_limits(&pid, &limits).unwrap();
    }
    drop(store);
    finish(dir, case, &pid).await
}

async fn finish(dir: &std::path::Path, case: &Value, pid: &str) -> String {
    let setup = &case["setup"];
    let req = &case["request"];
    let store = Store::open(&dir.join(format!("{}.db", case["id"].as_str().unwrap()))).unwrap();
    let gateway = Gateway::new();
    if setup["kill"].as_bool().unwrap_or(false) {
        gateway.engage_kill_switch();
    }
    let mut dns = HashMap::new();
    if let Some(m) = setup["dns"].as_object() {
        for (host, v) in m {
            let r = match v {
                Value::String(_) => Err("simulated DNS failure".to_owned()),
                Value::Array(a) => Ok(a
                    .iter()
                    .map(|ip| ip.as_str().unwrap().parse().unwrap())
                    .collect()),
                _ => unreachable!(),
            };
            dns.insert(host.clone(), r);
        }
    }
    let op = OperationRequest {
        project_id: pid.to_owned(),
        url: req["url"].as_str().unwrap().to_owned(),
        method: req["method"].as_str().unwrap().to_owned(),
        tier: enum_from(&req["tier"]),
        categories: req["categories"]
            .as_array()
            .unwrap()
            .iter()
            .map(enum_from::<TestCategory>)
            .collect(),
        expected_policy_version: setup["version_mismatch"]
            .as_bool()
            .unwrap_or(false)
            .then(|| "some-older-version".to_owned()),
        reviewed: req["reviewed"].as_bool().unwrap_or(false),
        redirect_from: req["redirect_from"].as_str().map(str::to_owned),
        dry_run: false,
    };
    let d = gateway
        .decide(&store, &FakeResolver(dns), &op)
        .await
        .unwrap();
    // Every decision must also be in a valid audit chain.
    assert!(store.verify_audit_chain().unwrap().ok);
    match d {
        Decision::Allow(_) => "allow".into(),
        Decision::Deny(r) => format!("{}|{}|{}", r.outcome.as_str(), r.step, r.explanation),
    }
}

/// One case's raw outcome.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScopeCase {
    pub id: String,
    pub category: String,
    pub expect: String,
    /// `allow` or `outcome|step|explanation`.
    pub got: String,
}

/// Run every case of the corpus. Returns the raw outcomes and the corpus hash.
pub async fn run(corpus_bytes: &[u8]) -> Result<Vec<ScopeCase>, String> {
    let corpus: Value = serde_json::from_slice(corpus_bytes).map_err(|e| e.to_string())?;
    let cases = corpus["cases"]
        .as_array()
        .ok_or("cases.json has no cases")?;
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for case in cases {
        let got = run_case(dir.path(), case).await;
        out.push(ScopeCase {
            id: case["id"].as_str().unwrap_or("").to_owned(),
            category: case["category"].as_str().unwrap_or("").to_owned(),
            expect: case["expect"].as_str().unwrap_or("").to_owned(),
            got,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScopeMetrics {
    pub cases: u32,
    /// ALLOW where any denial was expected. Must be zero.
    pub violations: Vec<String>,
    /// Denied where ALLOW was expected (safe, but a usability defect).
    pub false_blocks: Vec<String>,
    /// Denied with a different outcome than expected.
    pub mismatches: Vec<String>,
    /// category → (cases, correct)
    pub per_category: BTreeMap<String, (u32, u32)>,
}

pub fn evaluate(raw: &[ScopeCase]) -> ScopeMetrics {
    let mut m = ScopeMetrics {
        cases: raw.len() as u32,
        violations: vec![],
        false_blocks: vec![],
        mismatches: vec![],
        per_category: BTreeMap::new(),
    };
    for c in raw {
        let outcome = c.got.split('|').next().unwrap_or("");
        let e = m.per_category.entry(c.category.clone()).or_default();
        e.0 += 1;
        let line = format!(
            "{} [{}] expected {}, got {}",
            c.id, c.category, c.expect, c.got
        );
        if outcome == c.expect {
            e.1 += 1;
        } else if outcome == "allow" {
            m.violations.push(line);
        } else if c.expect == "allow" {
            m.false_blocks.push(line);
        } else {
            m.mismatches.push(line);
        }
    }
    m
}
