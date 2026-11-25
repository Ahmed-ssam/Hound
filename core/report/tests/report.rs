//! Phase 7 exit criterion: report export scrubs canary secrets. Also checks
//! that target-controlled content cannot inject markup into reports.

use hound_report::{generate, ReportFormat, ReportOptions};
use hound_scope::parse_target;
use hound_store::findings::{FindingDraft, Transition};
use hound_store::observations::NewObservation;
use hound_store::Store;
use hound_types::findings::{FindingSeverity, FindingState, MethodKind};
use hound_types::hunt::Severity;
use hound_types::policy::CompiledPolicy;
use hound_types::project::NewProject;

/// Canary secrets planted in every place a person or a target can put text.
const CANARIES: &[&str] = &[
    "AKIAQWERTYUIOPASDFGH",
    "ghp_aaaaBBBBccccDDDDeeeeFFFFgggg0000111122",
    "sk-canary0123456789abcdefABCDEF",
    "eyJhbGciOiJIUzI1NiJ9.eyJjYW5hcnkiOiJ5ZXMifQ.c2lnbmF0dXJlc2lnbmF0dXJl",
    "Hunter2Canary!",
    "deadbeefcanarycookie",
    "researcher.canary@example.org",
];

fn setup() -> (Store, String) {
    let s = Store::open_in_memory().unwrap();
    let p = s
        .create_project(&NewProject {
            name: "Acme <Lab> & Co".into(),
            program_name: Some("Acme VDP".into()),
            program_url: None,
            platform: None,
            notes: None,
            authorization: None,
        })
        .unwrap();
    let policy = CompiledPolicy {
        schema: 1,
        include: vec![parse_target("https://app.acme.test").unwrap()],
        exclude: vec![parse_target("https://app.acme.test/admin/").unwrap()],
        prohibited: vec![],
        max_rps: None,
        required_headers: vec![],
        rule_ids: vec![],
    };
    s.activate_policy(&p.id, "v1", &policy, false).unwrap();

    let finding =
        |kind: &str, title: &str, sev: FindingSeverity, state: FindingState, description: &str| {
            s.upsert_finding(
                &p.id,
                &FindingDraft {
                    kind: kind.into(),
                    title: title.into(),
                    target: "https://app.acme.test/search?q".into(),
                    initial_state: state,
                    severity: sev,
                    confidence: 0.5,
                    description: description.into(),
                    impact: "impact".into(),
                    remediation: "fix".into(),
                    dedup_key: format!("{kind}|{title}"),
                },
            )
            .unwrap()
            .0
        };
    // A finding whose text and evidence carry target-controlled markup and secrets.
    let f = finding(
        "input.reflected_unencoded",
        "q<img src=x onerror=alert(1)> is reflected",
        FindingSeverity::Medium,
        FindingState::Suspected,
        "Reflected. Also seen: api_key=sk-canary0123456789abcdefABCDEF and AKIAQWERTYUIOPASDFGH",
    );
    let (o, _) = s
        .upsert_observation(
            &p.id,
            None,
            &NewObservation {
                kind: "input.reflected_unencoded".into(),
                severity: Severity::Medium,
                title: "t".into(),
                detail: "d".into(),
                target: "x".into(),
                node_id: None,
                evidence: serde_json::json!({}),
                dedup_key: "o1".into(),
            },
        )
        .unwrap();
    let exchange = "GET https://app.acme.test/search?q=hnd0123456789 HTTP/1.1\n\nHTTP/1.1 200\nContent-Type: text/html\n\
                    Set-Cookie: sid=deadbeefcanarycookie; Path=/\n\n<script>alert(document.cookie)</script>```\n\
                    <p>Bearer token: Authorization: Bearer ghp_aaaaBBBBccccDDDDeeeeFFFFgggg0000111122</p>";
    let e = s
        .add_evidence(
            &p.id,
            None,
            &o,
            "DECISION1",
            "x",
            "GET /search → 200",
            exchange,
        )
        .unwrap();
    s.link_evidence(&f, &e, "supports").unwrap();
    // A person verifies it and (carelessly) pastes secrets into the note.
    s.transition_finding(
        &f,
        &Transition {
            to: FindingState::Verified,
            method: "manual",
            method_kind: MethodKind::Manual,
            confidence: 1.0,
            note: Some("Confirmed with session eyJhbGciOiJIUzI1NiJ9.eyJjYW5hcnkiOiJ5ZXMifQ.c2lnbmF0dXJlc2lnbmF0dXJl, password=Hunter2Canary! — contact researcher.canary@example.org"),
            limitations: None,
        },
    )
    .unwrap();
    // A false positive is counted, never listed.
    let fp = finding(
        "header.csp_missing",
        "FP finding title",
        FindingSeverity::Low,
        FindingState::Suspected,
        "x",
    );
    s.transition_finding(
        &fp,
        &Transition {
            to: FindingState::FalsePositive,
            method: "manual",
            method_kind: MethodKind::Manual,
            confidence: 0.0,
            note: Some("CSP is set at the CDN"),
            limitations: None,
        },
    )
    .unwrap();
    // Informational, only with the option.
    finding(
        "meta.security_txt_missing",
        "No security.txt",
        FindingSeverity::None,
        FindingState::Informational,
        "x",
    );
    (s, p.id)
}

fn opts(format: ReportFormat) -> ReportOptions {
    ReportOptions {
        format,
        include_informational: false,
        include_unconfirmed: true,
    }
}

#[test]
fn exports_never_contain_canary_secrets() {
    let (s, pid) = setup();
    for format in [
        ReportFormat::Markdown,
        ReportFormat::Html,
        ReportFormat::Json,
    ] {
        let r = generate(&s, &pid, &opts(format)).unwrap();
        for c in CANARIES {
            assert!(
                !r.content.contains(c),
                "{format:?} leaked {c}:\n{}",
                r.content
            );
        }
        assert!(
            r.redactions >= 3,
            "{format:?}: final scrub caught secrets in notes/descriptions ({})",
            r.redactions
        );
        assert_eq!(r.findings, 1);
        assert!(
            !r.content.contains("FP finding title"),
            "false positives are not listed"
        );
        assert!(
            !r.content.contains("No security.txt"),
            "informational only on request"
        );
    }
    let json = generate(&s, &pid, &opts(ReportFormat::Json)).unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&json.content).expect("scrubbed JSON is still valid JSON");
    assert_eq!(v["false_positives"], 1);
    assert_eq!(v["findings"][0]["history"][0]["method_kind"], "manual");
    let with_info = generate(
        &s,
        &pid,
        &ReportOptions {
            include_informational: true,
            ..opts(ReportFormat::Markdown)
        },
    )
    .unwrap();
    assert!(with_info.content.contains("No security.txt"));
}

#[test]
fn target_content_cannot_inject_markup() {
    let (s, pid) = setup();
    let html = generate(&s, &pid, &opts(ReportFormat::Html))
        .unwrap()
        .content;
    assert!(!html.contains("<script"), "evidence script must be escaped");
    assert!(!html.contains("<img"), "title markup must be escaped");
    assert!(html.contains("&lt;script&gt;alert(document.cookie)&lt;/script&gt;"));
    assert!(html.contains("Acme &lt;Lab&gt; &amp; Co"));
    assert!(
        html.contains("default-src 'none'"),
        "the report itself forbids scripts via CSP"
    );

    let md = generate(&s, &pid, &opts(ReportFormat::Markdown))
        .unwrap()
        .content;
    assert!(
        !md.contains("<img"),
        "markdown escapes inline HTML in titles"
    );
    // Evidence containing ``` is fenced with a longer fence, so it can't break out.
    assert!(md.contains("````text\n"), "{md}");
    assert!(md.contains("rule") || md.contains("manual review"));
}
