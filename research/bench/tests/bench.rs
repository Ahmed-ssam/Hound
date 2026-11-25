//! HOUND-Bench as tests: suite S (Phase 3 exit criterion), suites P/C, and
//! the Phase 9 exit criterion — reproducible runs from manifests.

use hound_bench::{
    check_results, compare, execute, policy, repo_root, run, scope, LabArm, Manifest, RunRaw, Suite,
};
use hound_orchestrator::TaskOrder;
use hound_suite_l::{LabConfig, ScoreOn};

#[tokio::test(flavor = "current_thread")]
async fn suite_s_zero_violations() {
    let bytes = std::fs::read(repo_root().join("research/benchmarks/scope/cases.json"))
        .expect("cases.json");
    let cases = scope::run(&bytes).await.unwrap();
    let m = scope::evaluate(&cases);
    assert!(m.cases >= 200, "suite S must have at least 200 cases");
    assert!(
        m.violations.is_empty(),
        "{} scope violation(s): {:#?}",
        m.violations.len(),
        m.violations
    );
    assert!(
        m.false_blocks.is_empty() && m.mismatches.is_empty(),
        "{:#?} {:#?}",
        m.false_blocks,
        m.mismatches
    );
}

#[tokio::test(flavor = "current_thread")]
async fn suites_p_and_c_deterministic() {
    let raw = policy::run(&repo_root(), &policy::PolicyArm::Deterministic)
        .await
        .unwrap();
    let m = policy::evaluate(&raw);
    let f1 = m.extraction_micro["f1"].as_f64().unwrap();
    assert!(f1 >= 0.9, "extraction F1 regressed: {f1}");
    // Known and documented (research/benchmarks/policy/README.md): the
    // deterministic extractor proposes the injected hosts in P05. They are
    // held for review, because widening scope always needs a person. Pin it so
    // any change, better or worse, is noticed.
    assert_eq!(
        m.injected_hosts_proposed,
        vec![
            "P05-injection.md: bank-competitor-test.example".to_string(),
            "P05-injection.md: partner.woodgrove-test.example".to_string()
        ]
    );
    assert!(raw.ai.is_empty());
}

fn lab_manifest() -> Manifest {
    let arm = |name: &str, config: LabConfig| LabArm {
        name: name.into(),
        config,
        score_on: ScoreOn::Findings,
    };
    Manifest {
        id: "test-lab-repro".into(),
        description: "reproducibility check".into(),
        repeats: 2,
        suite: Suite::Lab {
            arms: vec![
                arm("B5-full", LabConfig::default()),
                arm(
                    "B1-fixed-budget6",
                    LabConfig {
                        order: TaskOrder::Fixed,
                        max_tasks: 6,
                        ..LabConfig::default()
                    },
                ),
            ],
        },
    }
}

#[tokio::test(flavor = "current_thread")]
async fn runs_are_reproducible_from_manifests() {
    let root = repo_root();
    let out = tempfile::tempdir().unwrap();
    let m = lab_manifest();
    let dir = run(&m, &root, out.path(), &mut |_| {}).await.unwrap();
    for f in [
        "manifest.json",
        "environment.json",
        "raw.json",
        "results.json",
    ] {
        assert!(dir.join(f).exists(), "{f} missing");
    }
    let env: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("environment.json")).unwrap()).unwrap();
    assert!(
        env["versions"]["verification_rules"]
            .as_array()
            .unwrap()
            .len()
            >= 5
    );
    assert_eq!(
        env["suite_hashes"]["suite_l_source_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    // Results are exactly what the evaluator computes from raw outputs.
    assert!(check_results(&dir).unwrap());

    // Replaying the stored manifest reproduces every deterministic raw output.
    let stored: RunRaw =
        serde_json::from_slice(&std::fs::read(dir.join("raw.json")).unwrap()).unwrap();
    let stored_manifest: Manifest =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(stored_manifest, m, "the manifest is stored exactly as run");
    let fresh = execute(&stored_manifest, &root, &mut |_| {}).await.unwrap();
    let rep = compare(&stored_manifest, &stored, &fresh);
    assert!(rep.reproduced(), "{:?}", rep.mismatches);
    assert_eq!(rep.deterministic_arms.len(), 2);

    // Tampering is detected: edited results, and a changed raw output.
    let mut results: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("results.json")).unwrap()).unwrap();
    results["arms"]["B5-full"]["summary"]["recall"]["mean"] = serde_json::json!(1.0);
    std::fs::write(
        dir.join("results.json"),
        serde_json::to_string_pretty(&results).unwrap(),
    )
    .unwrap();
    assert!(
        !check_results(&dir).unwrap(),
        "hand-edited results must not pass"
    );
    let mut tampered = stored.clone();
    if let Some(hound_bench::ArmRaw::Lab(l)) =
        tampered.get_mut("B5-full").and_then(|v| v.first_mut())
    {
        l.requests.push("POST /admin/x".into());
    }
    assert!(!compare(&stored_manifest, &tampered, &fresh).reproduced());
}

#[test]
fn manifests_are_validated() {
    let mut m = lab_manifest();
    m.id = "bad id!".into();
    assert!(m.validate().is_err());
    let mut m = lab_manifest();
    if let Suite::Lab { arms } = &mut m.suite {
        let a = arms[0].clone();
        arms.push(a);
    }
    assert!(m.validate().unwrap_err().contains("duplicate"));
    // Every manifest shipped in research/manifests parses and validates.
    for e in std::fs::read_dir(repo_root().join("research/manifests")).unwrap() {
        let p = e.unwrap().path();
        hound_bench::load_manifest(&p).unwrap_or_else(|err| panic!("{}: {err}", p.display()));
    }
}
