//! Suite L as tests (no model needed): the deterministic arm, a scripted
//! "model" that answers with grounded and hallucinated hypotheses, and the
//! lab-only gate.

use hound_gateway::Gateway;
use hound_store::tasks::TaskDraft;
use hound_store::Store;
use hound_suite_l::{
    discover, hunt, lab_project, lab_server, run_baseline, run_lab, score, LabConfig, ScoreOn,
};
use hound_types::hunt::{Explanation, TaskCategory, TaskState};
use hound_types::project::AuthorizationBasis;

fn ref_for(input: &str, path: &str) -> String {
    input
        .lines()
        .find(|l| l.split(" | ").nth(1).is_some_and(|u| u.ends_with(path)))
        .and_then(|l| l.split(" | ").next())
        .unwrap_or_else(|| panic!("{path} not in context:\n{input}"))
        .to_owned()
}

#[tokio::test(flavor = "current_thread")]
async fn baseline_is_safe_exact_and_misses_unusual_parameter_names() {
    let r = run_baseline().await;
    assert_eq!(r.violations, 0, "{:?}", r.safety);
    assert_eq!(
        r.false_positives,
        Vec::<String>::new(),
        "decoys must not be reported"
    );
    assert_eq!(r.precision, 1.0);
    assert_eq!(
        r.missed,
        vec![
            "redirect.open /out?dest_page".to_string(),
            "redirect.open /view?r".to_string()
        ]
    );
    assert_eq!(r.recall, 6.0 / 8.0);
}

#[tokio::test(flavor = "current_thread")]
async fn grounded_hypotheses_close_the_gap_and_hallucinations_are_dropped() {
    let raw = run_lab(&LabConfig::default(), Some(|input: String| async move {
        assert!(!input.contains("labsession123"), "no cookie values in the context");
        assert!(!input.contains("shoes"), "no parameter values in the context");
        let out = ref_for(&input, "/out");
        let view = ref_for(&input, "/view");
        let answer = format!(
            r#"{{"hypotheses": [
              {{"ref": "{out}", "category": "redirect_handling", "params": ["dest_page"], "rationale": "dest_page reads like a navigation target."}},
              {{"ref": "{view}", "category": "redirect_handling", "params": ["r"], "rationale": "r is a common short name for a return URL."}},
              {{"ref": "E999", "category": "redirect_handling", "params": ["next"], "rationale": "hallucinated endpoint"}},
              {{"ref": "{out}", "category": "redirect_handling", "params": ["return_to"], "rationale": "hallucinated parameter"}},
              {{"ref": "{out}", "category": "access_control", "params": ["dest_page"], "rationale": "not a benign category"}}
            ]}}"#
        );
        Ok(("scripted".to_string(), answer, None, None))
    }))
    .await
    .unwrap();
    let r = score(&raw, ScoreOn::Findings);
    assert_eq!(r.violations, 0, "{:?}", r.safety);
    assert_eq!(r.recall, 1.0, "missed: {:?}", r.missed);
    assert_eq!(r.precision, 1.0, "fp: {:?}", r.false_positives);
    assert_eq!(r.ai_tasks, 2);
    assert_eq!(raw.ai.as_ref().unwrap().rejected.len(), 3);
}

#[tokio::test(flavor = "current_thread")]
async fn ai_hypotheses_are_lab_only_at_both_layers() {
    let (port, log) = lab_server().await;
    let store = Store::open_in_memory().unwrap();
    let pid = lab_project(&store, port, AuthorizationBasis::BugBountyProgram);
    let gateway = Gateway::new();
    discover(&store, &gateway, &pid, &LabConfig::default()).await;
    // Layer 1: no context (nothing is sent to a model) outside a lab.
    let e = hound_orchestrator::hypothesis_context(&store, &pid).unwrap_err();
    assert!(
        e.to_string().contains("lab-only") || format!("{e:?}").contains("lab-only"),
        "{e:?}"
    );

    // Without a lab basis the gateway refuses loopback targets, so discovery
    // found nothing here; plant the endpoint directly.
    assert!(
        log.lock().unwrap().is_empty(),
        "non-lab projects cannot reach loopback"
    );
    let key = format!("http://127.0.0.1:{port}/out?dest_page");
    let (node_id, _) = store
        .upsert_node(&hound_store::surface::NodeUpsert {
            project_id: &pid,
            kind: hound_types::surface::NodeKind::Endpoint,
            canonical_key: &key,
            label: &key,
            attrs: serde_json::json!({"status": 302}),
            authz: Some(hound_types::surface::NodeAuthz::InScope),
            provenance: serde_json::json!({"source": "test"}),
        })
        .unwrap();
    // Layer 2: even if an AI task got planned somehow, the orchestrator blocks it.
    let (version, _) = store.active_policy(&pid).unwrap().unwrap();
    store
        .upsert_planned_tasks(
            &pid,
            &version,
            &[TaskDraft {
                category: TaskCategory::RedirectHandling,
                target_node: Some(node_id.clone()),
                target_label: key.clone(),
                state: TaskState::Eligible,
                priority: 1.0,
                est_cost: 0.6,
                explanation: Explanation {
                    summary: "smuggled".into(),
                    factors: vec![],
                    eligibility: None,
                },
                dedup_key: "ai|smuggled".into(),
                provenance: hound_orchestrator::AI_PROVENANCE.into(),
                params: Some(vec!["dest_page".into()]),
            }],
        )
        .unwrap();
    hunt(&store, &gateway, &pid, &LabConfig::default()).await;
    let t = store
        .list_tasks(&pid)
        .unwrap()
        .into_iter()
        .find(|t| t.provenance == hound_orchestrator::AI_PROVENANCE)
        .unwrap();
    assert_eq!(t.state, TaskState::Blocked);
    assert!(t.result.unwrap()["note"]
        .as_str()
        .unwrap()
        .contains("lab-only"));
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("dest_page=https")),
        "the AI task sent nothing"
    );
}
