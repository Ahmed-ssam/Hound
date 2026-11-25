//! Hunt planning and execution IPC (Phase 5). Hunts run in the background;
//! every event is pushed to the UI as `hunt://event`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hound_gateway::SystemResolver;
use hound_orchestrator::{
    plan_project, CancelTree, Orchestrator, MAX_CONCURRENCY, MAX_PAGES_PER_TASK, MAX_TASKS_LIMIT,
    MAX_TIME_LIMIT_SECS,
};
use hound_types::hunt::{HuntEvent, HuntRequest, HuntTask, PlanReport};
use hound_types::ids::is_valid_id;
use hound_types::{HoundError, ValidationError};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::AppState;

type R<T> = Result<T, HoundError>;

fn store<'a>(s: &'a State<'_, AppState>) -> R<&'a hound_store::Store> {
    s.store
        .as_ref()
        .map_err(|e| HoundError::Storage(format!("database unavailable: {e}")))
}

fn invalid(field: &str, msg: impl Into<String>) -> HoundError {
    HoundError::Validation(vec![ValidationError::new(field, msg)])
}

fn id(field: &str, v: &str) -> R<()> {
    if is_valid_id(v) {
        Ok(())
    } else {
        Err(invalid(field, "Invalid identifier."))
    }
}

fn range(field: &str, v: u32, max: u32) -> R<()> {
    if (1..=max).contains(&v) {
        Ok(())
    } else {
        Err(invalid(field, format!("Between 1 and {max}.")))
    }
}

#[derive(Clone, Serialize)]
struct Envelope<'a> {
    project_id: &'a str,
    event: &'a HuntEvent,
    /// Set when the hunt could not run at all.
    error: Option<String>,
}

/// Re-plan from the current surface graph, policy and project limits.
#[tauri::command]
pub async fn hunt_plan(state: State<'_, AppState>, project_id: String) -> R<PlanReport> {
    id("project_id", &project_id)?;
    let s = store(&state)?;
    s.get_project(&project_id)?;
    let report = plan_project(s, &project_id)?;
    let _ = s.log_activity(
        Some(&project_id),
        "info",
        "hunt",
        &format!(
            "Planned: {} new, {} updated; {} eligible, {} blocked, {} deferred",
            report.added, report.updated, report.eligible, report.blocked, report.deferred
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn tasks_list(state: State<'_, AppState>, project_id: String) -> R<Vec<HuntTask>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_tasks(&project_id)?)
}

/// Start a hunt in the background. Returns immediately.
#[tauri::command]
pub async fn hunt_start(app: AppHandle, state: State<'_, AppState>, req: HuntRequest) -> R<()> {
    id("project_id", &req.project_id)?;
    range("max_tasks", req.max_tasks, MAX_TASKS_LIMIT)?;
    range("concurrency", req.concurrency, MAX_CONCURRENCY)?;
    range("time_limit_secs", req.time_limit_secs, MAX_TIME_LIMIT_SECS)?;
    range("pages_per_task", req.pages_per_task, MAX_PAGES_PER_TASK)?;
    store(&state)?.get_project(&req.project_id)?;
    if state
        .discovery
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains_key(&req.project_id)
    {
        return Err(invalid(
            "project_id",
            "Discovery is running for this project; wait for it to finish.",
        ));
    }
    let tree = Arc::new(CancelTree::new());
    {
        let mut hunts = state.hunts.lock().unwrap_or_else(|p| p.into_inner());
        if hunts.contains_key(&req.project_id) {
            return Err(invalid(
                "project_id",
                "A hunt is already running for this project.",
            ));
        }
        hunts.insert(req.project_id.clone(), tree.clone());
    }
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app2.state::<AppState>();
        let pid = req.project_id.clone();
        let last: Mutex<HashMap<String, Instant>> = Mutex::default();
        let emit = |e: HuntEvent| {
            // Progress is throttled per task; every state change is sent.
            if let HuntEvent::TaskProgress { task_id, .. } = &e {
                let mut l = last.lock().unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                if l.get(task_id)
                    .is_some_and(|t| now.duration_since(*t) < Duration::from_millis(250))
                {
                    return;
                }
                l.insert(task_id.clone(), now);
            }
            let _ = app2.emit(
                "hunt://event",
                Envelope {
                    project_id: &pid,
                    event: &e,
                    error: None,
                },
            );
        };
        let result = match st.store.as_ref() {
            Ok(store) => {
                let orch = Orchestrator {
                    gateway: &st.gateway,
                    store,
                    resolver: &SystemResolver,
                    cancel: &tree,
                };
                orch.run(&req, &emit).await.map_err(|e| e.to_string())
            }
            Err(e) => Err(e.clone()),
        };
        st.hunts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&pid);
        match result {
            Ok(out) => {
                if let Ok(s) = st.store.as_ref() {
                    let _ = s.log_activity(
                        Some(&pid),
                        "info",
                        "hunt",
                        &format!(
                            "{} — {} task(s) started, {} succeeded, {} pages",
                            out.note,
                            out.stats.started,
                            out.stats.succeeded,
                            out.stats.pages_fetched
                        ),
                    );
                    // New observations become findings and are checked by the
                    // deterministic rules right away (no network, no AI).
                    match hound_verify::sync(s, &pid) {
                        Ok(r) if r.findings_created + r.verified + r.strong_evidence > 0 => {
                            let _ = s.log_activity(
                                Some(&pid),
                                "info",
                                "findings",
                                &format!(
                                    "{} new finding(s); {} verified by rules, {} strong evidence",
                                    r.findings_created, r.verified, r.strong_evidence
                                ),
                            );
                        }
                        Ok(_) => {}
                        Err(e) => tracing::error!(error = %e, "findings sync failed"),
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "hunt failed");
                let ev = HuntEvent::Finished {
                    stop: hound_types::hunt::HuntStop::Suspended,
                    note: e.clone(),
                    stats: Default::default(),
                };
                let _ = app2.emit(
                    "hunt://event",
                    Envelope {
                        project_id: &pid,
                        event: &ev,
                        error: Some(e),
                    },
                );
            }
        }
    });
    Ok(())
}

/// Cancel the whole hunt: running tasks stop before their next request and
/// no new task starts.
#[tauri::command]
pub async fn hunt_cancel(state: State<'_, AppState>, project_id: String) -> R<bool> {
    id("project_id", &project_id)?;
    let hunts = state.hunts.lock().unwrap_or_else(|p| p.into_inner());
    Ok(match hunts.get(&project_id) {
        Some(t) => {
            t.cancel_all();
            true
        }
        None => false,
    })
}

/// Cancel one running task; the rest of the hunt continues.
#[tauri::command]
pub async fn hunt_cancel_task(
    state: State<'_, AppState>,
    project_id: String,
    task_id: String,
) -> R<bool> {
    id("project_id", &project_id)?;
    id("task_id", &task_id)?;
    let hunts = state.hunts.lock().unwrap_or_else(|p| p.into_inner());
    Ok(hunts
        .get(&project_id)
        .is_some_and(|t| t.cancel_task(&task_id)))
}

/// Running task ids, or `null` when no hunt is running for the project.
#[tauri::command]
pub async fn hunt_running(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Option<Vec<String>>> {
    id("project_id", &project_id)?;
    let hunts = state.hunts.lock().unwrap_or_else(|p| p.into_inner());
    Ok(hunts.get(&project_id).map(|t| t.running()))
}

/// Worker observations for a project, most severe first.
#[tauri::command]
pub async fn observations_list(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<hound_types::hunt::Observation>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_observations(&project_id)?)
}

/// Observations produced by one task.
#[tauri::command]
pub async fn task_observations(
    state: State<'_, AppState>,
    task_id: String,
) -> R<Vec<hound_types::hunt::Observation>> {
    id("task_id", &task_id)?;
    Ok(store(&state)?.task_observations(&task_id)?)
}

/// Re-run all finished analysis tasks (re-test after a fix). Eligibility is
/// re-checked by the planner. Returns how many are eligible again.
#[tauri::command]
pub async fn tasks_rerun_analysis(state: State<'_, AppState>, project_id: String) -> R<u32> {
    id("project_id", &project_id)?;
    let s = store(&state)?;
    if state
        .hunts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains_key(&project_id)
    {
        return Err(invalid(
            "project_id",
            "Wait for the running hunt to finish.",
        ));
    }
    let (n, _) = hound_orchestrator::requeue_analysis(s, &project_id, None)?;
    let _ = s.log_activity(
        Some(&project_id),
        "info",
        "hunt",
        &format!("{n} finished analysis task(s) queued to run again"),
    );
    Ok(n)
}

/// Ask the configured AI model which parameters deserve a closer look
/// (lab projects only). Only canonical URLs and parameter names are sent,
/// through the AI router (redaction, budget, log). Grounded hypotheses
/// become ordinary planned tasks; they never authorize or verify anything.
#[tauri::command]
pub async fn hunt_hypotheses(
    state: State<'_, AppState>,
    project_id: String,
) -> R<hound_types::hunt::HypothesisReport> {
    id("project_id", &project_id)?;
    let s = store(&state)?;
    let ctx = hound_orchestrator::hypothesis_context(s, &project_id)?;
    if ctx.refs.is_empty() {
        return Err(invalid(
            "project_id",
            "No fetched in-scope endpoint with parameters yet; run discovery first.",
        ));
    }
    let schema = hound_planner::hypotheses::json_schema();
    let out = hound_ai::router::run(
        s,
        &hound_ai::router::Task {
            kind: hound_types::ai::AiTaskKind::HuntHypotheses,
            privacy: hound_ai::router::PrivacyClass::Project,
            project_id: Some(&project_id),
            system: hound_planner::hypotheses::SYSTEM_PROMPT,
            input: &ctx.input,
            json_schema: Some(&schema),
            prompt_version: hound_planner::hypotheses::PROMPT_VERSION,
            cacheable: false,
        },
    )
    .await
    .map_err(|e| invalid("ai", e.to_string()))?;
    let mut report =
        hound_orchestrator::apply_hypotheses(s, &project_id, &ctx, &out.text, &out.model)?;
    report.redactions = out.redactions;
    let _ = s.log_activity(
        Some(&project_id),
        "info",
        "ai",
        &format!(
            "AI hypotheses from {}: {} accepted, {} rejected by grounding checks",
            report.model,
            report.accepted,
            report.rejected.len()
        ),
    );
    Ok(report)
}
