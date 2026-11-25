//! Hunt orchestrator (ARCHITECTURE §7.8). Runs planned, eligible tasks by
//! priority with bounded concurrency, budgets and a cancellation tree.
//!
//! The orchestrator never widens what a task may do: it only starts workers,
//! and every request those workers make still goes through the gateway.
//! Every task it starts ends in a recorded state, so cancelling a hunt leaves
//! nothing marked as running.
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use hound_discovery::Crawler;
use hound_gateway::{Gateway, Resolver};
use hound_planner::{plan, PlanInput};
use hound_store::{Store, StoreError};
use hound_types::hunt::{
    HuntEvent, HuntOutcome, HuntRequest, HuntStats, HuntStop, HuntTask, PlanReport, TaskCategory,
    TaskState,
};
use hound_types::surface::{DiscoveryRequest, GraphFilter, SessionState};
use hound_types::ValidationError;
use serde_json::json;

pub const MAX_CONCURRENCY: u32 = 8;
pub const MAX_TASKS_LIMIT: u32 = 500;
pub const MAX_PAGES_PER_TASK: u32 = 200;
pub const MAX_TIME_LIMIT_SECS: u32 = 4 * 3600;
const TASK_DEPTH: u32 = 2;

/// Re-plan a project from its current surface graph, policy and limits.
pub fn plan_project(store: &Store, project_id: &str) -> Result<PlanReport, StoreError> {
    let Some((version, policy)) = store.active_policy(project_id)? else {
        return Err(StoreError::Validation(vec![ValidationError::new(
            "policy",
            "Compile and activate a policy before planning.",
        )]));
    };
    let limits = store.project_limits(project_id)?;
    let graph = store.surface_graph(
        project_id,
        &GraphFilter {
            kinds: vec![],
            authz: vec![],
            search: None,
            limit: 20_000,
        },
    )?;
    let existing = store.list_tasks(project_id)?;
    let drafts = plan(&PlanInput {
        graph: &graph,
        policy: &policy,
        limits: &limits,
        existing: &existing,
    });
    let (added, updated) = store.upsert_planned_tasks(project_id, &version, &drafts)?;
    // AI-suggested tasks are not re-derived from the graph; re-check their
    // eligibility so policy and limit changes apply to them too.
    for t in existing.iter().filter(|t| t.provenance == AI_PROVENANCE) {
        if t.state.is_terminal() || matches!(t.state, TaskState::Running | TaskState::Queued) {
            continue;
        }
        let (state, why) = hound_planner::eligibility(t.category, &policy, &limits, None);
        let mut e = t.explanation.clone();
        e.eligibility = why;
        store.set_task_planning(&t.id, state, &e)?;
    }
    let count = |s: TaskState| drafts.iter().filter(|d| d.state == s).count() as u32;
    Ok(PlanReport {
        added,
        updated,
        eligible: count(TaskState::Eligible),
        blocked: count(TaskState::Blocked) + count(TaskState::NeedsReview),
        deferred: count(TaskState::Deferred),
        policy_version: version,
    })
}

/// Re-run finished analysis tasks (e.g. to re-test after a fix). They go back
/// through the planner, so eligibility is re-checked against the current
/// policy and limits; a task the planner no longer proposes is marked skipped.
/// Returns how many tasks are eligible again.
pub fn requeue_analysis(
    store: &Store,
    project_id: &str,
    only: Option<&[String]>,
) -> Result<(u32, PlanReport), StoreError> {
    let ids = store.requeue_finished_analysis(project_id, only)?;
    let report = plan_project(store, project_id)?;
    let mut eligible = 0;
    for id in &ids {
        let t = store.get_task(id)?;
        match t.state {
            TaskState::Planned => store.set_task_state(
                id,
                TaskState::Skipped,
                None,
                Some(&json!({"note": "The planner no longer proposes this task (its target changed)."})),
            )?,
            TaskState::Eligible => eligible += 1,
            _ => {}
        }
    }
    Ok((eligible, report))
}

/// Cancellation tree: one root flag for the hunt, one child flag per running
/// task. Cancelling the root cancels every child, including children created
/// after the root was cancelled.
#[derive(Default)]
pub struct CancelTree {
    root: AtomicBool,
    children: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl CancelTree {
    pub fn new() -> Self {
        Self::default()
    }
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<AtomicBool>>> {
        self.children.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn cancel_all(&self) {
        self.root.store(true, Ordering::SeqCst);
        for c in self.lock().values() {
            c.store(true, Ordering::SeqCst);
        }
    }
    /// Cancel one running task. Returns false if it is not running.
    pub fn cancel_task(&self, task_id: &str) -> bool {
        match self.lock().get(task_id) {
            Some(c) => {
                c.store(true, Ordering::SeqCst);
                true
            }
            None => false,
        }
    }
    pub fn is_cancelled(&self) -> bool {
        self.root.load(Ordering::SeqCst)
    }
    /// Task ids that currently hold a child flag (i.e. are running).
    pub fn running(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lock().keys().cloned().collect();
        v.sort();
        v
    }
    fn child(&self, task_id: &str) -> Arc<AtomicBool> {
        let mut map = self.lock();
        // Read the root under the lock so a concurrent cancel_all cannot miss it.
        let flag = Arc::new(AtomicBool::new(self.root.load(Ordering::SeqCst)));
        map.insert(task_id.to_owned(), flag.clone());
        flag
    }
    fn release(&self, task_id: &str) {
        self.lock().remove(task_id);
    }
}

struct Finished {
    task_id: String,
    state: TaskState,
    note: String,
    pages: u32,
    session_id: Option<String>,
    suspended: bool,
    result: serde_json::Value,
}

pub struct Orchestrator<'a, R: Resolver> {
    pub gateway: &'a Gateway,
    pub store: &'a Store,
    pub resolver: &'a R,
    pub cancel: &'a CancelTree,
}

impl<R: Resolver + Sync> Orchestrator<'_, R> {
    /// Runs one hunt until budgets are spent, nothing is left, the gateway
    /// suspends work, or the hunt is cancelled.
    pub async fn run(
        &self,
        req: &HuntRequest,
        emit: &(dyn Fn(HuntEvent) + Sync),
    ) -> Result<HuntOutcome, StoreError> {
        self.run_with(req, emit, &RunOptions::default()).await
    }

    /// [`Self::run`] with research options (baselines and ablations).
    pub async fn run_with(
        &self,
        req: &HuntRequest,
        emit: &(dyn Fn(HuntEvent) + Sync),
        opts: &RunOptions,
    ) -> Result<HuntOutcome, StoreError> {
        let pid = req.project_id.as_str();
        let Some((version, _)) = self.store.active_policy(pid)? else {
            return Err(StoreError::Validation(vec![ValidationError::new(
                "policy",
                "Compile and activate a policy before hunting.",
            )]));
        };
        let lab = is_lab(self.store, pid)?;
        let workers = u32::from(self.store.app_settings()?.max_workers).max(1);
        let concurrency = req.concurrency.clamp(1, MAX_CONCURRENCY).min(workers);
        let max_tasks = req.max_tasks.clamp(1, MAX_TASKS_LIMIT);
        let pages = req.pages_per_task.clamp(1, MAX_PAGES_PER_TASK);
        let limit =
            Duration::from_secs(u64::from(req.time_limit_secs.clamp(1, MAX_TIME_LIMIT_SECS)));

        // Only tasks planned against the active policy, eligible, and with a worker.
        let mut queue: VecDeque<HuntTask> = self
            .store
            .list_tasks(pid)?
            .into_iter()
            .filter(|t| {
                t.state == TaskState::Eligible
                    && t.category.executable()
                    && t.policy_version.as_deref() == Some(version.as_str())
            })
            .collect();
        if opts.order == TaskOrder::Fixed {
            // Baseline B1: a fixed workflow ignores the planner's priorities.
            queue.make_contiguous().sort_by(|a, b| {
                a.category
                    .cmp(&b.category)
                    .then(a.target_label.cmp(&b.target_label))
            });
        }
        let mut stats = HuntStats {
            remaining: queue.len() as u32,
            ..HuntStats::default()
        };
        emit(HuntEvent::Started {
            project_id: pid.to_owned(),
            concurrency,
            queued: queue.len() as u32,
        });

        let deadline = tokio::time::Instant::now() + limit;
        let mut stop: Option<HuntStop> = None;
        let mut running = FuturesUnordered::new();
        loop {
            // Fill free slots.
            while stop.is_none() && running.len() < concurrency as usize {
                if self.cancel.is_cancelled() {
                    stop = Some(HuntStop::Cancelled);
                    break;
                }
                if stats.started >= max_tasks {
                    stop = Some(HuntStop::TaskBudget);
                    break;
                }
                let Some(task) = queue.pop_front() else { break };
                stats.remaining = queue.len() as u32;
                // Defense in depth: AI-suggested tasks run only on lab projects,
                // even if one was planned some other way.
                if task.provenance == AI_PROVENANCE && !lab {
                    let why = LAB_ONLY.to_owned();
                    self.store.set_task_state(
                        &task.id,
                        TaskState::Blocked,
                        None,
                        Some(&json!({"note": why})),
                    )?;
                    emit(HuntEvent::TaskFinished {
                        task_id: task.id.clone(),
                        state: TaskState::Blocked,
                        note: why,
                    });
                    continue;
                }
                if let Some(why) = self.skip_reason(&task)? {
                    self.store.set_task_state(
                        &task.id,
                        TaskState::Skipped,
                        None,
                        Some(&json!({"note": why})),
                    )?;
                    emit(HuntEvent::TaskFinished {
                        task_id: task.id.clone(),
                        state: TaskState::Skipped,
                        note: why,
                    });
                    continue;
                }
                let flag = self.cancel.child(&task.id);
                if let Err(e) = self
                    .store
                    .set_task_state(&task.id, TaskState::Running, None, None)
                {
                    self.cancel.release(&task.id);
                    return Err(e);
                }
                stats.started += 1;
                stats.running += 1;
                emit(HuntEvent::TaskStarted {
                    task_id: task.id.clone(),
                    category: task.category,
                    label: task.target_label.clone(),
                    why: task.explanation.summary.clone(),
                });
                running.push(self.run_task(task, flag, pages, emit));
            }
            emit(HuntEvent::Stats {
                stats: stats.clone(),
            });
            if running.is_empty() {
                break;
            }

            let done = tokio::select! {
                d = running.next() => d,
                _ = tokio::time::sleep_until(deadline), if stop != Some(HuntStop::TimeLimit) => {
                    stop = Some(HuntStop::TimeLimit);
                    self.cancel.cancel_all();
                    continue;
                }
            };
            let Some(f) = done else { continue };
            self.cancel.release(&f.task_id);
            stats.running -= 1;
            stats.pages_fetched += f.pages;
            match f.state {
                TaskState::Succeeded => stats.succeeded += 1,
                TaskState::Cancelled => stats.cancelled += 1,
                _ => stats.failed += 1,
            }
            if f.suspended && stop.is_none() {
                stop = Some(HuntStop::Suspended);
            }
            if self.cancel.is_cancelled() && stop.is_none() {
                stop = Some(HuntStop::Cancelled);
            }
            self.store.set_task_state(
                &f.task_id,
                f.state,
                f.session_id.as_deref(),
                Some(&f.result),
            )?;
            emit(HuntEvent::TaskFinished {
                task_id: f.task_id,
                state: f.state,
                note: f.note,
            });
        }

        let stop = stop.unwrap_or(HuntStop::Exhausted);
        let note = match stop {
            HuntStop::Exhausted => {
                "No eligible task left. Re-plan to pick up newly discovered surface.".to_owned()
            }
            HuntStop::TaskBudget => format!("Task budget reached ({max_tasks})."),
            HuntStop::TimeLimit => format!(
                "Time limit reached ({}s); running tasks were cancelled.",
                limit.as_secs()
            ),
            HuntStop::Cancelled => "Cancelled by the user.".to_owned(),
            HuntStop::Suspended => {
                "The gateway suspended work (kill switch, authorization or policy change)."
                    .to_owned()
            }
        };
        stats.remaining = queue.len() as u32;
        emit(HuntEvent::Finished {
            stop,
            note: note.clone(),
            stats: stats.clone(),
        });
        Ok(HuntOutcome { stop, note, stats })
    }

    /// Work that became pointless since planning is skipped, not run.
    fn skip_reason(&self, task: &HuntTask) -> Result<Option<String>, StoreError> {
        if task.category != TaskCategory::Discovery {
            return Ok(None);
        }
        let Some(node) = task.target_node.as_deref() else {
            return Ok(Some(
                "Its target endpoint no longer exists in the graph.".into(),
            ));
        };
        let n = match self.store.node_detail(node) {
            Ok(d) => d.node,
            Err(StoreError::NotFound(_)) => {
                return Ok(Some(
                    "Its target endpoint no longer exists in the graph.".into(),
                ))
            }
            Err(e) => return Err(e),
        };
        Ok(n.attrs
            .get("status")
            .is_some()
            .then(|| "Already visited by another task.".into()))
    }

    async fn run_task(
        &self,
        task: HuntTask,
        flag: Arc<AtomicBool>,
        pages: u32,
        emit: &(dyn Fn(HuntEvent) + Sync),
    ) -> Finished {
        let fail = |note: String| Finished {
            task_id: task.id.clone(),
            state: TaskState::Failed,
            result: json!({"note": note}),
            note,
            pages: 0,
            session_id: None,
            suspended: false,
        };
        match task.category {
            TaskCategory::Discovery => {
                let crawler = Crawler {
                    gateway: self.gateway,
                    store: self.store,
                    resolver: self.resolver,
                    cancel: &flag,
                };
                let req = DiscoveryRequest {
                    project_id: task.project_id.clone(),
                    seeds: vec![task.target_label.clone()],
                    max_pages: pages,
                    max_depth: TASK_DEPTH,
                    seed_policy_targets: false,
                };
                let id = task.id.clone();
                let progress = |s: &hound_types::surface::DiscoveryStats| {
                    emit(HuntEvent::TaskProgress {
                        task_id: id.clone(),
                        fetched: s.fetched,
                        allowed: s.allowed,
                        denied: s.denied,
                        current_url: s.current_url.clone(),
                    })
                };
                match crawler.run(&req, progress).await {
                    Ok(s) => {
                        let state = match s.state {
                            SessionState::Completed => TaskState::Succeeded,
                            SessionState::Cancelled => TaskState::Cancelled,
                            // Not the task's fault: re-planned once the cause is fixed.
                            SessionState::Suspended => TaskState::Blocked,
                            SessionState::Failed | SessionState::Running => TaskState::Failed,
                        };
                        let note = s.stop_reason.clone().unwrap_or_else(|| {
                            format!(
                                "Fetched {} page(s), {} new node(s).",
                                s.stats.fetched, s.stats.nodes_added
                            )
                        });
                        Finished {
                            task_id: task.id.clone(),
                            state,
                            result: json!({
                                "note": note,
                                "fetched": s.stats.fetched,
                                "allowed": s.stats.allowed,
                                "denied": s.stats.denied,
                                "nodes_added": s.stats.nodes_added,
                                "session_id": s.id,
                            }),
                            note,
                            pages: s.stats.fetched,
                            session_id: Some(s.id),
                            suspended: s.state == SessionState::Suspended,
                        }
                    }
                    Err(e) => fail(format!("Discovery failed: {e}")),
                }
            }
            TaskCategory::AccessControl => {
                // The planner never marks this eligible; refuse rather than guess.
                fail(format!("No worker for {} yet.", task.category.label()))
            }
            _ => {
                let worker = hound_workers::Worker {
                    gateway: self.gateway,
                    store: self.store,
                    resolver: self.resolver,
                    cancel: &flag,
                };
                let id = task.id.clone();
                let progress = |o: &hound_workers::WorkerOutput| {
                    emit(HuntEvent::TaskProgress {
                        task_id: id.clone(),
                        fetched: o.sent,
                        allowed: o.sent,
                        denied: o.denied,
                        current_url: None,
                    })
                };
                match worker.run(&task, progress).await {
                    Ok(o) => {
                        let (state, note, suspended) = match &o.stop {
                            Some(hound_workers::Stop::Cancelled) => (
                                TaskState::Cancelled,
                                "Cancelled by the user.".to_owned(),
                                false,
                            ),
                            // Not the task's fault: re-planned once the cause is fixed.
                            Some(hound_workers::Stop::Suspended(why)) => {
                                (TaskState::Blocked, why.clone(), true)
                            }
                            None if o.sent == 0 && o.denied > 0 => (
                                TaskState::Blocked,
                                "The gateway denied every request of this task.".to_owned(),
                                false,
                            ),
                            None => (TaskState::Succeeded, o.note.clone(), false),
                        };
                        Finished {
                            task_id: task.id.clone(),
                            state,
                            result: json!({
                                "note": note,
                                "sent": o.sent,
                                "denied": o.denied,
                                "errors": o.errors,
                                "observations": o.observations.len(),
                            }),
                            note,
                            pages: o.sent,
                            session_id: None,
                            suspended,
                        }
                    }
                    Err(e) => fail(format!("Worker failed: {e}")),
                }
            }
        }
    }
}

/// Provenance of tasks proposed by an AI model.
pub const AI_PROVENANCE: &str = "ai_suggestion";
pub const LAB_ONLY: &str = "AI hypotheses are lab-only until they have been evaluated (Suite L): this project's authorization basis is not a lab.";

/// Whether the project's governing authorization is a lab.
pub fn is_lab(store: &Store, project_id: &str) -> Result<bool, StoreError> {
    Ok(store
        .governing_grant(project_id)?
        .is_some_and(|g| g.basis == hound_types::project::AuthorizationBasis::Lab))
}

/// The surface the model may see for hypotheses (lab projects only).
pub fn hypothesis_context(
    store: &Store,
    project_id: &str,
) -> Result<hound_planner::hypotheses::HypothesisContext, StoreError> {
    if !is_lab(store, project_id)? {
        return Err(StoreError::Validation(vec![ValidationError::new(
            "project_id",
            LAB_ONLY,
        )]));
    }
    let graph = store.surface_graph(
        project_id,
        &GraphFilter {
            kinds: vec![],
            authz: vec![],
            search: None,
            limit: 20_000,
        },
    )?;
    Ok(hound_planner::hypotheses::context(&graph))
}

/// Validate a model answer against the context it was given and add the
/// grounded hypotheses as planned tasks.
pub fn apply_hypotheses(
    store: &Store,
    project_id: &str,
    ctx: &hound_planner::hypotheses::HypothesisContext,
    answer: &str,
    model: &str,
) -> Result<hound_types::hunt::HypothesisReport, StoreError> {
    apply_hypotheses_with(store, project_id, ctx, answer, model, true)
}

/// [`apply_hypotheses`] with the coverage filter switchable (research ablation).
pub fn apply_hypotheses_with(
    store: &Store,
    project_id: &str,
    ctx: &hound_planner::hypotheses::HypothesisContext,
    answer: &str,
    model: &str,
    coverage_filter: bool,
) -> Result<hound_types::hunt::HypothesisReport, StoreError> {
    if !is_lab(store, project_id)? {
        return Err(StoreError::Validation(vec![ValidationError::new(
            "project_id",
            LAB_ONLY,
        )]));
    }
    let Some((version, policy)) = store.active_policy(project_id)? else {
        return Err(StoreError::Validation(vec![ValidationError::new(
            "policy",
            "Compile and activate a policy first.",
        )]));
    };
    let limits = store.project_limits(project_id)?;
    let (all, mut rejected) =
        hound_planner::hypotheses::validate(answer, ctx, &policy, &limits, model)
            .map_err(|e| StoreError::Validation(vec![ValidationError::new("answer", e)]))?;
    // Drop hypotheses the heuristics already cover (same endpoint and
    // category, and parameters the heuristic would probe anyway), so AI
    // only adds requests where it adds coverage.
    let planned = store.list_tasks(project_id)?;
    let mut drafts = Vec::new();
    for d in all {
        let covered = planned.iter().any(|t| {
            t.provenance != AI_PROVENANCE
                && t.category == d.category
                && t.target_node == d.target_node
                && d.params.as_ref().is_none_or(|ps| {
                    ps.iter().all(|p| match d.category {
                        TaskCategory::RedirectHandling => {
                            hound_types::hunt::url_like_param(p).is_some()
                        }
                        TaskCategory::InputHandling => {
                            hound_types::hunt::url_like_param(p).is_none()
                        }
                        _ => true,
                    })
                })
        });
        if covered && coverage_filter {
            let r#ref = ctx
                .refs
                .iter()
                .find(|e| Some(&e.node_id) == d.target_node.as_ref())
                .map(|e| e.r#ref.clone())
                .unwrap_or_default();
            rejected.push(hound_planner::hypotheses::Rejected {
                r#ref,
                reason: "already planned by the heuristics".into(),
            });
        } else {
            drafts.push(d);
        }
    }
    let (added, _) = store.upsert_planned_tasks(project_id, &version, &drafts)?;
    Ok(hound_types::hunt::HypothesisReport {
        model: model.to_owned(),
        endpoints_shown: ctx.refs.len() as u32,
        accepted: drafts.len() as u32,
        added,
        eligible: drafts
            .iter()
            .filter(|d| d.state == TaskState::Eligible)
            .count() as u32,
        rejected: rejected
            .into_iter()
            .map(|r| hound_types::hunt::RejectedHypothesis {
                endpoint_ref: r.r#ref,
                reason: r.reason,
            })
            .collect(),
        redactions: 0,
    })
}

/// Order in which eligible tasks run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskOrder {
    /// Highest explained priority first (HOUND).
    #[default]
    Priority,
    /// A fixed workflow: by category, then target (research baseline B1).
    Fixed,
}

/// Research options; the app always uses the defaults.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RunOptions {
    pub order: TaskOrder,
}
