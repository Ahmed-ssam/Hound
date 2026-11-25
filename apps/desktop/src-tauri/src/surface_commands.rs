//! Surface discovery and graph IPC (Phase 4). Discovery runs in the
//! background; progress is pushed to the UI as `discovery://progress` events.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hound_discovery::{Crawler, MAX_DEPTH_LIMIT, MAX_PAGES_LIMIT};
use hound_gateway::SystemResolver;
use hound_types::ids::is_valid_id;
use hound_types::surface::{
    DiscoveryRequest, DiscoverySession, DiscoveryStats, GraphFilter, NodeDetail, SurfaceGraph,
};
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

#[derive(Clone, Serialize)]
struct Progress<'a> {
    project_id: &'a str,
    stats: &'a DiscoveryStats,
    done: bool,
    session: Option<&'a DiscoverySession>,
    error: Option<String>,
}

/// Start a discovery run in the background. Returns immediately.
#[tauri::command]
pub async fn discovery_start(
    app: AppHandle,
    state: State<'_, AppState>,
    req: DiscoveryRequest,
) -> R<()> {
    id("project_id", &req.project_id)?;
    if !(1..=MAX_PAGES_LIMIT).contains(&req.max_pages) {
        return Err(invalid(
            "max_pages",
            format!("Between 1 and {MAX_PAGES_LIMIT}."),
        ));
    }
    if req.max_depth > MAX_DEPTH_LIMIT {
        return Err(invalid("max_depth", format!("At most {MAX_DEPTH_LIMIT}.")));
    }
    if req.seeds.len() > 50 {
        return Err(invalid("seeds", "At most 50 seed URLs."));
    }
    for s in &req.seeds {
        hound_scope::parse_location(s.trim()).map_err(|e| invalid("seeds", format!("{s}: {e}")))?;
    }
    store(&state)?.get_project(&req.project_id)?;
    if state
        .hunts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains_key(&req.project_id)
    {
        return Err(invalid(
            "project_id",
            "A hunt is running for this project; wait for it to finish.",
        ));
    }
    let flag = Arc::new(AtomicBool::new(false));
    {
        let mut running = state.discovery.lock().unwrap_or_else(|p| p.into_inner());
        if running.contains_key(&req.project_id) {
            return Err(invalid(
                "project_id",
                "Discovery is already running for this project.",
            ));
        }
        running.insert(req.project_id.clone(), flag.clone());
    }
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app2.state::<AppState>();
        let pid = req.project_id.clone();
        let result = match st.store.as_ref() {
            Ok(store) => {
                let crawler = Crawler {
                    gateway: &st.gateway,
                    store,
                    resolver: &SystemResolver,
                    cancel: &flag,
                };
                let mut last = Instant::now() - Duration::from_secs(1);
                crawler
                    .run(&req, |stats| {
                        if last.elapsed() >= Duration::from_millis(250) {
                            last = Instant::now();
                            let _ = app2.emit(
                                "discovery://progress",
                                Progress {
                                    project_id: &pid,
                                    stats,
                                    done: false,
                                    session: None,
                                    error: None,
                                },
                            );
                        }
                    })
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e.clone()),
        };
        st.discovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&pid);
        let empty = DiscoveryStats::default();
        match result {
            Ok(session) => {
                let _ = app2.emit(
                    "discovery://progress",
                    Progress {
                        project_id: &pid,
                        stats: &session.stats,
                        done: true,
                        session: Some(&session),
                        error: None,
                    },
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "discovery failed");
                let _ = app2.emit(
                    "discovery://progress",
                    Progress {
                        project_id: &pid,
                        stats: &empty,
                        done: true,
                        session: None,
                        error: Some(e),
                    },
                );
            }
        }
    });
    Ok(())
}

/// Request cancellation; the worker stops before its next request.
#[tauri::command]
pub async fn discovery_cancel(state: State<'_, AppState>, project_id: String) -> R<bool> {
    id("project_id", &project_id)?;
    let running = state.discovery.lock().unwrap_or_else(|p| p.into_inner());
    Ok(match running.get(&project_id) {
        Some(f) => {
            f.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    })
}

#[tauri::command]
pub async fn discovery_running(state: State<'_, AppState>, project_id: String) -> R<bool> {
    id("project_id", &project_id)?;
    Ok(state
        .discovery
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains_key(&project_id))
}

#[tauri::command]
pub async fn discovery_sessions(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<DiscoverySession>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_sessions(&project_id)?)
}

#[tauri::command]
pub async fn surface_graph(
    state: State<'_, AppState>,
    project_id: String,
    filter: GraphFilter,
) -> R<SurfaceGraph> {
    id("project_id", &project_id)?;
    if filter.search.as_ref().is_some_and(|s| s.len() > 200) {
        return Err(invalid("search", "Search text is too long."));
    }
    Ok(store(&state)?.surface_graph(&project_id, &filter)?)
}

#[tauri::command]
pub async fn surface_node(state: State<'_, AppState>, node_id: String) -> R<NodeDetail> {
    id("node_id", &node_id)?;
    Ok(store(&state)?.node_detail(&node_id)?)
}
