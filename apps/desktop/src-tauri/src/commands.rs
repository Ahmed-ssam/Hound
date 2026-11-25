//! IPC command handlers. Thin by design: validate ids, call the store, map errors.

use hound_store::Store;
use hound_types::activity::{ActivityEntry, DashboardSummary};
use hound_types::ids::is_valid_id;
use hound_types::project::{NewProject, Project, ProjectPatch, ProjectStatus};
use hound_types::settings::{AppSettings, SettingsPatch};
use hound_types::system::{AppInfo, SystemSnapshot};
use hound_types::{HoundError, ValidationError};
use tauri::State;

use crate::{AppState, PHASE};

type R<T> = Result<T, HoundError>;

fn store<'a>(s: &'a State<'_, AppState>) -> R<&'a Store> {
    s.store
        .as_ref()
        .map_err(|e| HoundError::Storage(format!("database unavailable: {e}")))
}

fn check_id(id: &str) -> R<()> {
    if is_valid_id(id) {
        Ok(())
    } else {
        Err(HoundError::Validation(vec![ValidationError::new(
            "id",
            "Invalid identifier.",
        )]))
    }
}

#[tauri::command]
pub async fn app_info(state: State<'_, AppState>) -> R<AppInfo> {
    let schema_version = match &state.store {
        Ok(s) => s.schema_version().map_err(HoundError::from)?,
        Err(_) => 0,
    };
    Ok(AppInfo {
        name: "HOUND".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        data_dir: state.data_dir.display().to_string(),
        schema_version,
        phase: PHASE,
    })
}

#[tauri::command]
pub async fn dashboard_summary(state: State<'_, AppState>) -> R<DashboardSummary> {
    Ok(store(&state)?.dashboard_summary()?)
}

#[tauri::command]
pub async fn activity_recent(state: State<'_, AppState>, limit: u32) -> R<Vec<ActivityEntry>> {
    Ok(store(&state)?.recent_activity(limit.clamp(1, 200))?)
}

#[tauri::command]
pub async fn project_list(state: State<'_, AppState>, include_archived: bool) -> R<Vec<Project>> {
    Ok(store(&state)?.list_projects(include_archived)?)
}

#[tauri::command]
pub async fn project_get(state: State<'_, AppState>, id: String) -> R<Project> {
    check_id(&id)?;
    Ok(store(&state)?.get_project(&id)?)
}

#[tauri::command]
pub async fn project_create(state: State<'_, AppState>, input: NewProject) -> R<Project> {
    Ok(store(&state)?.create_project(&input)?)
}

#[tauri::command]
pub async fn project_update(
    state: State<'_, AppState>,
    id: String,
    patch: ProjectPatch,
) -> R<Project> {
    check_id(&id)?;
    Ok(store(&state)?.update_project(&id, &patch)?)
}

#[tauri::command]
pub async fn project_set_status(
    state: State<'_, AppState>,
    id: String,
    status: ProjectStatus,
) -> R<Project> {
    check_id(&id)?;
    Ok(store(&state)?.set_project_status(&id, status)?)
}

#[tauri::command]
pub async fn settings_get(state: State<'_, AppState>) -> R<AppSettings> {
    Ok(store(&state)?.app_settings()?)
}

#[tauri::command]
pub async fn settings_update(state: State<'_, AppState>, patch: SettingsPatch) -> R<AppSettings> {
    Ok(store(&state)?.update_app_settings(&patch)?)
}

#[tauri::command]
pub async fn system_snapshot(state: State<'_, AppState>) -> R<SystemSnapshot> {
    let mut probe = state.probe.lock().unwrap_or_else(|p| p.into_inner());
    Ok(probe.snapshot())
}
