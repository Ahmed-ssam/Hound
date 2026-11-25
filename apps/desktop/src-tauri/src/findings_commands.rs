//! Findings, verification and reports IPC (Phase 7).

use hound_report::{ExportedReport, RenderedReport, ReportOptions};
use hound_types::findings::{Finding, FindingAction, FindingDetail, SyncReport};
use hound_types::ids::is_valid_id;
use hound_types::{HoundError, ValidationError};
use tauri::State;

use crate::AppState;

type R<T> = Result<T, HoundError>;

fn store<'a>(s: &'a State<'_, AppState>) -> R<&'a hound_store::Store> {
    s.store
        .as_ref()
        .map_err(|e| HoundError::Storage(format!("database unavailable: {e}")))
}

fn id(field: &str, v: &str) -> R<()> {
    if is_valid_id(v) {
        Ok(())
    } else {
        Err(HoundError::Validation(vec![ValidationError::new(
            field,
            "Invalid identifier.",
        )]))
    }
}

/// Turn observations into findings and run the deterministic rules.
#[tauri::command]
pub async fn findings_sync(state: State<'_, AppState>, project_id: String) -> R<SyncReport> {
    id("project_id", &project_id)?;
    let s = store(&state)?;
    s.get_project(&project_id)?;
    Ok(hound_verify::sync(s, &project_id)?)
}

#[tauri::command]
pub async fn findings_list(state: State<'_, AppState>, project_id: String) -> R<Vec<Finding>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_findings(&project_id)?)
}

#[tauri::command]
pub async fn finding_detail(state: State<'_, AppState>, finding_id: String) -> R<FindingDetail> {
    id("finding_id", &finding_id)?;
    Ok(store(&state)?.finding_detail(&finding_id)?)
}

/// A person's decision: verify, dismiss, close or re-open (always recorded).
#[tauri::command]
pub async fn finding_action(
    state: State<'_, AppState>,
    finding_id: String,
    action: FindingAction,
) -> R<Finding> {
    id("finding_id", &finding_id)?;
    let s = store(&state)?;
    let f = hound_verify::apply_action(s, &finding_id, &action)?;
    let _ = s.log_activity(
        Some(&f.project_id),
        "info",
        "findings",
        &format!("Finding \"{}\" marked {} by you", f.title, f.state.as_str()),
    );
    Ok(f)
}

#[tauri::command]
pub async fn report_preview(
    state: State<'_, AppState>,
    project_id: String,
    options: ReportOptions,
) -> R<RenderedReport> {
    id("project_id", &project_id)?;
    Ok(hound_report::generate(
        store(&state)?,
        &project_id,
        &options,
    )?)
}

fn reports_dir(state: &State<'_, AppState>) -> std::path::PathBuf {
    state.data_dir.join("reports")
}

/// Write the report to HOUND's reports folder. The file name is generated
/// (slug + timestamp), never taken from the caller.
#[tauri::command]
pub async fn report_export(
    state: State<'_, AppState>,
    project_id: String,
    options: ReportOptions,
) -> R<ExportedReport> {
    id("project_id", &project_id)?;
    let s = store(&state)?;
    let r = hound_report::generate(s, &project_id, &options)?;
    let dir = reports_dir(&state);
    std::fs::create_dir_all(&dir).map_err(|e| HoundError::Storage(e.to_string()))?;
    let path = dir.join(&r.file_name);
    std::fs::write(&path, r.content.as_bytes()).map_err(|e| HoundError::Storage(e.to_string()))?;
    let _ = s.log_activity(
        Some(&project_id),
        "info",
        "reports",
        &format!(
            "Exported {} ({} finding(s), {} secret(s) scrubbed)",
            r.file_name, r.findings, r.redactions
        ),
    );
    Ok(ExportedReport {
        path: path.display().to_string(),
        redactions: r.redactions,
        findings: r.findings,
    })
}

/// Open the reports folder in the file manager.
#[tauri::command]
pub async fn reports_open_folder(state: State<'_, AppState>) -> R<()> {
    let dir = reports_dir(&state);
    std::fs::create_dir_all(&dir).map_err(|e| HoundError::Storage(e.to_string()))?;
    #[cfg(windows)]
    let opener = "explorer";
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let opener = "xdg-open";
    std::process::Command::new(opener)
        .arg(&dir)
        .spawn()
        .map_err(|e| HoundError::Storage(format!("could not open the folder: {e}")))?;
    Ok(())
}
