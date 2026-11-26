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

/// Draft an AI submission narrative for each verified / strong-evidence finding
/// (Auto mode). Advisory only: the model receives HOUND's structured finding
/// and the request summaries (never raw response bodies), and its text never
/// changes a finding's state, severity or verification. Grounded: a draft is
/// kept only if it is about the finding's target.
#[tauri::command]
pub async fn findings_draft_ai(
    state: State<'_, AppState>,
    project_id: String,
) -> R<hound_types::findings::DraftReport> {
    use hound_types::findings::FindingState;
    use hound_types::report_draft as rd;
    id("project_id", &project_id)?;
    let s = store(&state)?;
    let project = s.get_project(&project_id)?;
    let program = project.program_name.as_deref();
    let findings = s.list_findings(&project_id)?;
    let mut drafted = 0u32;
    let mut redactions = 0u32;
    let mut skipped = Vec::new();
    let mut model = String::new();
    for f in findings {
        // Only findings worth submitting get a draft.
        if !matches!(
            f.state,
            FindingState::Verified | FindingState::StrongEvidence
        ) || f.severity == hound_types::findings::FindingSeverity::None
        {
            continue;
        }
        let evidence: Vec<String> = s
            .finding_evidence(&f.id)?
            .iter()
            .take(3)
            .map(|e| e.summary.clone())
            .collect();
        let input = rd::build_input(&rd::DraftInput {
            program,
            kind: &f.kind,
            title: &f.title,
            target: &f.target,
            severity: f.severity.as_str(),
            description: &f.description,
            impact: &f.impact,
            remediation: &f.remediation,
            evidence: &evidence,
        });
        let task = hound_ai::router::Task {
            kind: hound_types::ai::AiTaskKind::ReportDraft,
            privacy: hound_ai::router::PrivacyClass::Project,
            project_id: Some(&project_id),
            system: rd::SYSTEM_PROMPT,
            input: &input,
            json_schema: None,
            prompt_version: rd::PROMPT_VERSION,
            cacheable: false,
        };
        // Retry a transient cloud blip (server overload / network) a few times;
        // quota, auth and model errors still fail fast.
        match hound_ai::router::run_with_retry(s, &task, 3).await {
            Ok(out) => {
                model = out.model.clone();
                redactions += out.redactions;
                match rd::validate(&f.target, &out.text) {
                    Ok(text) => {
                        s.set_finding_ai_draft(&f.id, Some(&text))?;
                        drafted += 1;
                    }
                    Err(reason) => skipped.push((f.title.clone(), reason)),
                }
            }
            Err(e) => {
                // The whole round is reported; one model error is not fatal.
                skipped.push((f.title.clone(), e.to_string()));
            }
        }
    }
    let _ = s.log_activity(
        Some(&project_id),
        "info",
        "reports",
        &format!(
            "AI drafted {drafted} submission(s); {} skipped",
            skipped.len()
        ),
    );
    Ok(hound_types::findings::DraftReport {
        model,
        drafted,
        skipped,
        redactions,
    })
}
