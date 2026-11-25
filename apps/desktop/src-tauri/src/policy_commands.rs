//! Policy Center IPC (Phase 2). Thin: validate ids, fetch/decode input, call
//! `hound_policy::service`, map errors.

use base64::Engine;
use hound_policy::service;
use hound_types::ids::is_valid_id;
use hound_types::policy::{
    IngestReport, NewPolicySource, PolicyActivation, PolicyConflict, PolicyRule, PolicySource,
    PolicyVersionInfo, ReviewAction, RuleBody, ScopeCheck, SnapshotText, SourceKind,
};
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

fn invalid(field: &str, msg: impl Into<String>) -> HoundError {
    HoundError::Validation(vec![ValidationError::new(field, msg)])
}

const LABEL_MAX: usize = 200;

#[tauri::command]
pub async fn policy_sources(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<PolicySource>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_policy_sources(&project_id)?)
}

#[tauri::command]
pub async fn policy_source_add(
    state: State<'_, AppState>,
    input: NewPolicySource,
) -> R<IngestReport> {
    id("project_id", &input.project_id)?;
    let st = store(&state)?;
    st.get_project(&input.project_id)?;
    let label = input
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty());
    if label.is_some_and(|l| l.chars().count() > LABEL_MAX) {
        return Err(invalid("label", "Label is too long."));
    }
    // Acquire the bytes first so a failed fetch never leaves an empty source behind.
    let (bytes, content_type, file_name, location, meta) = match input.kind {
        SourceKind::Url => {
            let url = input
                .location
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| invalid("location", "Enter the URL of the policy page."))?;
            let f = hound_fetch::fetch_document(url)
                .await
                .map_err(|e| invalid("location", e.to_string()))?;
            let meta = serde_json::json!({ "final_url": f.final_url, "http_status": f.status, "content_type": f.content_type });
            (f.bytes, f.content_type, None, Some(url.to_owned()), meta)
        }
        SourceKind::File => {
            let name = input
                .location
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .ok_or_else(|| invalid("location", "Missing file name."))?;
            let b64 = input
                .content_base64
                .as_deref()
                .ok_or_else(|| invalid("content", "Missing file content."))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| invalid("content", "File content is not valid base64."))?;
            (
                bytes,
                None,
                Some(name.to_owned()),
                Some(name.to_owned()),
                serde_json::json!({ "file_name": name }),
            )
        }
        SourceKind::Paste => {
            let text = input
                .text
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| invalid("text", "Paste the policy text."))?;
            (
                text.as_bytes().to_vec(),
                Some("text/plain".to_owned()),
                None,
                None,
                serde_json::json!({}),
            )
        }
    };
    let source_id =
        st.add_policy_source(&input.project_id, input.kind, location.as_deref(), label)?;
    Ok(service::ingest(
        st,
        &source_id,
        &bytes,
        content_type.as_deref(),
        file_name.as_deref(),
        meta,
    )?)
}

/// Re-fetch a URL source; a new snapshot is stored only if the content changed.
#[tauri::command]
pub async fn policy_source_refresh(
    state: State<'_, AppState>,
    source_id: String,
) -> R<IngestReport> {
    id("source_id", &source_id)?;
    let st = store(&state)?;
    let (_, kind, location) = st.policy_source_project(&source_id)?;
    let url = match (kind, location) {
        (SourceKind::Url, Some(u)) => u,
        _ => {
            return Err(invalid(
                "source_id",
                "Only URL sources can be re-fetched. Add the file or text again instead.",
            ))
        }
    };
    let f = hound_fetch::fetch_document(&url)
        .await
        .map_err(|e| invalid("location", e.to_string()))?;
    let meta = serde_json::json!({ "final_url": f.final_url, "http_status": f.status, "content_type": f.content_type });
    Ok(service::ingest(
        st,
        &source_id,
        &f.bytes,
        f.content_type.as_deref(),
        None,
        meta,
    )?)
}

#[tauri::command]
pub async fn policy_snapshot_text(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> R<SnapshotText> {
    id("snapshot_id", &snapshot_id)?;
    Ok(store(&state)?.snapshot_text(&snapshot_id)?)
}

#[tauri::command]
pub async fn policy_rules(state: State<'_, AppState>, project_id: String) -> R<Vec<PolicyRule>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_policy_rules(&project_id)?)
}

#[tauri::command]
pub async fn policy_rule_review(
    state: State<'_, AppState>,
    rule_id: String,
    action: ReviewAction,
) -> R<PolicyRule> {
    id("rule_id", &rule_id)?;
    Ok(service::review(store(&state)?, &rule_id, &action)?)
}

#[tauri::command]
pub async fn policy_rule_add(
    state: State<'_, AppState>,
    project_id: String,
    body: RuleBody,
) -> R<PolicyRule> {
    id("project_id", &project_id)?;
    Ok(service::add_manual_rule(
        store(&state)?,
        &project_id,
        &body,
    )?)
}

#[tauri::command]
pub async fn policy_conflicts(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<PolicyConflict>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_policy_conflicts(&project_id)?)
}

#[tauri::command]
pub async fn policy_conflict_acknowledge(
    state: State<'_, AppState>,
    conflict_id: String,
    note: String,
) -> R<()> {
    id("conflict_id", &conflict_id)?;
    if note.chars().count() > 1000 {
        return Err(invalid("note", "Note is too long."));
    }
    Ok(store(&state)?.acknowledge_conflict(&conflict_id, &note)?)
}

#[tauri::command]
pub async fn policy_compile(state: State<'_, AppState>, project_id: String) -> R<PolicyActivation> {
    id("project_id", &project_id)?;
    let (version, diff) = service::compile_and_activate(store(&state)?, &project_id)?;
    Ok(PolicyActivation { version, diff })
}

#[tauri::command]
pub async fn policy_versions(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<PolicyVersionInfo>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_policy_versions(&project_id)?)
}

#[tauri::command]
pub async fn policy_scope_check(
    state: State<'_, AppState>,
    project_id: String,
    input: String,
) -> R<ScopeCheck> {
    id("project_id", &project_id)?;
    if input.len() > 2048 {
        return Err(invalid("input", "Input is too long."));
    }
    Ok(service::scope_check(store(&state)?, &project_id, &input)?)
}
