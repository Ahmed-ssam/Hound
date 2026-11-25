//! Authorization and enforcement IPC (Phase 3).

use hound_gateway::{Decision, SystemResolver};
use hound_types::enforcement::{
    AuditVerification, DecisionRecord, OperationRequest, ProjectLimits,
};
use hound_types::ids::is_valid_id;
use hound_types::project::{AuthorizationGrant, NewAuthorizationDraft};
use hound_types::{HoundError, ValidationError};
use tauri::State;

use crate::AppState;

type R<T> = Result<T, HoundError>;

fn store<'a>(s: &'a State<'_, AppState>) -> R<&'a hound_store::Store> {
    s.store
        .as_ref()
        .map_err(|e| HoundError::Storage(format!("database unavailable: {e}")))
}

fn invalid(field: &str, msg: &str) -> HoundError {
    HoundError::Validation(vec![ValidationError::new(field, msg)])
}

fn id(field: &str, v: &str) -> R<()> {
    if is_valid_id(v) {
        Ok(())
    } else {
        Err(invalid(field, "Invalid identifier."))
    }
}

#[tauri::command]
pub async fn grants_list(
    state: State<'_, AppState>,
    project_id: String,
) -> R<Vec<AuthorizationGrant>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.list_grants(&project_id)?)
}

#[tauri::command]
pub async fn grant_create(
    state: State<'_, AppState>,
    project_id: String,
    draft: NewAuthorizationDraft,
) -> R<AuthorizationGrant> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.create_grant_draft(&project_id, &draft)?)
}

/// Attest and activate. `confirm` must be true: the user explicitly states they
/// are authorized under the current policy version (the UI shows that text).
#[tauri::command]
pub async fn grant_activate(
    state: State<'_, AppState>,
    grant_id: String,
    confirm: bool,
) -> R<AuthorizationGrant> {
    id("grant_id", &grant_id)?;
    if !confirm {
        return Err(invalid(
            "confirm",
            "Confirm the attestation to activate this authorization.",
        ));
    }
    Ok(store(&state)?.activate_grant(&grant_id)?)
}

#[tauri::command]
pub async fn grant_revoke(state: State<'_, AppState>, grant_id: String) -> R<AuthorizationGrant> {
    id("grant_id", &grant_id)?;
    Ok(store(&state)?.revoke_grant(&grant_id)?)
}

#[tauri::command]
pub async fn project_limits_get(
    state: State<'_, AppState>,
    project_id: String,
) -> R<ProjectLimits> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.project_limits(&project_id)?)
}

#[tauri::command]
pub async fn project_limits_set(
    state: State<'_, AppState>,
    project_id: String,
    limits: ProjectLimits,
) -> R<ProjectLimits> {
    id("project_id", &project_id)?;
    if limits
        .daily_request_budget
        .is_some_and(|b| b == 0 || b > 1_000_000)
    {
        return Err(invalid(
            "daily_request_budget",
            "Must be between 1 and 1,000,000.",
        ));
    }
    for h in &limits.header_values {
        let name_ok = !h.name.is_empty()
            && h.name.len() <= 64
            && h.name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let value_ok = !h.value.trim().is_empty()
            && h.value.len() <= 256
            && !h.value.chars().any(char::is_control);
        if !name_ok || !value_ok {
            return Err(invalid("header_values", "Header names may contain letters, digits and '-'; values must be 1–256 printable characters."));
        }
        if hound_types::enforcement::is_placeholder(&h.value) {
            return Err(invalid(
                "header_values",
                "That still looks like a placeholder; enter the real value.",
            ));
        }
    }
    let st = store(&state)?;
    st.set_project_limits(&project_id, &limits)?;
    Ok(st.project_limits(&project_id)?)
}

/// Gateway simulator: a real decision (including a real DNS lookup of the
/// host), recorded in the audit log as a simulation. No request is sent, no
/// rate budget is consumed, and the resulting permit cannot be used.
#[tauri::command]
pub async fn gateway_simulate(
    state: State<'_, AppState>,
    mut op: OperationRequest,
) -> R<DecisionRecord> {
    id("project_id", &op.project_id)?;
    if op.url.len() > 4096 {
        return Err(invalid("url", "URL is too long."));
    }
    op.dry_run = true;
    let st = store(&state)?;
    let d = state.gateway.decide(st, &SystemResolver, &op).await?;
    Ok(match d {
        Decision::Allow(p) => p.record().clone(),
        Decision::Deny(r) => *r,
    })
}

#[tauri::command]
pub async fn audit_recent(
    state: State<'_, AppState>,
    project_id: String,
    limit: u32,
) -> R<Vec<DecisionRecord>> {
    id("project_id", &project_id)?;
    Ok(store(&state)?.recent_decisions(&project_id, limit.clamp(1, 500))?)
}

#[tauri::command]
pub async fn audit_verify(state: State<'_, AppState>) -> R<AuditVerification> {
    Ok(store(&state)?.verify_audit_chain()?)
}

#[tauri::command]
pub async fn kill_switch_get(state: State<'_, AppState>) -> R<bool> {
    Ok(state.gateway.kill_switch_engaged())
}

#[tauri::command]
pub async fn kill_switch_set(state: State<'_, AppState>, engaged: bool) -> R<bool> {
    if engaged {
        state.gateway.engage_kill_switch();
    } else {
        state.gateway.release_kill_switch();
    }
    if let Ok(st) = state.store.as_ref() {
        let _ = st.log_activity(
            None,
            "warn",
            "gateway",
            if engaged {
                "Kill switch engaged"
            } else {
                "Kill switch released"
            },
        );
    }
    Ok(state.gateway.kill_switch_engaged())
}
