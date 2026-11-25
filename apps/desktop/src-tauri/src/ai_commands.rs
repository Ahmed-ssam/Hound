//! AI Settings and AI-assisted extraction IPC (Phase 2).
//! API keys go straight to the OS keychain and are never returned to the UI.

use std::time::Instant;

use hound_ai::provider::Provider;
use hound_ai::router::{self, PrivacyClass, RouterError, Task};
use hound_ai::{fit, keys};
use hound_policy::{ai_extract, service};
use hound_types::ai::{
    AiExtractReport, AiSettings, AiSettingsView, AiTaskKind, AiUsageEntry, ModelAdvice,
    ModelTestResult, ProviderKind, ProviderTest, ProviderView,
};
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

fn invalid(field: &str, msg: impl Into<String>) -> HoundError {
    HoundError::Validation(vec![ValidationError::new(field, msg)])
}

fn router_err(e: RouterError) -> HoundError {
    match e {
        RouterError::Store(s) => s.into(),
        other => invalid("ai", other.to_string()),
    }
}

fn view(st: &hound_store::Store) -> R<AiSettingsView> {
    let settings = st.ai_settings()?;
    let providers = settings
        .providers
        .iter()
        .map(|p| ProviderView {
            needs_key: p.kind != ProviderKind::Ollama,
            has_key: p.kind != ProviderKind::Ollama && keys::has_key(&p.id),
            config: p.clone(),
        })
        .collect();
    Ok(AiSettingsView {
        providers,
        requests_today: st.ai_requests_today()?,
        settings,
    })
}

fn known_provider(st: &hound_store::Store, id: &str) -> R<hound_types::ai::ProviderConfig> {
    st.ai_settings()?
        .providers
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| invalid("provider_id", "Unknown provider."))
}

#[tauri::command]
pub async fn ai_settings_get(state: State<'_, AppState>) -> R<AiSettingsView> {
    view(store(&state)?)
}

#[tauri::command]
pub async fn ai_settings_save(
    state: State<'_, AppState>,
    settings: AiSettings,
) -> R<AiSettingsView> {
    let st = store(&state)?;
    // The provider list is fixed by HOUND; the UI may only edit existing entries.
    let current = st.ai_settings()?;
    let same_ids = settings.providers.len() == current.providers.len()
        && settings
            .providers
            .iter()
            .zip(&current.providers)
            .all(|(a, b)| a.id == b.id && a.kind == b.kind);
    if !same_ids {
        return Err(invalid(
            "providers",
            "Providers cannot be added or removed.",
        ));
    }
    st.save_ai_settings(&settings)?;
    view(st)
}

#[tauri::command]
pub async fn ai_key_set(
    state: State<'_, AppState>,
    provider_id: String,
    key: String,
) -> R<AiSettingsView> {
    let st = store(&state)?;
    let p = known_provider(st, &provider_id)?;
    if p.kind == ProviderKind::Ollama {
        return Err(invalid("key", "This provider does not use an API key."));
    }
    keys::set_key(&provider_id, &key).map_err(|e| invalid("key", e))?;
    view(st)
}

#[tauri::command]
pub async fn ai_key_clear(state: State<'_, AppState>, provider_id: String) -> R<AiSettingsView> {
    let st = store(&state)?;
    known_provider(st, &provider_id)?;
    keys::clear_key(&provider_id).map_err(|e| invalid("key", e))?;
    view(st)
}

/// Connection test: list models. Sends no document content.
#[tauri::command]
pub async fn ai_provider_test(state: State<'_, AppState>, provider_id: String) -> R<ProviderTest> {
    let st = store(&state)?;
    let cfg = known_provider(st, &provider_id)?;
    let p = Provider {
        api_key: if cfg.kind == ProviderKind::Ollama {
            None
        } else {
            keys::get_key(&cfg.id)
        },
        config: &cfg,
        timeout: std::time::Duration::from_secs(15),
    };
    let started = Instant::now();
    Ok(match p.list_models().await {
        Ok(models) => ProviderTest {
            ok: true,
            message: format!("Connected. {} model(s) available.", models.len()),
            latency_ms: started.elapsed().as_millis() as u64,
            models,
        },
        Err(e) => ProviderTest {
            ok: false,
            message: e.to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            models: vec![],
        },
    })
}

const TEST_DOC: &str = "Acme Bug Bounty\nIn scope: app.acme-test.example\nOut of scope: blog.acme-test.example\nDo not perform denial of service attacks.\nLimit testing to 120 requests per minute.";

/// One fixed, synthetic structured-output task: measures latency and whether the
/// model returns valid, grounded JSON.
#[tauri::command]
pub async fn ai_model_test(state: State<'_, AppState>, provider_id: String) -> R<ModelTestResult> {
    let st = store(&state)?;
    known_provider(st, &provider_id)?;
    let schema = ai_extract::json_schema();
    let task = Task {
        kind: AiTaskKind::ModelTest,
        privacy: PrivacyClass::Public,
        project_id: None,
        system: ai_extract::SYSTEM_PROMPT,
        input: TEST_DOC,
        json_schema: Some(&schema),
        prompt_version: ai_extract::PROMPT_VERSION,
        cacheable: false,
    };
    let started = Instant::now();
    match router::run_on(st, &provider_id, &task).await {
        Ok(out) => {
            let p = ai_extract::parse_proposals(TEST_DOC, &out.text, "test", "test");
            let c = out.completion.as_ref();
            let valid = !p.rules.is_empty() && p.discarded == 0;
            Ok(ModelTestResult {
                ok: true,
                message: format!(
                    "{} grounded rule(s), {} discarded{}",
                    p.rules.len(),
                    p.discarded,
                    p.reasons
                        .first()
                        .map(|r| format!(" — {r}"))
                        .unwrap_or_default()
                ),
                latency_ms: started.elapsed().as_millis() as u64,
                output_tokens: c.and_then(|c| c.tokens_out),
                tokens_per_second: c.and_then(|c| c.tokens_per_second),
                structured_output_valid: valid,
            })
        }
        Err(e) => Ok(ModelTestResult {
            ok: false,
            message: e.to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            output_tokens: None,
            tokens_per_second: None,
            structured_output_valid: false,
        }),
    }
}

#[tauri::command]
pub async fn ai_model_advice(state: State<'_, AppState>) -> R<ModelAdvice> {
    let st = store(&state)?;
    let hardware = tauri::async_runtime::spawn_blocking(hound_sysinfo::hardware)
        .await
        .map_err(|e| HoundError::Internal(e.to_string()))?;
    let ollama = st
        .ai_settings()?
        .providers
        .into_iter()
        .find(|p| p.kind == ProviderKind::Ollama);
    let (installed, reachable) = match ollama {
        Some(cfg) => {
            let p = Provider {
                config: &cfg,
                api_key: None,
                timeout: std::time::Duration::from_secs(5),
            };
            match p.list_models().await {
                Ok(models) => (fit::installed_fits(&hardware, &models), true),
                Err(_) => (vec![], false),
            }
        }
        None => (vec![], false),
    };
    Ok(ModelAdvice {
        size_classes: fit::size_classes(&hardware),
        installed,
        hardware,
        local_runtime_reachable: reachable,
    })
}

#[tauri::command]
pub async fn ai_usage(state: State<'_, AppState>, limit: u32) -> R<Vec<AiUsageEntry>> {
    Ok(store(&state)?.ai_usage(limit.clamp(1, 200))?)
}

/// AI-assisted extraction for one snapshot. Every surviving proposal is grounded
/// in the document and saved as `proposed` (never auto-accepted).
#[tauri::command]
pub async fn ai_policy_extract(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> R<AiExtractReport> {
    if !is_valid_id(&snapshot_id) {
        return Err(invalid("snapshot_id", "Invalid identifier."));
    }
    let st = store(&state)?;
    let project_id = st.snapshot_project(&snapshot_id)?;
    let doc = st.snapshot_text(&snapshot_id)?;
    let schema = ai_extract::json_schema();
    let task = Task {
        kind: AiTaskKind::PolicyExtract,
        privacy: PrivacyClass::Public,
        project_id: Some(&project_id),
        system: ai_extract::SYSTEM_PROMPT,
        input: &doc.text,
        json_schema: Some(&schema),
        prompt_version: ai_extract::PROMPT_VERSION,
        cacheable: true,
    };
    let out = router::run(st, &task).await.map_err(router_err)?;
    let extractor = format!("ai.{}/{}", out.provider, out.model);
    let p = ai_extract::parse_proposals(&doc.text, &out.text, &snapshot_id, &extractor);
    let saved = st.save_candidates(&project_id, &p.rules, |_| false)?;
    service::refresh_conflicts(st, &project_id)?;
    let mut warnings = p.reasons;
    if out.truncated {
        warnings.insert(
            0,
            "The document exceeded the per-task input budget; only its beginning was analysed."
                .into(),
        );
    }
    Ok(AiExtractReport {
        provider: out.provider,
        model: out.model,
        proposed: p.proposed,
        rules_added: saved.added,
        rules_unchanged: saved.unchanged,
        discarded: p.discarded,
        redactions: out.redactions,
        cached: out.cached,
        warnings,
    })
}
