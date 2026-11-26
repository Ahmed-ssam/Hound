//! AI Task Router (AI_PROVIDERS.md §3). Every AI call goes through `run`.
//! Order: mode → provider eligibility (privacy, cloud opt-in) → budget →
//! minimization → redaction → cache → call → log.

use std::time::Duration;

use hound_store::ai::AiRequestLog;
use hound_store::Store;
use hound_types::ai::{AiMode, AiSettings, AiTaskKind, ProviderConfig, ProviderKind};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::keys;
use crate::provider::{Completion, CompletionRequest, Provider, ProviderError};
use crate::redact::redact;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyClass {
    /// Published text such as a program policy.
    Public,
    /// Project metadata (surface, notes).
    Project,
    /// Response bodies, headers, evidence — local only by default.
    Sensitive,
}

impl PrivacyClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Project => "project",
            Self::Sensitive => "sensitive",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RouterError {
    #[error("AI is disabled in AI Settings")]
    Disabled,
    #[error("no eligible AI provider: {0}")]
    NoProvider(String),
    #[error("daily AI request budget reached ({0} requests)")]
    Budget(u32),
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error("storage error: {0}")]
    Store(#[from] hound_store::StoreError),
}

impl RouterError {
    /// A transient provider condition worth retrying: server overload (502/503/504)
    /// or a network blip. Not quota (429), auth, model-not-found, budget, or any
    /// router refusal — retrying those would waste quota or never succeed.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            RouterError::Provider(ProviderError::Network(_))
                | RouterError::Provider(ProviderError::Http {
                    status: 502..=504,
                    ..
                })
        )
    }
}

pub struct Task<'a> {
    pub kind: AiTaskKind,
    pub privacy: PrivacyClass,
    pub project_id: Option<&'a str>,
    pub system: &'a str,
    pub input: &'a str,
    pub json_schema: Option<&'a Value>,
    /// Bump when the prompt changes, so cached answers are not reused.
    pub prompt_version: &'a str,
    /// Use the cache for identical inputs.
    pub cacheable: bool,
}

#[derive(Debug)]
pub struct RouterOutput {
    pub text: String,
    pub provider: String,
    pub model: String,
    pub redactions: u32,
    pub truncated: bool,
    pub cached: bool,
    pub completion: Option<Completion>,
}

/// Pick the provider for a task, or explain why none is eligible.
pub fn select_provider(
    settings: &AiSettings,
    task: AiTaskKind,
    privacy: PrivacyClass,
) -> Result<&ProviderConfig, RouterError> {
    if settings.mode == AiMode::Disabled {
        return Err(RouterError::Disabled);
    }
    let cloud_ok = settings.mode == AiMode::LocalAndCloud
        && settings.cloud_tasks.contains(&task)
        && privacy != PrivacyClass::Sensitive;
    let eligible: Vec<&ProviderConfig> = settings
        .providers
        .iter()
        .filter(|p| p.enabled && p.model.as_deref().is_some_and(|m| !m.is_empty()))
        .filter(|p| !p.kind.is_cloud() || cloud_ok)
        .collect();
    if eligible.is_empty() {
        let any_cloud = settings
            .providers
            .iter()
            .any(|p| p.enabled && p.kind.is_cloud());
        let reason = if any_cloud && !cloud_ok {
            "cloud providers are not allowed for this task (enable “Local and cloud” and opt this task in), and no local model is selected"
        } else {
            "enable a provider and select a model in AI Settings"
        };
        return Err(RouterError::NoProvider(reason.into()));
    }
    Ok(settings
        .preferred_provider
        .as_deref()
        .and_then(|id| eligible.iter().find(|p| p.id == id))
        .or_else(|| eligible.iter().find(|p| !p.kind.is_cloud()))
        .unwrap_or(&eligible[0]))
}

fn sha(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn run(store: &Store, task: &Task<'_>) -> Result<RouterOutput, RouterError> {
    run_inner(store, task, None).await
}

/// Run on a specific provider (used for the user-initiated model test). Mode and
/// task-eligibility selection are skipped, but the provider must be enabled with a
/// model; budget, minimization, redaction and logging still apply.
pub async fn run_on(
    store: &Store,
    provider_id: &str,
    task: &Task<'_>,
) -> Result<RouterOutput, RouterError> {
    run_inner(store, task, Some(provider_id)).await
}

/// Like [`run`], but retries up to `attempts` times on a transient provider error
/// (server overload or a network blip), with exponential backoff. Non-transient
/// errors — budget, quota, auth, a missing model, a router refusal — return at
/// once. `attempts` is clamped to at least 1.
pub async fn run_with_retry(
    store: &Store,
    task: &Task<'_>,
    attempts: u32,
) -> Result<RouterOutput, RouterError> {
    let attempts = attempts.max(1);
    let mut last_err = None;
    for i in 0..attempts {
        match run(store, task).await {
            Ok(out) => return Ok(out),
            Err(e) if e.is_transient() && i + 1 < attempts => {
                // 0.5s, 1s, 2s, …
                tokio::time::sleep(Duration::from_millis(500 << i)).await;
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.expect("loop runs at least once and only stores transient errors"))
}

async fn run_inner(
    store: &Store,
    task: &Task<'_>,
    explicit: Option<&str>,
) -> Result<RouterOutput, RouterError> {
    let settings = store.ai_settings()?;
    let log =
        |provider: &str, model: &str, redactions: u32, c: Option<&Completion>, outcome: &str| {
            let _ = store.log_ai_request(&AiRequestLog {
                project_id: task.project_id,
                task_kind: task.kind.as_str(),
                provider,
                model,
                privacy_class: task.privacy.as_str(),
                redactions,
                tokens_in: c.and_then(|c| c.tokens_in),
                tokens_out: c.and_then(|c| c.tokens_out),
                latency_ms: c.map(|c| c.latency_ms as u32),
                outcome,
            });
        };
    let selected = match explicit {
        Some(id) => settings
            .providers
            .iter()
            .find(|p| p.id == id && p.enabled && p.model.as_deref().is_some_and(|m| !m.is_empty()))
            .ok_or_else(|| {
                RouterError::NoProvider("enable this provider and select a model first".into())
            }),
        None => select_provider(&settings, task.kind, task.privacy),
    };
    let provider = match selected {
        Ok(p) => p,
        Err(e) => {
            if !matches!(e, RouterError::Disabled) {
                log("-", "-", 0, None, "refused_by_router");
            }
            return Err(e);
        }
    };
    let model = provider.model.clone().unwrap_or_default();

    // Data minimization: hard cap on characters sent.
    let max = settings.budget.max_input_chars_per_task as usize;
    let truncated = task.input.chars().count() > max;
    let input: String = if truncated {
        task.input.chars().take(max).collect()
    } else {
        task.input.to_owned()
    };
    let redacted = redact(&input);

    let cache_key = sha(&[
        task.kind.as_str(),
        &provider.id,
        &model,
        task.prompt_version,
        task.system,
        redacted.as_str(),
    ]);
    if task.cacheable {
        if let Some(text) = store.ai_cache_get(&cache_key)? {
            log(
                &provider.id,
                &model,
                redacted.redactions(),
                None,
                "cache_hit",
            );
            return Ok(RouterOutput {
                text,
                provider: provider.id.clone(),
                model,
                redactions: redacted.redactions(),
                truncated,
                cached: true,
                completion: None,
            });
        }
    }

    let used = store.ai_requests_today()?;
    if used >= settings.budget.max_requests_per_day {
        log(&provider.id, &model, 0, None, "refused_by_router");
        return Err(RouterError::Budget(settings.budget.max_requests_per_day));
    }

    let api_key = if provider.kind == ProviderKind::Ollama {
        None
    } else {
        keys::get_key(&provider.id)
    };
    let p = Provider {
        config: provider,
        api_key,
        // Local models on modest hardware can be slow; cloud calls get less time.
        timeout: Duration::from_secs(if provider.kind.is_cloud() { 120 } else { 600 }),
    };
    let req = CompletionRequest {
        system: task.system,
        input: &redacted,
        json_schema: task.json_schema,
        max_output_tokens: settings.budget.max_output_tokens_per_task,
        temperature: 0.0,
    };
    match p.complete(&req).await {
        Ok(c) => {
            log(&provider.id, &model, redacted.redactions(), Some(&c), "ok");
            if task.cacheable {
                let deps = serde_json::json!({ "input_sha256": sha(&[task.input]) });
                store.ai_cache_put(&cache_key, task.kind.as_str(), &deps, &c.text)?;
            }
            Ok(RouterOutput {
                text: c.text.clone(),
                provider: provider.id.clone(),
                model,
                redactions: redacted.redactions(),
                truncated,
                cached: false,
                completion: Some(c),
            })
        }
        Err(e) => {
            log(&provider.id, &model, redacted.redactions(), None, "error");
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(mode: AiMode) -> AiSettings {
        let mut s = AiSettings {
            mode,
            ..AiSettings::default()
        };
        for p in &mut s.providers {
            p.model = Some("m".into());
            p.enabled = true;
        }
        s
    }

    #[test]
    fn disabled_means_no_provider() {
        assert!(matches!(
            select_provider(
                &settings(AiMode::Disabled),
                AiTaskKind::PolicyExtract,
                PrivacyClass::Public
            ),
            Err(RouterError::Disabled)
        ));
    }

    #[test]
    fn local_only_never_picks_cloud() {
        let mut s = settings(AiMode::LocalOnly);
        s.preferred_provider = Some("gemini".into());
        assert_eq!(
            select_provider(&s, AiTaskKind::PolicyExtract, PrivacyClass::Public)
                .unwrap()
                .id,
            "ollama"
        );
        s.providers[0].enabled = false;
        assert!(matches!(
            select_provider(&s, AiTaskKind::PolicyExtract, PrivacyClass::Public),
            Err(RouterError::NoProvider(_))
        ));
    }

    #[test]
    fn cloud_requires_task_opt_in_and_non_sensitive_data() {
        let mut s = settings(AiMode::LocalAndCloud);
        s.preferred_provider = Some("gemini".into());
        s.providers[0].enabled = false;
        assert!(
            select_provider(&s, AiTaskKind::PolicyExtract, PrivacyClass::Public).is_err(),
            "no opt-in yet"
        );
        s.cloud_tasks.push(AiTaskKind::PolicyExtract);
        assert_eq!(
            select_provider(&s, AiTaskKind::PolicyExtract, PrivacyClass::Public)
                .unwrap()
                .id,
            "gemini"
        );
        assert!(
            select_provider(&s, AiTaskKind::PolicyExtract, PrivacyClass::Sensitive).is_err(),
            "sensitive data stays local"
        );
    }

    #[test]
    fn only_overload_and_network_errors_are_transient() {
        let net = RouterError::Provider(ProviderError::Network("connection reset".into()));
        assert!(net.is_transient(), "network blips retry");
        for status in [502u16, 503, 504] {
            let e = RouterError::Provider(ProviderError::Http {
                status,
                message: "busy".into(),
            });
            assert!(e.is_transient(), "overload {status} retries");
        }
        // Quota, auth, model-gone, bad request and plain 500 fail fast.
        for status in [400u16, 401, 404, 429, 500] {
            let e = RouterError::Provider(ProviderError::Http {
                status,
                message: "no".into(),
            });
            assert!(!e.is_transient(), "{status} must not retry");
        }
        assert!(!RouterError::Disabled.is_transient());
        assert!(!RouterError::Budget(1).is_transient());
    }

    #[tokio::test]
    async fn router_refuses_when_disabled_and_respects_budget() {
        let store = Store::open_in_memory().unwrap();
        let t = Task {
            kind: AiTaskKind::PolicyExtract,
            privacy: PrivacyClass::Public,
            project_id: None,
            system: "s",
            input: "i",
            json_schema: None,
            prompt_version: "v",
            cacheable: true,
        };
        assert!(matches!(run(&store, &t).await, Err(RouterError::Disabled)));

        let mut s = settings(AiMode::LocalOnly);
        s.budget.max_requests_per_day = 1;
        store.save_ai_settings(&s).unwrap();
        store
            .log_ai_request(&AiRequestLog {
                project_id: None,
                task_kind: "policy_extract",
                provider: "ollama",
                model: "m",
                privacy_class: "public",
                redactions: 0,
                tokens_in: None,
                tokens_out: None,
                latency_ms: None,
                outcome: "ok",
            })
            .unwrap();
        assert!(matches!(run(&store, &t).await, Err(RouterError::Budget(1))));

        // A cached answer is served without contacting any provider.
        let key = sha(&["policy_extract", "ollama", "m", "v", "s", "i"]);
        store
            .ai_cache_put(&key, "policy_extract", &serde_json::json!({}), "cached!")
            .unwrap();
        let out = run(&store, &t).await.unwrap();
        assert!(out.cached);
        assert_eq!(out.text, "cached!");
    }
}
