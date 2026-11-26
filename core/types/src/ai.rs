//! AI configuration and reporting types (docs/architecture/AI_PROVIDERS.md).
//! Secrets are never part of these types; API keys live in the OS keychain.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::ValidationError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum AiMode {
    /// No AI calls at all. HOUND uses deterministic engines only.
    Disabled,
    /// Only providers running on this machine (e.g. Ollama).
    LocalOnly,
    /// Local providers, plus cloud providers for task kinds the user opted in.
    LocalAndCloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ProviderKind {
    Ollama,
    Gemini,
    OpenaiCompatible,
}

impl ProviderKind {
    pub fn is_cloud(self) -> bool {
        !matches!(self, Self::Ollama)
    }
}

/// AI task kinds (AI_PROVIDERS.md §4). Only `policy_extract` is implemented in Phase 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum AiTaskKind {
    PolicyExtract,
    ModelTest,
    /// Lab-only: which parameters deserve a closer look (Phase 8).
    HuntHypotheses,
    /// Draft a submission narrative for an already-verified finding (Auto mode).
    ReportDraft,
}

impl AiTaskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyExtract => "policy_extract",
            Self::ModelTest => "model_test",
            Self::HuntHypotheses => "hunt_hypotheses",
            Self::ReportDraft => "report_draft",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ProviderConfig {
    /// Stable id, e.g. `ollama`, `gemini`, `openai-compatible`.
    pub id: String,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: String,
    /// Selected model; `None` until the user picks one.
    pub model: Option<String>,
    pub enabled: bool,
    /// User-editable data-use notice shown before enabling a cloud provider.
    pub data_notice: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AiBudget {
    pub max_output_tokens_per_task: u32,
    /// Upper bound on input characters sent in one request (data minimization).
    pub max_input_chars_per_task: u32,
    /// Requests allowed per calendar day (UTC), across all providers.
    pub max_requests_per_day: u32,
}

impl Default for AiBudget {
    fn default() -> Self {
        Self {
            max_output_tokens_per_task: 4096,
            max_input_chars_per_task: 60_000,
            max_requests_per_day: 200,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AiSettings {
    pub mode: AiMode,
    pub providers: Vec<ProviderConfig>,
    /// Provider used for tasks, if several are enabled.
    pub preferred_provider: Option<String>,
    pub budget: AiBudget,
    /// Task kinds the user allowed to use cloud providers (explicit opt-in).
    pub cloud_tasks: Vec<AiTaskKind>,
}

pub const GEMINI_NOTICE: &str = "Cloud provider. Text you send leaves this computer. Free tiers may allow the provider \
to use submitted content to improve its services, and limits and terms change over time — check the provider's \
current terms before enabling. HOUND redacts secrets and only sends policy text for policy extraction.";
pub const OPENAI_COMPAT_NOTICE: &str = "Cloud or self-hosted endpoint you configure. Text you send leaves this computer \
unless the endpoint runs locally. Check the provider's data-use terms. HOUND redacts secrets before sending.";
pub const OLLAMA_NOTICE: &str = "Runs on this computer. Nothing leaves your machine.";

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            mode: AiMode::Disabled,
            providers: vec![
                ProviderConfig {
                    id: "ollama".into(),
                    kind: ProviderKind::Ollama,
                    label: "Ollama (local)".into(),
                    base_url: "http://127.0.0.1:11434".into(),
                    model: None,
                    enabled: true,
                    data_notice: OLLAMA_NOTICE.into(),
                },
                ProviderConfig {
                    id: "gemini".into(),
                    kind: ProviderKind::Gemini,
                    label: "Google Gemini API".into(),
                    base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
                    model: None,
                    enabled: false,
                    data_notice: GEMINI_NOTICE.into(),
                },
                ProviderConfig {
                    id: "openai-compatible".into(),
                    kind: ProviderKind::OpenaiCompatible,
                    label: "OpenAI-compatible endpoint".into(),
                    base_url: "https://api.openai.com/v1".into(),
                    model: None,
                    enabled: false,
                    data_notice: OPENAI_COMPAT_NOTICE.into(),
                },
            ],
            preferred_provider: Some("ollama".into()),
            budget: AiBudget::default(),
            cloud_tasks: vec![],
        }
    }
}

impl AiSettings {
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errs = Vec::new();
        for p in &self.providers {
            let u = p.base_url.trim().to_ascii_lowercase();
            if !(u.starts_with("https://") || u.starts_with("http://"))
                || p.base_url.chars().any(char::is_whitespace)
            {
                errs.push(ValidationError::new(
                    &format!("providers.{}.base_url", p.id),
                    "Must be an http(s) URL.",
                ));
            }
            // Plain http is only acceptable for endpoints on this machine.
            if u.starts_with("http://")
                && !(u.starts_with("http://127.0.0.1")
                    || u.starts_with("http://localhost")
                    || u.starts_with("http://[::1]"))
            {
                errs.push(ValidationError::new(
                    &format!("providers.{}.base_url", p.id),
                    "Remote endpoints must use https:// so API keys are not sent in clear text.",
                ));
            }
            if p.model
                .as_ref()
                .is_some_and(|m| m.len() > 200 || m.chars().any(char::is_control))
            {
                errs.push(ValidationError::new(
                    &format!("providers.{}.model", p.id),
                    "Invalid model name.",
                ));
            }
            if p.data_notice.len() > 2000 {
                errs.push(ValidationError::new(
                    &format!("providers.{}.data_notice", p.id),
                    "Notice is too long.",
                ));
            }
        }
        let b = &self.budget;
        if !(256..=65_536).contains(&b.max_output_tokens_per_task) {
            errs.push(ValidationError::new(
                "budget.max_output_tokens_per_task",
                "Must be between 256 and 65536.",
            ));
        }
        if !(1_000..=500_000).contains(&b.max_input_chars_per_task) {
            errs.push(ValidationError::new(
                "budget.max_input_chars_per_task",
                "Must be between 1000 and 500000.",
            ));
        }
        if !(1..=10_000).contains(&b.max_requests_per_day) {
            errs.push(ValidationError::new(
                "budget.max_requests_per_day",
                "Must be between 1 and 10000.",
            ));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

/// Provider entry as shown in the UI: config plus whether a key is stored.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ProviderView {
    pub config: ProviderConfig,
    pub has_key: bool,
    pub needs_key: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct AiSettingsView {
    pub settings: AiSettings,
    pub providers: Vec<ProviderView>,
    pub requests_today: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ModelInfo {
    pub name: String,
    #[ts(type = "number | null")]
    pub size_bytes: Option<u64>,
    pub parameter_size: Option<String>,
    pub quantization: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ProviderTest {
    pub ok: bool,
    pub message: String,
    #[ts(type = "number")]
    pub latency_ms: u64,
    pub models: Vec<ModelInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ModelTestResult {
    pub ok: bool,
    pub message: String,
    #[ts(type = "number")]
    pub latency_ms: u64,
    pub output_tokens: Option<u32>,
    pub tokens_per_second: Option<f32>,
    /// Whether the model returned JSON matching the requested structure.
    pub structured_output_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct GpuInfo {
    pub name: String,
    #[ts(type = "number | null")]
    pub vram_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct HardwareInfo {
    #[ts(type = "number")]
    pub ram_total_bytes: u64,
    pub cpu_threads: u32,
    pub gpus: Vec<GpuInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum FitVerdict {
    /// Expected to fit entirely in GPU memory.
    Gpu,
    /// Expected to need partial CPU offload (slower).
    Partial,
    /// CPU/RAM only (much slower).
    Cpu,
    /// Not expected to fit in memory.
    TooLarge,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ModelFit {
    pub label: String,
    #[ts(type = "number")]
    pub estimated_bytes: u64,
    pub verdict: FitVerdict,
    pub note: String,
    /// True for models already installed in the local runtime.
    pub installed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ModelAdvice {
    pub hardware: HardwareInfo,
    /// Installed local models (empty if the local runtime is not reachable).
    pub installed: Vec<ModelFit>,
    pub size_classes: Vec<ModelFit>,
    pub local_runtime_reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct AiUsageEntry {
    pub id: String,
    pub task_kind: String,
    pub provider: String,
    pub model: String,
    pub privacy_class: String,
    pub redactions: u32,
    pub tokens_in: Option<u32>,
    pub tokens_out: Option<u32>,
    pub latency_ms: Option<u32>,
    pub outcome: String,
    pub created_at: String,
}

/// Result of an AI-assisted policy extraction run.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct AiExtractReport {
    pub provider: String,
    pub model: String,
    pub proposed: u32,
    pub rules_added: u32,
    pub rules_unchanged: u32,
    /// Proposals dropped because their quote was not found verbatim in the document,
    /// or because they failed validation.
    pub discarded: u32,
    pub redactions: u32,
    pub cached: bool,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_valid() {
        let s = AiSettings::default();
        assert_eq!(
            s.mode,
            AiMode::Disabled,
            "AI is off until the user enables it"
        );
        assert!(s.cloud_tasks.is_empty(), "no cloud opt-in by default");
        assert!(s
            .providers
            .iter()
            .filter(|p| p.kind.is_cloud())
            .all(|p| !p.enabled));
        s.validate().unwrap();
    }

    #[test]
    fn remote_http_is_rejected() {
        let mut s = AiSettings::default();
        s.providers[2].base_url = "http://api.example.com/v1".into();
        assert!(s.validate().is_err());
        s.providers[2].base_url = "http://localhost:8080/v1".into();
        s.validate().unwrap();
    }
}
