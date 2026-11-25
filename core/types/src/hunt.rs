//! Investigation planning and execution types (Phase 5).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::enforcement::RiskTier;
use crate::policy::TestCategory;

/// What a task investigates. Each maps to a risk tier and to the policy
/// test categories it touches (checked against prohibitions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum TaskCategory {
    /// Bounded crawl from a known endpoint (worker available).
    Discovery,
    /// Response security headers and cookie flags of a host (passive).
    HeaderReview,
    /// Login/session behaviour observable without credentials (passive).
    AuthReview,
    /// API endpoint structure and documentation exposure (passive).
    ApiReview,
    /// Parameters that look like object identifiers — possible access-control issues.
    AccessControl,
    /// Parameters that look like URLs or redirect targets — open redirect / SSRF hypotheses.
    RedirectHandling,
    /// Free-text inputs — input handling (reflection, injection) hypotheses.
    InputHandling,
}

impl TaskCategory {
    pub const ALL: [TaskCategory; 7] = [
        Self::Discovery,
        Self::HeaderReview,
        Self::AuthReview,
        Self::ApiReview,
        Self::AccessControl,
        Self::RedirectHandling,
        Self::InputHandling,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::HeaderReview => "header_review",
            Self::AuthReview => "auth_review",
            Self::ApiReview => "api_review",
            Self::AccessControl => "access_control",
            Self::RedirectHandling => "redirect_handling",
            Self::InputHandling => "input_handling",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Discovery => "Discovery",
            Self::HeaderReview => "Security header review",
            Self::AuthReview => "Authentication review",
            Self::ApiReview => "API review",
            Self::AccessControl => "Access control",
            Self::RedirectHandling => "Redirect / URL handling",
            Self::InputHandling => "Input handling",
        }
    }
    pub fn tier(self) -> RiskTier {
        match self {
            Self::HeaderReview | Self::AuthReview | Self::ApiReview => RiskTier::PassiveFetch,
            Self::Discovery => RiskTier::Discovery,
            Self::RedirectHandling | Self::InputHandling => RiskTier::BenignProbe,
            Self::AccessControl => RiskTier::ControlledValidation,
        }
    }
    /// Policy categories this kind of task falls under.
    pub fn test_categories(self) -> Vec<TestCategory> {
        // Every worker request is made by a tool, so a policy that bans
        // automated tools/scanning bans every task category (fail closed).
        match self {
            Self::AccessControl => vec![
                TestCategory::AutomatedScanning,
                TestCategory::DataExfiltration,
            ],
            _ => vec![TestCategory::AutomatedScanning],
        }
    }
    /// Whether HOUND has a worker that can execute this category yet.
    /// Access control needs two authorized test accounts (Phase 8).
    pub fn executable(self) -> bool {
        !matches!(self, Self::AccessControl)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum TaskState {
    Planned,
    Eligible,
    Queued,
    Running,
    Blocked,
    NeedsReview,
    Deferred,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
}

impl TaskState {
    pub const ALL: [TaskState; 11] = [
        Self::Planned,
        Self::Eligible,
        Self::Queued,
        Self::Running,
        Self::Blocked,
        Self::NeedsReview,
        Self::Deferred,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
        Self::Skipped,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Eligible => "eligible",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Blocked => "blocked",
            Self::NeedsReview => "needs_review",
            Self::Deferred => "deferred",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
    /// Finished tasks are never re-planned automatically.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Skipped)
    }
}

/// One weighted input to a task's priority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Factor {
    pub name: String,
    /// 0–1 value of the signal.
    pub value: f32,
    /// Weight applied (negative for costs).
    pub weight: f32,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Explanation {
    pub summary: String,
    pub factors: Vec<Factor>,
    /// Why the task is not eligible to run, if it isn't.
    pub eligibility: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HuntTask {
    pub id: String,
    pub project_id: String,
    pub session_id: Option<String>,
    pub category: TaskCategory,
    pub tier: RiskTier,
    pub target_node: Option<String>,
    pub target_label: String,
    pub state: TaskState,
    pub priority: f32,
    pub est_cost: f32,
    pub explanation: Explanation,
    pub provenance: String,
    pub policy_version: Option<String>,
    #[ts(type = "Record<string, unknown> | null")]
    pub result: Option<serde_json::Value>,
    pub created_at: String,
    pub updated_at: String,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    /// Exact parameters to probe (AI hypotheses); `None` = worker heuristics.
    pub params: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct PlanReport {
    pub added: u32,
    pub updated: u32,
    pub eligible: u32,
    pub blocked: u32,
    pub deferred: u32,
    pub policy_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HuntRequest {
    pub project_id: String,
    /// Run at most this many tasks in this hunt.
    pub max_tasks: u32,
    /// Concurrent tasks (also capped by Settings → max workers).
    pub concurrency: u32,
    /// Wall-clock limit in seconds.
    pub time_limit_secs: u32,
    /// Page budget for each discovery task.
    pub pages_per_task: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HuntStats {
    pub started: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub cancelled: u32,
    pub running: u32,
    pub remaining: u32,
    pub pages_fetched: u32,
}

/// Why a hunt stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum HuntStop {
    /// No eligible, executable task left.
    Exhausted,
    TaskBudget,
    TimeLimit,
    Cancelled,
    /// The gateway suspended work (kill switch, authorization, policy change).
    Suspended,
}

/// Live hunt events streamed to the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
#[ts(export)]
pub enum HuntEvent {
    Started {
        project_id: String,
        concurrency: u32,
        queued: u32,
    },
    TaskStarted {
        task_id: String,
        category: TaskCategory,
        label: String,
        why: String,
    },
    TaskProgress {
        task_id: String,
        fetched: u32,
        allowed: u32,
        denied: u32,
        current_url: Option<String>,
    },
    TaskFinished {
        task_id: String,
        state: TaskState,
        note: String,
    },
    Stats {
        stats: HuntStats,
    },
    Finished {
        stop: HuntStop,
        note: String,
        stats: HuntStats,
    },
}

/// How much an observation matters if it turns out to be real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub const ALL: [Severity; 4] = [Self::Info, Self::Low, Self::Medium, Self::High];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// A signal produced by an analysis worker. Not a finding: it has not been
/// verified, and AI never produces one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Observation {
    pub id: String,
    pub project_id: String,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    /// Stable code such as `header.csp_missing`.
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub target: String,
    /// `decision_ids`, `response_sha256`, redacted `excerpt`.
    #[ts(type = "Record<string, unknown>")]
    pub evidence: serde_json::Value,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HuntOutcome {
    pub stop: HuntStop,
    pub note: String,
    pub stats: HuntStats,
}

/// Parameter names that look like object identifiers (planner signal; workers
/// never probe these: access control needs two test accounts).
const ID_LIKE: &[&str] = &[
    "id", "uid", "user", "userid", "account", "order", "invoice", "customer", "doc", "document",
    "file", "profile", "member",
];
const URL_LIKE: &[&str] = &[
    "url",
    "uri",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "return",
    "returnurl",
    "return_to",
    "dest",
    "destination",
    "continue",
    "callback",
    "goto",
    "target",
    "link",
    "out",
    "to",
    "src",
    "image_url",
    "feed",
];

pub fn id_like_param(name: &str) -> Option<f32> {
    let n = name.to_ascii_lowercase();
    if ID_LIKE.contains(&n.as_str()) {
        Some(0.85)
    } else if n.ends_with("_id")
        || n.ends_with("id")
            && n.len() > 2
            && name
                .chars()
                .rev()
                .nth(1)
                .is_some_and(|c| c == 'I' || c == '_')
    {
        Some(0.75)
    } else {
        None
    }
}

/// Parameter names that look like URLs or redirect targets.
pub fn url_like_param(name: &str) -> Option<f32> {
    let n = name.to_ascii_lowercase();
    if URL_LIKE.contains(&n.as_str()) {
        Some(0.8)
    } else if n.contains("url") || n.contains("redirect") || n.contains("callback") {
        Some(0.65)
    } else {
        None
    }
}

/// A rejected AI hypothesis and why (grounding checks).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RejectedHypothesis {
    pub endpoint_ref: String,
    pub reason: String,
}

/// Result of one AI hypothesis round (lab projects only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct HypothesisReport {
    pub model: String,
    pub endpoints_shown: u32,
    pub accepted: u32,
    pub added: u32,
    pub eligible: u32,
    pub rejected: Vec<RejectedHypothesis>,
    /// Characters removed by redaction before the text left HOUND.
    pub redactions: u32,
}
