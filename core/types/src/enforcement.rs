//! Enforcement types (docs/architecture/ENFORCEMENT.md).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::policy::{RequiredHeader, TestCategory};

/// Ordered risk tiers (ENFORCEMENT.md §2). Comparison follows declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RiskTier {
    /// T1 — GET of a known in-scope URL, headers, robots.txt.
    PassiveFetch,
    /// T2 — bounded crawl, link extraction.
    Discovery,
    /// T3 — inert probes (parameter reflection, OPTIONS).
    BenignProbe,
    /// T4 — non-destructive validation of a suspected issue; needs per-task review.
    ControlledValidation,
    /// T5 — may change server state; lab authorization only.
    StateChanging,
}

impl RiskTier {
    pub fn number(self) -> u8 {
        match self {
            Self::PassiveFetch => 1,
            Self::Discovery => 2,
            Self::BenignProbe => 3,
            Self::ControlledValidation => 4,
            Self::StateChanging => 5,
        }
    }
}

/// Per-project runtime limits set by the user (stricter than policy, never looser).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct ProjectLimits {
    pub max_tier: RiskTier,
    /// Allowed (non-simulated) operations per UTC day; `None` = no budget limit.
    pub daily_request_budget: Option<u32>,
    /// Your values for headers the policy requires (e.g. the policy says
    /// `X-Bug-Bounty: <your-handle>`; you store `X-Bug-Bounty: alice`).
    pub header_values: Vec<crate::policy::RequiredHeader>,
}

impl Default for ProjectLimits {
    fn default() -> Self {
        Self {
            max_tier: RiskTier::Discovery,
            daily_request_budget: Some(2000),
            header_values: vec![],
        }
    }
}

/// True if a header value still looks like a template placeholder.
pub fn is_placeholder(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    v.is_empty()
        || v.contains(['<', '>', '{', '}', '[', ']'])
        || matches!(
            v.as_str(),
            "username"
                | "your-username"
                | "your_username"
                | "handle"
                | "your-handle"
                | "your_handle"
                | "yourname"
        )
}

/// A request for permission to perform one target-facing operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct OperationRequest {
    pub project_id: String,
    pub url: String,
    pub method: String,
    pub tier: RiskTier,
    /// Test categories the operation belongs to (checked against prohibitions).
    pub categories: Vec<TestCategory>,
    /// Policy version the task was planned against; a mismatch suspends the task.
    pub expected_policy_version: Option<String>,
    /// A human reviewed this specific task (required for T4).
    pub reviewed: bool,
    /// Decision id of the response that redirected here, if any (audit only —
    /// a redirect never inherits authorization).
    pub redirect_from: Option<String>,
    /// Simulation: evaluate and record, but consume no rate budget and issue no usable permit.
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum DecisionOutcome {
    Allow,
    Block,
    RequireReview,
    Suspend,
}

impl DecisionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::RequireReview => "require_review",
            Self::Suspend => "suspend",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "allow" => Self::Allow,
            "block" => Self::Block,
            "require_review" => Self::RequireReview,
            "suspend" => Self::Suspend,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Restrictions {
    pub required_headers: Vec<RequiredHeader>,
    #[ts(type = "number")]
    pub max_body_bytes: u64,
    #[ts(type = "number")]
    pub timeout_ms: u64,
    pub follow_redirects: bool,
    /// Effective requests/second for this site.
    pub rate_rps: f64,
}

/// One gateway decision, as stored in the hash-chained audit log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DecisionRecord {
    pub id: String,
    pub project_id: String,
    pub outcome: DecisionOutcome,
    /// Algorithm step that produced the outcome, e.g. `host_scope`, `resolve`, `allow`.
    pub step: String,
    pub explanation: String,
    pub policy_version: Option<String>,
    pub grant_id: Option<String>,
    pub rule_ids: Vec<String>,
    /// Canonical target with query values redacted.
    pub target: String,
    pub method: String,
    pub tier: RiskTier,
    pub categories: Vec<TestCategory>,
    pub dry_run: bool,
    pub redirect_from: Option<String>,
    /// Address the permit pins the connection to (ALLOW only).
    pub pinned_addr: Option<String>,
    pub restrictions: Option<Restrictions>,
    /// For rate-limited allows and retryable suspends.
    #[ts(type = "number | null")]
    pub wait_ms: Option<u64>,
    pub decided_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct AuditVerification {
    pub ok: bool,
    #[ts(type = "number")]
    pub rows_checked: u64,
    #[ts(type = "number | null")]
    pub first_bad_seq: Option<u64>,
    pub message: String,
}
