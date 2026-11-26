//! Evidence, findings and verification (Phase 7, DATA_MODEL §3).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! str_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
        #[serde(rename_all = "snake_case")]
        #[ts(export)]
        pub enum $name { $($(#[$vm])* $v),+ }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$v),+];
            pub fn as_str(self) -> &'static str { match self { $($name::$v => $s),+ } }
            pub fn parse(s: &str) -> Option<Self> { Self::ALL.iter().copied().find(|x| x.as_str() == s) }
        }
    };
}

str_enum!(
    /// Finding lifecycle state.
    FindingState {
        NeedsReview = "needs_review",
        Suspected = "suspected",
        /// Consistent evidence, but no deterministic confirmation.
        StrongEvidence = "strong_evidence",
        /// Confirmed by a deterministic rule or by a person. Never by AI alone.
        Verified = "verified",
        Informational = "informational",
        FalsePositive = "false_positive",
        Closed = "closed",
    }
);

str_enum!(
    FindingSeverity {
        None = "none",
        Low = "low",
        Medium = "medium",
        High = "high",
        Critical = "critical",
    }
);

str_enum!(
    /// How a verification decision was made.
    MethodKind {
        Deterministic = "deterministic",
        Manual = "manual",
        /// Advice only: can never produce `verified` (DB constraint).
        AiAdvisory = "ai_advisory",
    }
);

impl FindingState {
    /// Allowed transitions (DATA_MODEL §3). Re-opening goes to needs_review.
    pub fn can_move_to(self, to: FindingState) -> bool {
        use FindingState::*;
        matches!(
            (self, to),
            (
                Suspected,
                StrongEvidence | Verified | FalsePositive | Informational | NeedsReview
            ) | (StrongEvidence, Verified | FalsePositive | NeedsReview)
                | (
                    NeedsReview,
                    Suspected | StrongEvidence | Verified | FalsePositive | Informational
                )
                | (Verified, Closed | FalsePositive | NeedsReview)
                | (Informational, Closed | NeedsReview)
                | (FalsePositive | Closed, NeedsReview)
        )
    }
    /// States a person has decided; rules never change them.
    pub fn is_settled(self) -> bool {
        matches!(self, Self::Verified | Self::FalsePositive | Self::Closed)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Evidence {
    pub id: String,
    pub project_id: String,
    pub task_id: Option<String>,
    pub observation_id: Option<String>,
    /// Gateway decision that permitted the request.
    pub decision_id: String,
    pub evidence_type: String,
    pub target: String,
    pub summary: String,
    pub blob_key: String,
    pub redactions: u32,
    pub collected_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Finding {
    pub id: String,
    pub project_id: String,
    pub kind: String,
    pub title: String,
    pub target: String,
    pub state: FindingState,
    pub severity: FindingSeverity,
    pub confidence: f32,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub limitations: Option<String>,
    /// AI-drafted submission narrative (Auto mode), advisory only. `None` until
    /// drafted; never affects state, severity or verification.
    pub ai_draft: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct VerificationRecord {
    pub id: String,
    pub seq: u32,
    pub finding_id: String,
    pub from_state: FindingState,
    pub to_state: FindingState,
    pub method: String,
    pub method_kind: MethodKind,
    pub confidence: f32,
    pub note: Option<String>,
    pub limitations: Option<String>,
    /// `system` or `user`.
    pub actor: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct EvidenceView {
    pub evidence: Evidence,
    /// The scrubbed exchange, capped for display.
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct FindingDetail {
    pub finding: Finding,
    pub evidence: Vec<EvidenceView>,
    pub history: Vec<VerificationRecord>,
}

/// What a person can do with a finding. A note is required to verify or
/// dismiss, so the decision is explained in the report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "action", rename_all = "snake_case")]
#[ts(export)]
pub enum FindingAction {
    Verify { note: String },
    FalsePositive { note: String },
    Close { note: Option<String> },
    Reopen { note: Option<String> },
}

impl FindingAction {
    pub fn target_state(&self) -> FindingState {
        match self {
            Self::Verify { .. } => FindingState::Verified,
            Self::FalsePositive { .. } => FindingState::FalsePositive,
            Self::Close { .. } => FindingState::Closed,
            Self::Reopen { .. } => FindingState::NeedsReview,
        }
    }
    pub fn note(&self) -> Option<&str> {
        match self {
            Self::Verify { note } | Self::FalsePositive { note } => Some(note),
            Self::Close { note } | Self::Reopen { note } => note.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SyncReport {
    pub findings_created: u32,
    pub evidence_linked: u32,
    pub verified: u32,
    pub strong_evidence: u32,
    pub unchanged: u32,
    /// Chain (context) findings recognised in this sync.
    pub chains: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_transitions() {
        use FindingState::*;
        assert!(Suspected.can_move_to(Verified));
        assert!(StrongEvidence.can_move_to(Verified));
        assert!(
            !Informational.can_move_to(Verified),
            "informational must be re-opened first"
        );
        assert!(!Closed.can_move_to(Verified));
        assert!(FalsePositive.can_move_to(NeedsReview));
        assert!(!Verified.can_move_to(Suspected));
        for s in FindingState::ALL {
            assert!(!s.can_move_to(*s), "{s:?} self-transition");
        }
    }
}

/// Result of drafting AI submission narratives for a project's findings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DraftReport {
    pub model: String,
    pub drafted: u32,
    /// (finding title, why it was skipped) for findings left without a draft.
    pub skipped: Vec<(String, String)>,
    pub redactions: u32,
}
