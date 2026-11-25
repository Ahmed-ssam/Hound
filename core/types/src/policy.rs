//! Policy domain types: sources, snapshots, rules, conflicts, compiled policy.
//! See docs/architecture/ENFORCEMENT.md and ARCHITECTURE.md §3.1.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum SourceKind {
    Url,
    File,
    Paste,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::File => "file",
            Self::Paste => "paste",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "url" => Self::Url,
            "file" => Self::File,
            "paste" => Self::Paste,
            _ => return None,
        })
    }
}

/// A host (optionally wildcard) with an optional path prefix, canonicalized:
/// lowercase ASCII (IDNA/punycode), no trailing dot, no default port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct ScopeTarget {
    /// For wildcards, the suffix without "*." (e.g. `example.com` for `*.example.com`).
    pub host: String,
    /// `*.host` — matches strict subdomains only, never the apex.
    pub wildcard: bool,
    pub port: Option<u16>,
    /// Path prefix such as `/api/`; `None` = whole host.
    pub path_prefix: Option<String>,
}

impl std::fmt::Display for ScopeTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.wildcard {
            write!(f, "*.")?;
        }
        write!(f, "{}", self.host)?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        if let Some(p) = &self.path_prefix {
            write!(f, "{p}")?;
        }
        Ok(())
    }
}

/// Testing categories a policy can prohibit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum TestCategory {
    DenialOfService,
    SocialEngineering,
    Physical,
    Spam,
    BruteForce,
    AutomatedScanning,
    ThirdPartyServices,
    DataExfiltration,
}

impl TestCategory {
    pub const ALL: [TestCategory; 8] = [
        Self::DenialOfService,
        Self::SocialEngineering,
        Self::Physical,
        Self::Spam,
        Self::BruteForce,
        Self::AutomatedScanning,
        Self::ThirdPartyServices,
        Self::DataExfiltration,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::DenialOfService => "Denial of service / load testing",
            Self::SocialEngineering => "Social engineering / phishing",
            Self::Physical => "Physical attacks",
            Self::Spam => "Spam",
            Self::BruteForce => "Brute force / credential stuffing",
            Self::AutomatedScanning => "Automated scanning",
            Self::ThirdPartyServices => "Third-party services",
            Self::DataExfiltration => "Accessing or extracting other users' data",
        }
    }
}

/// The typed content of a policy rule. This is the only shape the compiler accepts:
/// AI or parsers may *propose* these, but never executable logic (spec §8.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export)]
pub enum RuleBody {
    ScopeInclude { target: ScopeTarget },
    ScopeExclude { target: ScopeTarget },
    ProhibitCategory { category: TestCategory },
    RateLimit { requests_per_second: f64 },
    RequiredHeader { name: String, value: String },
    Note { text: String },
}

impl RuleBody {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::ScopeInclude { .. } => "scope_include",
            Self::ScopeExclude { .. } => "scope_exclude",
            Self::ProhibitCategory { .. } => "prohibit_category",
            Self::RateLimit { .. } => "rate_limit",
            Self::RequiredHeader { .. } => "required_header",
            Self::Note { .. } => "note",
        }
    }

    /// Only inclusion rules can widen what HOUND may touch.
    pub fn widens_scope(&self) -> bool {
        matches!(self, Self::ScopeInclude { .. })
    }

    /// Stable identity used to deduplicate equivalent rules across extractions.
    pub fn dedup_key(&self) -> String {
        match self {
            Self::ScopeInclude { target } => format!("include:{target}"),
            Self::ScopeExclude { target } => format!("exclude:{target}"),
            Self::ProhibitCategory { category } => format!("prohibit:{category:?}"),
            Self::RateLimit {
                requests_per_second,
            } => format!("rate:{requests_per_second}"),
            Self::RequiredHeader { name, value } => {
                format!("header:{}:{value}", name.to_ascii_lowercase())
            }
            Self::Note { text } => format!("note:{}", text.trim().to_lowercase()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ReviewState {
    Proposed,
    Accepted,
    Edited,
    Rejected,
}

impl ReviewState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Edited => "edited",
            Self::Rejected => "rejected",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "proposed" => Self::Proposed,
            "accepted" => Self::Accepted,
            "edited" => Self::Edited,
            "rejected" => Self::Rejected,
            _ => return None,
        })
    }
    pub fn is_effective(self) -> bool {
        matches!(self, Self::Accepted | Self::Edited)
    }
}

/// Where in a snapshot's extracted text a rule came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RuleEvidence {
    pub snapshot_id: String,
    pub span_start: u32,
    pub span_end: u32,
    pub passage: String,
}

/// A rule as produced by an extractor, before storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct CandidateRule {
    pub body: RuleBody,
    pub extractor: String,
    pub confidence: f32,
    pub evidence: Vec<RuleEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicyRule {
    pub id: String,
    pub project_id: String,
    pub body: RuleBody,
    pub extractor: String,
    pub confidence: f32,
    pub review_state: ReviewState,
    pub widens_scope: bool,
    pub evidence: Vec<RuleEvidence>,
    pub created_at: String,
    pub reviewed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "action", rename_all = "snake_case")]
#[ts(export)]
pub enum ReviewAction {
    Accept,
    Reject,
    /// Replace the body (e.g. fix a host) — recorded as `edited`.
    Edit {
        body: RuleBody,
    },
    /// Back to `proposed`.
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ConflictSeverity {
    /// Compilation is refused until resolved.
    Blocking,
    Warning,
    Info,
}

impl ConflictSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "blocking" => Self::Blocking,
            "warning" => Self::Warning,
            "info" => Self::Info,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicyConflict {
    pub id: String,
    /// e.g. `include_exclude_same_target`, `rate_limits_differ`.
    pub kind: String,
    pub severity: ConflictSeverity,
    pub rule_ids: Vec<String>,
    pub description: String,
    /// User's note when a non-blocking conflict is acknowledged.
    pub resolution: Option<String>,
    pub created_at: String,
}

/// The single artifact the enforcement gateway consumes. Immutable; its
/// version is the SHA-256 of its canonical JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct CompiledPolicy {
    pub schema: u32,
    pub include: Vec<ScopeTarget>,
    pub exclude: Vec<ScopeTarget>,
    pub prohibited: Vec<TestCategory>,
    /// Lowest rate limit stated by the policy, if any.
    pub max_rps: Option<f64>,
    pub required_headers: Vec<RequiredHeader>,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct RequiredHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicyDiff {
    pub include_added: Vec<ScopeTarget>,
    pub include_removed: Vec<ScopeTarget>,
    pub exclude_added: Vec<ScopeTarget>,
    pub exclude_removed: Vec<ScopeTarget>,
    pub prohibited_changed: bool,
    pub rate_changed: bool,
    pub headers_changed: bool,
    /// True if anything could allow more than before.
    pub widens: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicyVersionInfo {
    pub version: String,
    pub project_id: String,
    pub is_active: bool,
    pub created_at: String,
    pub activated_at: Option<String>,
    pub parent: Option<String>,
    pub policy: CompiledPolicy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SnapshotSummary {
    pub id: String,
    pub content_hash: String,
    pub media_type: String,
    pub title: Option<String>,
    pub fetched_at: String,
    pub text_chars: u32,
    /// Final URL after redirects, for URL sources.
    pub final_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicySource {
    pub id: String,
    pub project_id: String,
    pub kind: SourceKind,
    pub location: Option<String>,
    pub label: Option<String>,
    pub created_at: String,
    pub latest: Option<SnapshotSummary>,
    pub snapshot_count: u32,
}

/// Input for adding a source. For `url`, HOUND fetches `location`.
/// For `file`, `content_base64` holds the file; for `paste`, `text` holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct NewPolicySource {
    pub project_id: String,
    pub kind: SourceKind,
    pub location: Option<String>,
    pub label: Option<String>,
    pub text: Option<String>,
    pub content_base64: Option<String>,
}

/// Outcome of ingesting one snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct IngestReport {
    pub source_id: String,
    pub snapshot_id: String,
    /// False when the content was identical to the latest snapshot.
    pub new_snapshot: bool,
    pub rules_added: u32,
    pub rules_auto_accepted: u32,
    pub rules_unchanged: u32,
    pub conflicts: u32,
    pub warnings: Vec<String>,
}

/// Text of a snapshot for the evidence viewer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SnapshotText {
    pub snapshot_id: String,
    pub title: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct PolicyActivation {
    pub version: PolicyVersionInfo,
    pub diff: PolicyDiff,
}

/// Result of a dry-run scope check (no network activity).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "result", rename_all = "snake_case")]
#[ts(export)]
pub enum ScopeCheck {
    InScope { matched: ScopeTarget },
    Excluded { matched: ScopeTarget },
    NotListed,
    Invalid { reason: String },
}
