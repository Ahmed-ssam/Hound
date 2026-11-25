//! Surface graph and discovery types (ARCHITECTURE §7.6, Phase 4).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! str_enum {
    ($name:ident { $($(#[$meta:meta])* $variant:ident => $s:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
        #[serde(rename_all = "snake_case")]
        #[ts(export)]
        pub enum $name { $($(#[$meta])* $variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $(Self::$variant => $s),+ } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some(Self::$variant),)+ _ => None } }
        }
    };
}

str_enum!(NodeKind {
    Asset => "asset",
    Host => "host",
    Endpoint => "endpoint",
    Input => "input",
});

str_enum!(EdgeKind {
    /// asset → host it covers, host → endpoint on it, endpoint → input it accepts.
    Contains => "contains",
    LinksTo => "links_to",
    RedirectsTo => "redirects_to",
    /// A form submits to this endpoint.
    SubmitsTo => "submits_to",
});

str_enum!(NodeAuthz {
    InScope => "in_scope",
    OutOfScope => "out_of_scope",
    Unknown => "unknown",
    Review => "review",
});

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SurfaceNode {
    pub id: String,
    pub project_id: String,
    pub kind: NodeKind,
    /// Normalized identity used for deduplication.
    pub canonical_key: String,
    pub label: String,
    #[ts(type = "Record<string, unknown>")]
    pub attrs: serde_json::Value,
    pub authz: NodeAuthz,
    pub first_seen: String,
    pub last_seen: String,
    /// Where the node came from: `{source, session_id?, decision_id?}`.
    #[ts(type = "Record<string, unknown>")]
    pub provenance: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SurfaceEdge {
    pub id: String,
    pub src: String,
    pub dst: String,
    pub kind: EdgeKind,
    pub first_seen: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct GraphFilter {
    /// Empty = all kinds.
    pub kinds: Vec<NodeKind>,
    /// Empty = any authorization status.
    pub authz: Vec<NodeAuthz>,
    pub search: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct SurfaceGraph {
    pub nodes: Vec<SurfaceNode>,
    /// Edges whose both ends are in `nodes`.
    pub edges: Vec<SurfaceEdge>,
    pub total_nodes: u32,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct NodeDetail {
    pub node: SurfaceNode,
    pub incoming: Vec<(SurfaceEdge, SurfaceNode)>,
    pub outgoing: Vec<(SurfaceEdge, SurfaceNode)>,
}

/// Parameters of one bounded discovery run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiscoveryRequest {
    pub project_id: String,
    /// Extra starting URLs; in-scope policy targets are always seeds.
    pub seeds: Vec<String>,
    /// Maximum number of pages fetched (robots.txt and sitemaps included).
    pub max_pages: u32,
    /// Maximum link depth from a seed.
    pub max_depth: u32,
    /// Also start from every in-scope policy target (default). Hunt tasks
    /// turn this off to crawl from a single endpoint.
    #[serde(default = "default_true")]
    pub seed_policy_targets: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum SessionState {
    Running,
    Completed,
    Cancelled,
    Suspended,
    Failed,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Suspended => "suspended",
            Self::Failed => "failed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "running" => Self::Running,
            "completed" => Self::Completed,
            "cancelled" => Self::Cancelled,
            "suspended" => Self::Suspended,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiscoveryStats {
    /// Permits requested from the gateway.
    pub decisions: u32,
    pub allowed: u32,
    pub denied: u32,
    /// Responses received.
    pub fetched: u32,
    pub errors: u32,
    pub nodes_added: u32,
    pub edges_added: u32,
    /// Links found that are out of scope (recorded, never requested).
    pub out_of_scope_links: u32,
    pub robots_skipped: u32,
    pub queued: u32,
    pub current_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct DiscoverySession {
    pub id: String,
    pub project_id: String,
    pub state: SessionState,
    pub policy_version: Option<String>,
    pub request: DiscoveryRequest,
    pub stats: DiscoveryStats,
    pub stop_reason: Option<String>,
    pub started_at: String,
    pub ended_at: Option<String>,
}
