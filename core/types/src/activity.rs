use serde::Serialize;
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct ActivityEntry {
    #[ts(type = "number")]
    pub id: i64,
    pub project_id: Option<String>,
    pub level: String,
    pub source: String,
    pub message: String,
    pub created_at: String,
}

/// Counts computed from the database (never estimated).
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct DashboardSummary {
    pub projects_active: u32,
    pub projects_archived: u32,
    pub sessions_running: u32,
    /// Findings not in a terminal state (closed / false_positive).
    pub findings_open: u32,
    pub policies_active: u32,
    pub grants_active: u32,
}
