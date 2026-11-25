use serde::Serialize;
use ts_rs::TS;

/// Point-in-time host snapshot for the dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct SystemSnapshot {
    pub os: String,
    pub cpu_brand: String,
    pub cpu_cores: u32,
    /// 0–100, averaged across cores since the previous refresh.
    pub cpu_usage: f32,
    #[ts(type = "number")]
    pub mem_total_bytes: u64,
    #[ts(type = "number")]
    pub mem_used_bytes: u64,
    /// HOUND process resident memory.
    #[ts(type = "number")]
    pub process_mem_bytes: u64,
}

/// Static application facts.
#[derive(Debug, Clone, PartialEq, Serialize, TS)]
#[ts(export)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub data_dir: String,
    pub schema_version: u32,
    /// Development phase the build implements, shown in About.
    pub phase: u32,
}
