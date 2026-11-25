use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::ValidationError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum Theme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

pub const MAX_WORKERS_LIMIT: u8 = 32;
pub const RPS_MIN: f32 = 0.1;
/// HOUND's hard ceiling; the effective rate is always min(policy, user, this).
pub const RPS_MAX: f32 = 10.0;

/// Application settings. Unknown/missing fields fall back to defaults so that
/// older stored settings keep loading after upgrades.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AppSettings {
    pub theme: Theme,
    pub reduce_motion: bool,
    /// Applied at next start.
    pub log_level: LogLevel,
    /// Upper bound on concurrent workers (enforced from Phase 5).
    pub max_workers: u8,
    /// Default requests/second per host (enforced by the gateway from Phase 3).
    pub default_rps: f32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            reduce_motion: false,
            log_level: LogLevel::Info,
            max_workers: 4,
            default_rps: 2.0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct SettingsPatch {
    pub theme: Option<Theme>,
    pub reduce_motion: Option<bool>,
    pub log_level: Option<LogLevel>,
    pub max_workers: Option<u8>,
    pub default_rps: Option<f32>,
}

impl AppSettings {
    /// Apply a patch, returning the new settings or field errors. `self` is unchanged on error.
    pub fn apply(&self, p: &SettingsPatch) -> Result<AppSettings, Vec<ValidationError>> {
        let mut errs = Vec::new();
        let mut s = self.clone();
        if let Some(v) = p.theme {
            s.theme = v;
        }
        if let Some(v) = p.reduce_motion {
            s.reduce_motion = v;
        }
        if let Some(v) = p.log_level {
            s.log_level = v;
        }
        if let Some(v) = p.max_workers {
            if v == 0 || v > MAX_WORKERS_LIMIT {
                errs.push(ValidationError::new(
                    "max_workers",
                    format!("Must be between 1 and {MAX_WORKERS_LIMIT}."),
                ));
            }
            s.max_workers = v;
        }
        if let Some(v) = p.default_rps {
            if !v.is_finite() || !(RPS_MIN..=RPS_MAX).contains(&v) {
                errs.push(ValidationError::new(
                    "default_rps",
                    format!("Must be between {RPS_MIN} and {RPS_MAX}."),
                ));
            }
            s.default_rps = v;
        }
        if errs.is_empty() {
            Ok(s)
        } else {
            Err(errs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_applies_and_validates() {
        let s = AppSettings::default();
        let ok = s
            .apply(&SettingsPatch {
                theme: Some(Theme::Light),
                max_workers: Some(8),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ok.theme, Theme::Light);
        assert_eq!(ok.max_workers, 8);

        let bad = s.apply(&SettingsPatch {
            max_workers: Some(0),
            default_rps: Some(f32::NAN),
            ..Default::default()
        });
        assert_eq!(bad.unwrap_err().len(), 2);
        let bad = s.apply(&SettingsPatch {
            default_rps: Some(50.0),
            ..Default::default()
        });
        assert!(bad.is_err(), "rate above HOUND ceiling is rejected");
    }

    #[test]
    fn missing_fields_fall_back_to_defaults() {
        let s: AppSettings = serde_json::from_str(r#"{"theme":"light"}"#).unwrap();
        assert_eq!(s.theme, Theme::Light);
        assert_eq!(s.max_workers, AppSettings::default().max_workers);
    }
}
