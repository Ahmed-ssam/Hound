use hound_types::settings::{AppSettings, SettingsPatch};
use hound_types::time::now_rfc3339;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

const KEY: &str = "app";

impl Store {
    /// Stored settings, or defaults if none saved yet. A corrupt value falls
    /// back to defaults (logged) rather than preventing startup.
    pub fn app_settings(&self) -> Result<AppSettings> {
        let raw: Option<String> = self
            .conn()
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                [KEY],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match raw {
            None => AppSettings::default(),
            Some(json) => serde_json::from_str(&json).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "stored settings unreadable; using defaults");
                AppSettings::default()
            }),
        })
    }

    pub fn update_app_settings(&self, patch: &SettingsPatch) -> Result<AppSettings> {
        let next = self
            .app_settings()?
            .apply(patch)
            .map_err(StoreError::Validation)?;
        let json = serde_json::to_string(&next).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        self.conn().execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![KEY, json, now_rfc3339()],
        )?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::settings::Theme;

    #[test]
    fn defaults_then_persisted_patch() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.app_settings().unwrap(), AppSettings::default());
        s.update_app_settings(&SettingsPatch {
            theme: Some(Theme::Light),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.app_settings().unwrap().theme, Theme::Light);
    }

    #[test]
    fn invalid_patch_changes_nothing() {
        let s = Store::open_in_memory().unwrap();
        let r = s.update_app_settings(&SettingsPatch {
            max_workers: Some(0),
            theme: Some(Theme::Light),
            ..Default::default()
        });
        assert!(matches!(r, Err(StoreError::Validation(_))));
        assert_eq!(s.app_settings().unwrap(), AppSettings::default());
    }

    #[test]
    fn corrupt_settings_fall_back_to_defaults() {
        let s = Store::open_in_memory().unwrap();
        s.conn()
            .execute("INSERT INTO settings VALUES ('app', 'not json', 'n')", [])
            .unwrap();
        assert_eq!(s.app_settings().unwrap(), AppSettings::default());
    }
}
