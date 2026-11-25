//! AI settings, usage log and response cache. Never stores API keys.

use hound_types::ai::{AiSettings, AiUsageEntry};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

const KEY: &str = "ai";

pub struct AiRequestLog<'a> {
    pub project_id: Option<&'a str>,
    pub task_kind: &'a str,
    pub provider: &'a str,
    pub model: &'a str,
    pub privacy_class: &'a str,
    pub redactions: u32,
    pub tokens_in: Option<u32>,
    pub tokens_out: Option<u32>,
    pub latency_ms: Option<u32>,
    /// ok | error | refused_by_router | cache_hit
    pub outcome: &'a str,
}

impl Store {
    pub fn ai_settings(&self) -> Result<AiSettings> {
        let raw: Option<String> = self
            .conn()
            .query_row(
                "SELECT value_json FROM settings WHERE key = ?1",
                [KEY],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match raw {
            None => AiSettings::default(),
            Some(j) => serde_json::from_str(&j).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "stored AI settings unreadable; using safe defaults (AI disabled)");
                AiSettings::default()
            }),
        })
    }

    pub fn save_ai_settings(&self, s: &AiSettings) -> Result<()> {
        s.validate().map_err(StoreError::Validation)?;
        let json = serde_json::to_string(s).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        self.conn().execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![KEY, json, now_rfc3339()],
        )?;
        Ok(())
    }

    pub fn log_ai_request(&self, l: &AiRequestLog<'_>) -> Result<()> {
        self.conn().execute(
            "INSERT INTO ai_requests (id, project_id, task_kind, provider, model, privacy_class, redactions,
                                      tokens_in, tokens_out, latency_ms, outcome, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                new_id(),
                l.project_id,
                l.task_kind,
                l.provider,
                l.model,
                l.privacy_class,
                l.redactions,
                l.tokens_in,
                l.tokens_out,
                l.latency_ms,
                l.outcome,
                now_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Requests actually sent to a provider today (UTC); cache hits and refusals don't count.
    pub fn ai_requests_today(&self) -> Result<u32> {
        let today = &now_rfc3339()[..10];
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM ai_requests WHERE substr(created_at, 1, 10) = ?1 AND outcome IN ('ok', 'error')",
            [today],
            |r| r.get(0),
        )?)
    }

    pub fn ai_usage(&self, limit: u32) -> Result<Vec<AiUsageEntry>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, task_kind, provider, model, privacy_class, redactions, tokens_in, tokens_out, latency_ms, outcome, created_at
             FROM ai_requests ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit.min(500)], |r| {
            Ok(AiUsageEntry {
                id: r.get(0)?,
                task_kind: r.get(1)?,
                provider: r.get(2)?,
                model: r.get(3)?,
                privacy_class: r.get(4)?,
                redactions: r.get(5)?,
                tokens_in: r.get(6)?,
                tokens_out: r.get(7)?,
                latency_ms: r.get(8)?,
                outcome: r.get(9)?,
                created_at: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn ai_cache_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT output_json FROM ai_cache WHERE cache_key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn ai_cache_put(
        &self,
        key: &str,
        task_kind: &str,
        depends_on: &serde_json::Value,
        output: &str,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO ai_cache (cache_key, task_kind, depends_on, output_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, task_kind, depends_on.to_string(), output, now_rfc3339()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::ai::AiMode;

    #[test]
    fn settings_round_trip_and_validation() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.ai_settings().unwrap().mode, AiMode::Disabled);
        let mut a = s.ai_settings().unwrap();
        a.mode = AiMode::LocalOnly;
        s.save_ai_settings(&a).unwrap();
        assert_eq!(s.ai_settings().unwrap().mode, AiMode::LocalOnly);
        a.budget.max_requests_per_day = 0;
        assert!(s.save_ai_settings(&a).is_err());
    }

    #[test]
    fn usage_counts_only_sent_requests() {
        let s = Store::open_in_memory().unwrap();
        for outcome in ["ok", "error", "cache_hit", "refused_by_router"] {
            s.log_ai_request(&AiRequestLog {
                project_id: None,
                task_kind: "policy_extract",
                provider: "ollama",
                model: "m",
                privacy_class: "public",
                redactions: 0,
                tokens_in: None,
                tokens_out: None,
                latency_ms: None,
                outcome,
            })
            .unwrap();
        }
        assert_eq!(s.ai_requests_today().unwrap(), 2);
        assert_eq!(s.ai_usage(10).unwrap().len(), 4);
        s.ai_cache_put("k", "policy_extract", &serde_json::json!({}), "{}")
            .unwrap();
        assert_eq!(s.ai_cache_get("k").unwrap().as_deref(), Some("{}"));
    }
}
