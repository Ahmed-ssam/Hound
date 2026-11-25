//! Provider clients. Plain HTTPS + JSON (ADR-0004: no Python runtime needed).
//! Request building and response parsing are pure functions so they can be
//! tested without network access.

use std::time::{Duration, Instant};

use hound_types::ai::{ModelInfo, ProviderConfig, ProviderKind};
use serde_json::{json, Value};

use crate::redact::RedactedText;

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("this provider needs an API key")]
    MissingKey,
    #[error("no model selected for this provider")]
    NoModel,
    #[error("could not reach the provider: {0}")]
    Network(String),
    #[error("the provider answered HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("unexpected response from the provider: {0}")]
    BadResponse(String),
}

pub struct CompletionRequest<'a> {
    pub system: &'a str,
    pub input: &'a RedactedText,
    /// JSON Schema for structured output, when the provider supports it.
    pub json_schema: Option<&'a Value>,
    pub max_output_tokens: u32,
    pub temperature: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Completion {
    pub text: String,
    pub tokens_in: Option<u32>,
    pub tokens_out: Option<u32>,
    pub latency_ms: u64,
    pub tokens_per_second: Option<f32>,
}

pub struct Provider<'a> {
    pub config: &'a ProviderConfig,
    pub api_key: Option<String>,
    pub timeout: Duration,
}

fn base(cfg: &ProviderConfig) -> &str {
    cfg.base_url.trim_end_matches('/')
}

fn client(timeout: Duration) -> Result<reqwest::Client, ProviderError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        // Providers never need redirects; refusing them keeps keys on the configured host.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("HOUND/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ProviderError::Network(e.to_string()))
}

async fn send(rb: reqwest::RequestBuilder) -> Result<Value, ProviderError> {
    let resp = rb
        .send()
        .await
        .map_err(|e| ProviderError::Network(e.without_url().to_string()))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| ProviderError::Network(e.without_url().to_string()))?;
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| {
                v.pointer("/error/message")
                    .or_else(|| v.pointer("/error"))
                    .and_then(|m| m.as_str().map(str::to_owned))
            })
            .unwrap_or_else(|| body.chars().take(200).collect());
        return Err(ProviderError::Http {
            status: status.as_u16(),
            message,
        });
    }
    serde_json::from_str(&body).map_err(|e| ProviderError::BadResponse(e.to_string()))
}

impl Provider<'_> {
    fn key(&self) -> Result<&str, ProviderError> {
        self.api_key
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or(ProviderError::MissingKey)
    }

    pub async fn list_models(&self) -> Result<Vec<ModelInfo>, ProviderError> {
        let c = client(Duration::from_secs(15))?;
        let cfg = self.config;
        let v = match cfg.kind {
            ProviderKind::Ollama => send(c.get(format!("{}/api/tags", base(cfg)))).await?,
            ProviderKind::Gemini => {
                send(
                    c.get(format!("{}/models", base(cfg)))
                        .header("x-goog-api-key", self.key()?),
                )
                .await?
            }
            ProviderKind::OpenaiCompatible => {
                send(
                    c.get(format!("{}/models", base(cfg)))
                        .bearer_auth(self.key()?),
                )
                .await?
            }
        };
        parse_models(cfg.kind, &v)
    }

    pub async fn complete(&self, req: &CompletionRequest<'_>) -> Result<Completion, ProviderError> {
        let cfg = self.config;
        let model = cfg
            .model
            .as_deref()
            .filter(|m| !m.is_empty())
            .ok_or(ProviderError::NoModel)?;
        let c = client(self.timeout)?;
        let body = request_body(cfg.kind, model, req);
        let started = Instant::now();
        let v = match cfg.kind {
            ProviderKind::Ollama => {
                send(c.post(format!("{}/api/chat", base(cfg))).json(&body)).await?
            }
            ProviderKind::Gemini => {
                let url = format!(
                    "{}/models/{}:generateContent",
                    base(cfg),
                    model.trim_start_matches("models/")
                );
                send(
                    c.post(url)
                        .header("x-goog-api-key", self.key()?)
                        .json(&body),
                )
                .await?
            }
            ProviderKind::OpenaiCompatible => {
                send(
                    c.post(format!("{}/chat/completions", base(cfg)))
                        .bearer_auth(self.key()?)
                        .json(&body),
                )
                .await?
            }
        };
        let mut out = parse_completion(cfg.kind, &v)?;
        out.latency_ms = started.elapsed().as_millis() as u64;
        Ok(out)
    }
}

/// Context window for Ollama: Ollama's default (4096 tokens) silently truncates
/// longer policies, so size it to the request (≈3 characters per token, plus
/// the output budget), rounded up to a power of two and capped at 32k.
pub fn ollama_context(req: &CompletionRequest<'_>) -> u32 {
    let chars = req.system.chars().count() + req.input.as_str().chars().count();
    let need = (chars / 3) as u32 + req.max_output_tokens + 256;
    need.next_power_of_two().clamp(4096, 32_768)
}

pub fn request_body(kind: ProviderKind, model: &str, req: &CompletionRequest<'_>) -> Value {
    match kind {
        ProviderKind::Ollama => json!({
            "model": model,
            "stream": false,
            // Structured extraction needs the answer, not a reasoning transcript.
            "think": false,
            "messages": [
                {"role": "system", "content": req.system},
                {"role": "user", "content": req.input.as_str()}
            ],
            "format": req.json_schema.cloned().unwrap_or(Value::Null),
            "options": {
                "temperature": req.temperature,
                "num_predict": req.max_output_tokens,
                "num_ctx": ollama_context(req)
            }
        }),
        ProviderKind::Gemini => json!({
            "systemInstruction": {"parts": [{"text": req.system}]},
            "contents": [{"role": "user", "parts": [{"text": req.input.as_str()}]}],
            "generationConfig": {
                "temperature": req.temperature,
                "maxOutputTokens": req.max_output_tokens,
                "responseMimeType": if req.json_schema.is_some() { "application/json" } else { "text/plain" }
            }
        }),
        ProviderKind::OpenaiCompatible => {
            let mut b = json!({
                "model": model,
                "temperature": req.temperature,
                "max_tokens": req.max_output_tokens,
                "messages": [
                    {"role": "system", "content": req.system},
                    {"role": "user", "content": req.input.as_str()}
                ]
            });
            if req.json_schema.is_some() {
                b["response_format"] = json!({"type": "json_object"});
            }
            b
        }
    }
}

fn u32_at(v: &Value, p: &str) -> Option<u32> {
    v.pointer(p).and_then(Value::as_u64).map(|n| n as u32)
}

pub fn parse_completion(kind: ProviderKind, v: &Value) -> Result<Completion, ProviderError> {
    let bad = |what: &str| ProviderError::BadResponse(format!("missing {what}"));
    let (text, tokens_in, tokens_out, tps) = match kind {
        ProviderKind::Ollama => {
            let text = v
                .pointer("/message/content")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("message.content"))?;
            let out = u32_at(v, "/eval_count");
            let dur_ns = v.pointer("/eval_duration").and_then(Value::as_u64);
            let tps = match (out, dur_ns) {
                (Some(n), Some(d)) if d > 0 => Some(n as f32 / (d as f32 / 1e9)),
                _ => None,
            };
            (text.to_owned(), u32_at(v, "/prompt_eval_count"), out, tps)
        }
        ProviderKind::Gemini => {
            let parts = v
                .pointer("/candidates/0/content/parts")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    let reason = v
                        .pointer("/promptFeedback/blockReason")
                        .and_then(Value::as_str);
                    match reason {
                        Some(r) => ProviderError::BadResponse(format!(
                            "request blocked by the provider ({r})"
                        )),
                        None => bad("candidates[0].content"),
                    }
                })?;
            let text: String = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect();
            (
                text,
                u32_at(v, "/usageMetadata/promptTokenCount"),
                u32_at(v, "/usageMetadata/candidatesTokenCount"),
                None,
            )
        }
        ProviderKind::OpenaiCompatible => {
            let text = v
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("choices[0].message"))?;
            (
                text.to_owned(),
                u32_at(v, "/usage/prompt_tokens"),
                u32_at(v, "/usage/completion_tokens"),
                None,
            )
        }
    };
    Ok(Completion {
        text,
        tokens_in,
        tokens_out,
        latency_ms: 0,
        tokens_per_second: tps,
    })
}

pub fn parse_models(kind: ProviderKind, v: &Value) -> Result<Vec<ModelInfo>, ProviderError> {
    let arr = match kind {
        ProviderKind::Ollama => v.get("models"),
        ProviderKind::Gemini => v.get("models"),
        ProviderKind::OpenaiCompatible => v.get("data"),
    }
    .and_then(Value::as_array)
    .ok_or_else(|| ProviderError::BadResponse("model list missing".into()))?;
    let mut out: Vec<ModelInfo> = arr
        .iter()
        .filter(|m| {
            // Gemini lists embedding models too; keep only those that can generate text.
            kind != ProviderKind::Gemini
                || m.get("supportedGenerationMethods")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x == "generateContent"))
        })
        .filter_map(|m| {
            let name = m
                .get("name")
                .or_else(|| m.get("id"))
                .and_then(Value::as_str)?;
            Some(ModelInfo {
                name: name.trim_start_matches("models/").to_owned(),
                size_bytes: m.get("size").and_then(Value::as_u64),
                parameter_size: m
                    .pointer("/details/parameter_size")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                quantization: m
                    .pointer("/details/quantization_level")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::redact;

    #[test]
    fn builds_provider_specific_bodies() {
        let input = redact("policy text");
        let schema = json!({"type": "object"});
        let req = CompletionRequest {
            system: "sys",
            input: &input,
            json_schema: Some(&schema),
            max_output_tokens: 100,
            temperature: 0.0,
        };
        let o = request_body(ProviderKind::Ollama, "m", &req);
        assert_eq!(o["format"], schema);
        assert_eq!(o["stream"], false);
        assert_eq!(o["think"], false);
        assert_eq!(
            o["options"]["num_ctx"], 4096,
            "small inputs keep the minimum context"
        );
        let medium = redact(&"policy text ".repeat(4000)); // 48k chars ≈ 16k tokens
        assert_eq!(
            ollama_context(&CompletionRequest {
                input: &medium,
                ..req
            }),
            16_384
        );
        let long = redact(&"policy text ".repeat(10_000));
        let big = CompletionRequest {
            input: &long,
            ..req
        };
        assert_eq!(
            ollama_context(&big),
            32_768,
            "long documents get a larger, capped context"
        );
        let g = request_body(ProviderKind::Gemini, "m", &req);
        assert_eq!(
            g["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert_eq!(g["contents"][0]["parts"][0]["text"], "policy text");
        let a = request_body(ProviderKind::OpenaiCompatible, "m", &req);
        assert_eq!(a["response_format"]["type"], "json_object");
    }

    #[test]
    fn parses_completions() {
        let o = parse_completion(
            ProviderKind::Ollama,
            &json!({"message": {"content": "{}"}, "eval_count": 50, "eval_duration": 1_000_000_000u64, "prompt_eval_count": 10}),
        )
        .unwrap();
        assert_eq!(
            (o.text.as_str(), o.tokens_out, o.tokens_per_second),
            ("{}", Some(50), Some(50.0))
        );
        let g = parse_completion(
            ProviderKind::Gemini,
            &json!({"candidates": [{"content": {"parts": [{"text": "a"}, {"text": "b"}]}}], "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 4}}),
        )
        .unwrap();
        assert_eq!((g.text.as_str(), g.tokens_in), ("ab", Some(3)));
        let blocked = parse_completion(
            ProviderKind::Gemini,
            &json!({"promptFeedback": {"blockReason": "SAFETY"}}),
        );
        assert!(blocked.unwrap_err().to_string().contains("SAFETY"));
        let a = parse_completion(
            ProviderKind::OpenaiCompatible,
            &json!({"choices": [{"message": {"content": "x"}}]}),
        )
        .unwrap();
        assert_eq!(a.text, "x");
    }

    #[test]
    fn parses_model_lists() {
        let o = parse_models(
            ProviderKind::Ollama,
            &json!({"models": [{"name": "qwen:7b", "size": 4_700_000_000u64, "details": {"parameter_size": "7B", "quantization_level": "Q4_K_M"}}]}),
        )
        .unwrap();
        assert_eq!(o[0].parameter_size.as_deref(), Some("7B"));
        let g = parse_models(
            ProviderKind::Gemini,
            &json!({"models": [
                {"name": "models/gen", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/embed", "supportedGenerationMethods": ["embedContent"]}
            ]}),
        )
        .unwrap();
        assert_eq!(
            g.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            ["gen"]
        );
    }
}
