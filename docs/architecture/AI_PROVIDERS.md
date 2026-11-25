# AI Provider Abstraction & Task Router

Status: **Phase 0 — accepted baseline**

Strategy: **Free-first · Local-capable · Provider-agnostic.** AI is an
intelligence layer, never the security authority. HOUND must be fully usable
with AI disabled (Rule 20): every AI task has a deterministic fallback or is
clearly marked as unavailable.

## 1. Provider trait (Rust, `hound-ai`)

AI providers are implemented in Rust, not Python. Their APIs are plain
HTTPS + JSON, so this avoids bundling a Python runtime in the installer (ADR-0004).

```rust
#[async_trait]
pub trait AiProvider: Send + Sync {
    fn descriptor(&self) -> &ProviderDescriptor;
    async fn health(&self) -> ProviderHealth;
    async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError>;
    async fn complete(&self, req: AiRequest, cancel: &CancellationToken)
        -> Result<AiResponse, AiError>;
}

pub struct ProviderDescriptor {
    pub id: String,                  // "ollama", "gemini", "openai-compatible"
    pub locality: Locality,          // Local | Cloud
    pub data_use_notice: String,     // shown before enabling; user-editable, not hardcoded truth
    pub supports_json_schema: bool,
}

pub struct AiRequest {
    pub task: AiTaskKind,
    pub system: String,
    pub input: RedactedText,         // type can only be built by the redactor
    pub json_schema: Option<serde_json::Value>,
    pub max_output_tokens: u32,
    pub temperature: f32,
}
```

`RedactedText` has a private constructor; the only way to make one is
`Redactor::redact(&str, PrivacyClass)`. Sending unredacted text to a provider
does not compile.

## 2. Initial providers

| Provider | Mode | Notes |
|---|---|---|
| Ollama | B — Local | `http://127.0.0.1:11434` by default; list models via `/api/tags`; JSON-schema structured output |
| Gemini API | A — Free cloud | Free-tier limits and data-use terms change over time and are **configuration, not code**. HOUND shows the user-configured notice and links to the provider's current terms before enabling |
| OpenAI-compatible | C — BYOK | Any endpoint exposing `/v1/chat/completions` (covers many hosted and self-hosted servers) |

Provider configuration (endpoint, model list overrides, rate limits) lives in
settings; keys live in the OS keychain.

## 3. Task Router

All AI calls go through `AiTaskRouter::run(task, input)`. Steps:

1. **Need AI at all?** If a deterministic handler exists and is sufficient
   (e.g. scope list is a clean bullet list of domains) → no AI call.
2. **Privacy class** of the input: `public` (published policy text),
   `project` (surface metadata), `sensitive` (response bodies, headers).
   Default routing: `sensitive` → local only; `project` → local, or cloud if
   the user enabled cloud for that task kind; `public` → any enabled provider.
3. **Redact**: tokens, cookies, `Authorization` values, API-key patterns,
   JWTs, private keys, emails, long high-entropy strings → typed placeholders.
4. **Budget**: per-task token cap, per-session request cap, per-provider rate.
   Exceeded → `refused_by_router`, deterministic fallback.
5. **Cache** lookup: key = sha256(task kind, model, prompt version, input hash,
   dependency versions). Policy/snapshot changes invalidate via `depends_on`.
6. **Call** with timeout + cancellation; validate JSON against the schema;
   one repair retry, then fail.
7. **Log** to `ai_requests` (no prompt bodies by default; optional local-only
   inspection log the user can enable).

Infrastructure guard: the router refuses a provider whose endpoint host
matches any in-scope or excluded target of any project.

## 4. Task kinds (v1)

| Kind | Deterministic fallback | Default privacy |
|---|---|---|
| `policy.extract` | rule-based extractors | public |
| `policy.ambiguity` | conflict detector only | public |
| `planner.hypotheses` | heuristic planner only | project |
| `evidence.summarize` | template summary | sensitive |
| `report.draft` | template report | project |
| `remediation.explain` | static remediation library | public |

## 5. Hardware-aware local models

`hound-sysinfo` reports RAM, CPU, GPU and VRAM (DXGI on Windows). A
recommendation is an *estimate*:

```
est_mem(model) ≈ params × bytes_per_weight(quant) × 1.2 + kv_cache(ctx_len)
fits_gpu = est_mem ≤ 0.9 × free_vram      fits_cpu = est_mem ≤ 0.6 × free_ram
```

The UI explains the limits of this estimate (partial offload, driver
overhead, context length). The compatibility benchmark measures, on the
user's machine: load time, tokens/s, peak memory, and **structured-output
validity rate** on a fixed set of 20 policy-extraction prompts — the metric
that matters most for HOUND.

Measured on the development machine (16 GB RAM, RTX 3060 Laptop 6 GB,
NVIDIA driver 546.30, Ollama 0.40.18, qwen3:4b): the model occupied 3.2 GB
(HOUND estimated 3.3 GB). With this 2023 driver, Ollama's CUDA runtimes fail to
load (`device kernel image is invalid`) and its Vulkan runtime loads but
produces **corrupted output** (misread headings, mangled host names); the CPU
runtime is correct. After updating to driver 621.40, CUDA works: 100% GPU,
4.7 s per benchmark document, 56 tok/s, correct output. HOUND's grounding
check discarded every corrupted proposal from the old-driver runs.

## 6. Ollama request details (learned in Phase 2)

* `think: false` — thinking models otherwise spend tokens on reasoning; a
  leading `<think>…</think>` block is also stripped defensively.
* `num_ctx` is sized to the request (≈3 chars/token + output budget, power of
  two, 4k–32k). Ollama's 4096-token default silently truncates long policies.
* The JSON Schema uses one object shape per rule kind (`anyOf`, `const` kind,
  per-kind required fields); with a single loose shape a 4B model omitted
  `target` on scope rules.
