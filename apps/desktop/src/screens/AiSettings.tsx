import { useEffect, useState } from "react";
import type { AiMode } from "../bindings/AiMode";
import type { AiSettings as Settings } from "../bindings/AiSettings";
import type { AiSettingsView } from "../bindings/AiSettingsView";
import type { FitVerdict } from "../bindings/FitVerdict";
import type { ModelTestResult } from "../bindings/ModelTestResult";
import type { ProviderTest } from "../bindings/ProviderTest";
import type { ProviderView } from "../bindings/ProviderView";
import { Icon } from "../components/Icon";
import { ErrorState, Loading } from "../components/States";
import { formatBytes, formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";

const MODES: { value: AiMode; label: string; help: string }[] = [
  { value: "disabled", label: "Disabled", help: "No AI calls. Deterministic extraction only." },
  { value: "local_only", label: "Local only", help: "Only models running on this computer (Ollama). Nothing leaves your machine." },
  { value: "local_and_cloud", label: "Local and cloud", help: "Cloud providers may be used, only for tasks you opt in below. Sensitive data always stays local." },
];

const VERDICT: Record<FitVerdict, { text: string; tone: string }> = {
  gpu: { text: "Fits GPU", tone: "badge-cyan" },
  partial: { text: "Partial offload", tone: "badge-amber" },
  cpu: { text: "CPU only", tone: "badge-amber" },
  too_large: { text: "Too large", tone: "badge-red" },
};

export function AiSettings() {
  const [view, setView] = useState<AiSettingsView | null>(null);
  const [loadError, setLoadError] = useState<IpcError | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    ipc.aiSettingsGet().then(setView).catch((e) => setLoadError(toIpcError(e)));
  }, []);

  async function save(next: Settings) {
    setError(null);
    setSaved(false);
    try {
      setView(await ipc.aiSettingsSave(next));
      setSaved(true);
    } catch (e) {
      setError(toIpcError(e));
    }
  }

  if (loadError) return <div className="page"><ErrorState error={loadError} /></div>;
  if (!view) return <div className="page"><Loading /></div>;
  const s = view.settings;

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>AI Settings</h1>
          <p className="muted">Free-first, local-capable, provider-agnostic. AI assists with interpretation; it never authorizes anything.</p>
        </div>
        {saved && <span className="badge badge-cyan" role="status">Saved</span>}
      </header>
      {error && (
        <div className="banner banner-red" role="alert" style={{ marginBottom: 16 }}>
          {error.fieldErrors.map((f) => f.message).join(" ") || error.message}
        </div>
      )}

      <div className="grid grid-main-side">
        <div className="stack" style={{ gap: 16 }}>
          <section className="card stack" style={{ gap: 14 }}>
            <h2>Mode</h2>
            <div className="stack" style={{ gap: 10 }} role="radiogroup" aria-label="AI mode">
              {MODES.map((m) => (
                <label key={m.value} className="check">
                  <input type="radio" name="ai-mode" checked={s.mode === m.value} onChange={() => save({ ...s, mode: m.value })} />
                  <span>
                    {m.label}
                    <span className="hint" style={{ display: "block", fontSize: 12, color: "var(--text-faint)" }}>{m.help}</span>
                  </span>
                </label>
              ))}
            </div>
            {s.mode === "local_and_cloud" && (
              <label className="check" style={{ borderTop: "1px solid var(--border)", paddingTop: 12 }}>
                <input
                  type="checkbox"
                  checked={s.cloud_tasks.includes("policy_extract")}
                  onChange={(e) =>
                    save({
                      ...s,
                      cloud_tasks: e.target.checked ? [...s.cloud_tasks, "policy_extract"] : s.cloud_tasks.filter((t) => t !== "policy_extract"),
                    })
                  }
                />
                <span>
                  Allow cloud providers for <strong>policy extraction</strong>
                  <span className="hint" style={{ display: "block", fontSize: 12, color: "var(--text-faint)" }}>
                    Sends published policy text (with secrets and e-mail addresses redacted).
                  </span>
                </span>
              </label>
            )}
            {s.mode === "local_and_cloud" && (
              <label className="check" style={{ paddingTop: 8 }}>
                <input
                  type="checkbox"
                  checked={s.cloud_tasks.includes("report_draft")}
                  onChange={(e) =>
                    save({
                      ...s,
                      cloud_tasks: e.target.checked ? [...s.cloud_tasks, "report_draft"] : s.cloud_tasks.filter((t) => t !== "report_draft"),
                    })
                  }
                />
                <span>
                  Allow cloud providers for <strong>report drafting</strong> (Auto mode)
                  <span className="hint" style={{ display: "block", fontSize: 12, color: "var(--text-faint)" }}>
                    Sends each verified finding's type, target and request summaries (never response bodies), redacted, so the model can write a submission draft.
                  </span>
                </span>
              </label>
            )}
          </section>

          {view.providers.map((p) => (
            <ProviderCard
              key={p.config.id}
              p={p}
              preferred={s.preferred_provider === p.config.id}
              onSave={(cfg) => save({ ...s, providers: s.providers.map((x) => (x.id === cfg.id ? cfg : x)) })}
              onPrefer={() => save({ ...s, preferred_provider: p.config.id })}
              onView={setView}
            />
          ))}
        </div>

        <div className="stack" style={{ gap: 16 }}>
          <BudgetCard settings={s} requestsToday={view.requests_today} onSave={save} />
          <HardwareCard />
          <UsageCard />
        </div>
      </div>
    </div>
  );
}

function ProviderCard({
  p,
  preferred,
  onSave,
  onPrefer,
  onView,
}: {
  p: ProviderView;
  preferred: boolean;
  onSave: (cfg: ProviderView["config"]) => void;
  onPrefer: () => void;
  onView: (v: AiSettingsView) => void;
}) {
  const cfg = p.config;
  const cloud = cfg.kind !== "ollama";
  const [baseUrl, setBaseUrl] = useState(cfg.base_url);
  const [key, setKey] = useState("");
  const [test, setTest] = useState<ProviderTest | null>(null);
  const [modelTest, setModelTest] = useState<ModelTestResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const [confirmCloud, setConfirmCloud] = useState(false);

  async function run<T>(what: string, fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(what);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(toIpcError(e));
      return undefined;
    } finally {
      setBusy(null);
    }
  }

  const models = test?.models ?? [];
  return (
    <section className="card stack" style={{ gap: 14 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div className="row">
          <h2>{cfg.label}</h2>
          <span className={`badge ${cloud ? "badge-amber" : "badge-cyan"} badge-plain`}>{cloud ? "Cloud" : "Local"}</span>
          {preferred && <span className="badge badge-violet badge-plain">Preferred</span>}
        </div>
        <label className="check">
          <input
            type="checkbox"
            checked={cfg.enabled}
            onChange={(e) => {
              if (e.target.checked && cloud) setConfirmCloud(true);
              else onSave({ ...cfg, enabled: e.target.checked });
            }}
          />
          <span>Enabled</span>
        </label>
      </div>
      <p className="faint" style={{ fontSize: 12.5 }}>{cfg.data_notice}</p>
      {confirmCloud && (
        <div className="banner" role="alertdialog" aria-label="Confirm cloud provider">
          <div style={{ flex: 1, fontSize: 13 }}>
            Enable {cfg.label}? Text sent for opted-in tasks leaves this computer. Review the provider's current terms first.
          </div>
          <button className="btn btn-primary" onClick={() => { setConfirmCloud(false); onSave({ ...cfg, enabled: true }); }}>
            Enable
          </button>
          <button className="btn" onClick={() => setConfirmCloud(false)}>
            Cancel
          </button>
        </div>
      )}
      <div className="field">
        <label htmlFor={`url-${cfg.id}`}>Endpoint</label>
        <div className="row">
          <input id={`url-${cfg.id}`} className="input mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          {baseUrl !== cfg.base_url && (
            <button className="btn" onClick={() => onSave({ ...cfg, base_url: baseUrl })}>
              Save
            </button>
          )}
        </div>
      </div>
      {p.needs_key && (
        <div className="field">
          <label htmlFor={`key-${cfg.id}`}>API key</label>
          {p.has_key ? (
            <div className="row">
              <span className="badge badge-cyan">Stored in Windows Credential Manager</span>
              <button className="btn btn-ghost" onClick={() => run("key", async () => onView(await ipc.aiKeyClear(cfg.id)))} disabled={busy !== null}>
                Remove key
              </button>
            </div>
          ) : (
            <form
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                void run("key", async () => {
                  onView(await ipc.aiKeySet(cfg.id, key));
                  setKey("");
                });
              }}
            >
              <input id={`key-${cfg.id}`} className="input mono" type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder="Paste your key" />
              <button className="btn" type="submit" disabled={!key.trim() || busy !== null}>
                Store key
              </button>
            </form>
          )}
          <span className="hint">The key goes straight to the OS credential store. HOUND never shows it again or writes it to its database or logs.</span>
        </div>
      )}
      <div className="row" style={{ flexWrap: "wrap" }}>
        <button className="btn" onClick={() => run("test", async () => setTest(await ipc.aiProviderTest(cfg.id)))} disabled={busy !== null}>
          <Icon name="refresh" size={15} /> {busy === "test" ? "Connecting…" : "Test connection"}
        </button>
        <select
          className="select"
          style={{ width: 240 }}
          aria-label={`${cfg.label} model`}
          value={cfg.model ?? ""}
          onChange={(e) => onSave({ ...cfg, model: e.target.value || null })}
        >
          <option value="">{models.length ? "Select a model" : cfg.model ? cfg.model : "Test the connection to list models"}</option>
          {cfg.model && !models.some((m) => m.name === cfg.model) && <option value={cfg.model}>{cfg.model}</option>}
          {models.map((m) => (
            <option key={m.name} value={m.name}>
              {m.name}
              {m.size_bytes ? ` (${formatBytes(m.size_bytes)})` : ""}
            </option>
          ))}
        </select>
        <button
          className="btn"
          onClick={() => run("model", async () => setModelTest(await ipc.aiModelTest(cfg.id)))}
          disabled={busy !== null || !cfg.enabled || !cfg.model}
          title={!cfg.enabled || !cfg.model ? "Enable the provider and select a model first" : "Runs one synthetic extraction task"}
        >
          {busy === "model" ? "Running…" : "Test model"}
        </button>
        {!preferred && (
          <button className="btn btn-ghost" onClick={onPrefer}>
            Make preferred
          </button>
        )}
      </div>
      {test && (
        <div className={`banner ${test.ok ? "banner-info" : "banner-red"}`} role="status" style={{ fontSize: 13 }}>
          {test.message} <span className="faint mono">({test.latency_ms} ms)</span>
        </div>
      )}
      {modelTest && (
        <div className={`banner ${modelTest.ok && modelTest.structured_output_valid ? "banner-info" : modelTest.ok ? "" : "banner-red"}`} role="status" style={{ fontSize: 13 }}>
          <div>
            {modelTest.ok ? (modelTest.structured_output_valid ? "Structured output valid. " : "Output was not fully valid. ") : ""}
            {modelTest.message}
            <div className="faint mono" style={{ fontSize: 11.5 }}>
              {(modelTest.latency_ms / 1000).toFixed(1)} s
              {modelTest.output_tokens != null && ` · ${modelTest.output_tokens} tokens`}
              {modelTest.tokens_per_second != null && ` · ${modelTest.tokens_per_second.toFixed(1)} tok/s`}
            </div>
          </div>
        </div>
      )}
      {error && (
        <div className="banner banner-red" role="alert" style={{ fontSize: 13 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}
    </section>
  );
}

function BudgetCard({ settings: s, requestsToday, onSave }: { settings: Settings; requestsToday: number; onSave: (s: Settings) => void }) {
  const [b, setB] = useState(s.budget);
  useEffect(() => setB(s.budget), [s.budget]);
  const dirty = JSON.stringify(b) !== JSON.stringify(s.budget);
  const num = (k: keyof typeof b, label: string, hint: string) => (
    <div className="field">
      <label htmlFor={`budget-${k}`}>{label}</label>
      <input id={`budget-${k}`} className="input" type="number" value={b[k]} onChange={(e) => setB({ ...b, [k]: Number(e.target.value) })} />
      <span className="hint">{hint}</span>
    </div>
  );
  return (
    <section className="card stack" style={{ gap: 14 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Budget</h2>
        <span className="badge badge-plain mono">
          {requestsToday} / {s.budget.max_requests_per_day} today
        </span>
      </div>
      {num("max_requests_per_day", "Requests per day", "Across all providers. Cached answers don't count.")}
      {num("max_output_tokens_per_task", "Max output tokens per task", "256–65536.")}
      {num("max_input_chars_per_task", "Max input characters per task", "Longer documents are truncated (and you are told).")}
      <button className="btn btn-primary" disabled={!dirty} onClick={() => onSave({ ...s, budget: b })}>
        Save budget
      </button>
    </section>
  );
}

function HardwareCard() {
  const advice = useAsync(() => ipc.aiModelAdvice());
  const a = advice.data;
  return (
    <section className="card stack" style={{ gap: 12 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Local model fit</h2>
        <button className="btn btn-ghost" onClick={advice.reload} aria-label="Refresh">
          <Icon name="refresh" size={15} />
        </button>
      </div>
      {advice.status === "loading" && !a && <Loading label="Checking hardware…" />}
      {advice.status === "error" && <ErrorState error={advice.error} onRetry={advice.reload} />}
      {a && (
        <>
          <dl className="kv">
            <dt>Memory</dt>
            <dd>{formatBytes(a.hardware.ram_total_bytes)}</dd>
            <dt>CPU threads</dt>
            <dd>{a.hardware.cpu_threads}</dd>
            {a.hardware.gpus.length === 0 && (
              <>
                <dt>GPU</dt>
                <dd>none detected</dd>
              </>
            )}
            {a.hardware.gpus.map((g) => (
              <span key={g.name} style={{ display: "contents" }}>
                <dt>GPU</dt>
                <dd>
                  {g.name}
                  {g.vram_bytes ? ` · ${formatBytes(g.vram_bytes)}` : " · memory unknown"}
                </dd>
              </span>
            ))}
          </dl>
          {a.installed.length > 0 && <h3 style={{ marginTop: 4 }}>Installed models</h3>}
          {[...a.installed, ...(a.installed.length ? [] : a.size_classes)].map((m) => (
            <div key={m.label} className="row" style={{ fontSize: 13 }} title={m.note}>
              <span className="mono" style={{ flex: 1 }}>{m.label}</span>
              <span className="faint mono" style={{ fontSize: 11.5 }}>≈{formatBytes(m.estimated_bytes)}</span>
              <span className={`badge ${VERDICT[m.verdict].tone}`}>{VERDICT[m.verdict].text}</span>
            </div>
          ))}
          {a.installed.length > 0 && (
            <details>
              <summary className="muted" style={{ cursor: "pointer", fontSize: 12.5 }}>Size classes</summary>
              {a.size_classes.map((m) => (
                <div key={m.label} className="row" style={{ fontSize: 13, marginTop: 6 }}>
                  <span style={{ flex: 1 }}>{m.label}</span>
                  <span className={`badge ${VERDICT[m.verdict].tone}`}>{VERDICT[m.verdict].text}</span>
                </div>
              ))}
            </details>
          )}
          <p className="faint" style={{ fontSize: 12 }}>
            {a.local_runtime_reachable ? "" : "Ollama is not reachable, so installed models can't be listed. "}
            Estimates only: weights plus ~20% and 0.5 GB for an ~8k context. Actual use depends on quantization, context length and drivers — use
            “Test model” to measure on this machine.
          </p>
        </>
      )}
    </section>
  );
}

function UsageCard() {
  const usage = useAsync(() => ipc.aiUsage(10));
  return (
    <section className="card">
      <div className="card-header">
        <h2>Recent AI requests</h2>
        <button className="btn btn-ghost" onClick={usage.reload} aria-label="Refresh">
          <Icon name="refresh" size={15} />
        </button>
      </div>
      {usage.status === "error" && <ErrorState error={usage.error} onRetry={usage.reload} />}
      {usage.data && usage.data.length === 0 && <p className="faint" style={{ fontSize: 13 }}>No AI requests yet.</p>}
      <div className="list">
        {usage.data?.map((u) => (
          <div key={u.id} className="list-item mono" style={{ fontSize: 11.5, padding: "6px 0" }}>
            <span style={{ flex: 1 }}>
              {u.task_kind} · {u.provider}/{u.model}
            </span>
            <span className={u.outcome === "ok" || u.outcome === "cache_hit" ? "faint" : ""} style={u.outcome === "error" ? { color: "var(--red)" } : undefined}>
              {u.outcome}
              {u.redactions > 0 && ` · ${u.redactions} redacted`}
            </span>
            <span className="faint">{formatRelative(u.created_at)}</span>
          </div>
        ))}
      </div>
      <p className="faint" style={{ fontSize: 12, marginTop: 8 }}>Prompts and responses are not stored; only metadata.</p>
    </section>
  );
}
