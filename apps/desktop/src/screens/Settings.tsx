import { useState } from "react";
import type { LogLevel } from "../bindings/LogLevel";
import type { SettingsPatch } from "../bindings/SettingsPatch";
import { ErrorState, Loading } from "../components/States";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useSettings } from "../lib/settings";
import { useAsync } from "../lib/useAsync";

export function Settings() {
  const { settings, error: loadError, update } = useSettings();
  const info = useAsync(() => ipc.appInfo());
  const [error, setError] = useState<IpcError | null>(null);
  const [saved, setSaved] = useState(false);
  const [workers, setWorkers] = useState<string | null>(null);
  const [rps, setRps] = useState<string | null>(null);

  async function save(patch: SettingsPatch) {
    setError(null);
    setSaved(false);
    try {
      await update(patch);
      setSaved(true);
    } catch (e) {
      setError(toIpcError(e));
    }
  }

  if (loadError) return <div className="page"><ErrorState error={loadError} /></div>;
  if (!settings) return <div className="page"><Loading /></div>;

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Settings</h1>
          <p className="muted">Changes are saved immediately to the local database.</p>
        </div>
        {saved && <span className="badge badge-cyan" role="status">Saved</span>}
      </header>
      {error && (
        <div className="banner banner-red" role="alert" style={{ marginBottom: 16 }}>
          {error.fieldErrors.map((f) => f.message).join(" ") || error.message}
        </div>
      )}

      <div className="grid grid-2">
        <section className="card stack" style={{ gap: 16 }}>
          <h2>Appearance</h2>
          <div className="field">
            <label htmlFor="theme">Theme</label>
            <select id="theme" className="select" value={settings.theme} onChange={(e) => save({ ...empty, theme: e.target.value as "dark" | "light" })}>
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </select>
          </div>
          <label className="check">
            <input type="checkbox" checked={settings.reduce_motion} onChange={(e) => save({ ...empty, reduce_motion: e.target.checked })} />
            <span>Reduce motion</span>
          </label>
          <div className="field">
            <label htmlFor="lang">Language</label>
            <select id="lang" className="select" value="en" disabled>
              <option value="en">English</option>
            </select>
            <span className="hint">Additional languages are planned; English is the only one available.</span>
          </div>
        </section>

        <section className="card stack" style={{ gap: 16 }}>
          <h2>Resource limits</h2>
          <div className="field">
            <label htmlFor="workers">Maximum concurrent workers</label>
            <input
              id="workers"
              className="input"
              type="number"
              min={1}
              max={32}
              value={workers ?? settings.max_workers}
              onChange={(e) => setWorkers(e.target.value)}
              onBlur={() => {
                if (workers !== null) void save({ ...empty, max_workers: Number(workers) }).then(() => setWorkers(null));
              }}
            />
            <span className="hint">1–32. Enforced by the scheduler from Phase 5.</span>
          </div>
          <div className="field">
            <label htmlFor="rps">Default requests per second, per host</label>
            <input
              id="rps"
              className="input"
              type="number"
              step={0.1}
              min={0.1}
              max={10}
              value={rps ?? settings.default_rps}
              onChange={(e) => setRps(e.target.value)}
              onBlur={() => {
                if (rps !== null) void save({ ...empty, default_rps: Number(rps) }).then(() => setRps(null));
              }}
            />
            <span className="hint">0.1–10. The effective rate is always the lowest of the program policy, this value, and HOUND's ceiling. Enforced by the gateway from Phase 3.</span>
          </div>
        </section>

        <section className="card stack" style={{ gap: 16 }}>
          <h2>Logging</h2>
          <div className="field">
            <label htmlFor="log">Log level</label>
            <select id="log" className="select" value={settings.log_level} onChange={(e) => save({ ...empty, log_level: e.target.value as LogLevel })}>
              <option value="error">Error</option>
              <option value="warn">Warning</option>
              <option value="info">Info</option>
              <option value="debug">Debug</option>
            </select>
            <span className="hint">Applies the next time HOUND starts. Logs never include request bodies, headers or secrets.</span>
          </div>
        </section>

        <section className="card stack" style={{ gap: 16 }}>
          <h2>About</h2>
          {info.status === "error" && <ErrorState error={info.error} onRetry={info.reload} />}
          {info.data && (
            <dl className="kv">
              <dt>Version</dt>
              <dd className="mono">{info.data.version}</dd>
              <dt>Development phase</dt>
              <dd>{info.data.phase}</dd>
              <dt>Database schema</dt>
              <dd className="mono">v{info.data.schema_version}</dd>
              <dt>Data folder</dt>
              <dd className="mono selectable">{info.data.data_dir}</dd>
            </dl>
          )}
          <p className="faint" style={{ fontSize: 12.5 }}>
            All data stays on this computer. Update checks arrive with public releases (Phase 10).
          </p>
        </section>
      </div>
    </div>
  );
}

const empty: SettingsPatch = { theme: null, reduce_motion: null, log_level: null, max_workers: null, default_rps: null };
