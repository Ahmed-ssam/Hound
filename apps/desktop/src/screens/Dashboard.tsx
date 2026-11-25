import { AuthorizationBadge } from "../components/AuthorizationBadge";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatBytes, formatRelative } from "../lib/format";
import { ipc } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";

export function Dashboard({ onOpenProject, onNewProject }: { onOpenProject: (id: string) => void; onNewProject: () => void }) {
  const summary = useAsync(() => ipc.dashboardSummary());
  const projects = useAsync(() => ipc.projectList(false));
  const activity = useAsync(() => ipc.activityRecent(8));
  const system = useAsync(() => ipc.systemSnapshot(), [], 2000);

  const s = summary.data;
  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">Overview of your local HOUND workspace.</p>
        </div>
        <button className="btn btn-primary" onClick={onNewProject}>
          <Icon name="plus" /> New Project
        </button>
      </header>

      {summary.status === "error" && !s ? (
        <div className="card">
          <ErrorState error={summary.error} onRetry={summary.reload} />
        </div>
      ) : (
        <div className="grid grid-4" style={{ marginBottom: 16 }}>
          <Stat label="Active projects" value={s?.projects_active} note={s ? `${s.projects_archived} archived` : undefined} />
          <Stat label="Active investigations" value={s?.sessions_running} note="Investigations arrive in Phase 5" />
          <Stat label="Open findings" value={s?.findings_open} note="Findings arrive in Phase 7" />
          <Stat
            label="Active policies · grants"
            value={s ? `${s.policies_active} · ${s.grants_active}` : undefined}
            note="Compiled policies · active authorizations"
          />
        </div>
      )}

      <div className="grid grid-main-side">
        <section className="card">
          <div className="card-header">
            <h2>Recent projects</h2>
          </div>
          {projects.status === "loading" && !projects.data && <Loading />}
          {projects.status === "error" && <ErrorState error={projects.error} onRetry={projects.reload} />}
          {projects.data && projects.data.length === 0 && (
            <Empty
              title="No projects yet"
              action={
                <button className="btn btn-primary" onClick={onNewProject}>
                  <Icon name="plus" /> Create your first project
                </button>
              }
            >
              A project holds one program's policy, authorization, surface and findings.
            </Empty>
          )}
          {projects.data && projects.data.length > 0 && (
            <div className="list">
              {projects.data.slice(0, 6).map((p) => (
                <button key={p.id} className="list-item" onClick={() => onOpenProject(p.id)}>
                  <Icon name="folder" />
                  <div style={{ minWidth: 0 }}>
                    <div>{p.name}</div>
                    <div className="faint" style={{ fontSize: 12 }}>
                      {p.program_name ?? "No program name"} · updated {formatRelative(p.updated_at)}
                    </div>
                  </div>
                  <span className="spacer" />
                  <AuthorizationBadge state={p.authorization.state} />
                </button>
              ))}
            </div>
          )}
        </section>

        <div className="stack">
          <section className="card">
            <div className="card-header">
              <h2>System</h2>
              <span className="badge badge-cyan badge-plain mono">live</span>
            </div>
            {system.status === "error" && !system.data && <ErrorState error={system.error} onRetry={system.reload} />}
            {!system.data && system.status === "loading" && <Loading />}
            {system.data && (
              <div className="stack">
                <Meter label="CPU" value={system.data.cpu_usage} text={`${system.data.cpu_usage.toFixed(0)}%`} />
                <Meter
                  label="Memory"
                  value={(system.data.mem_used_bytes / system.data.mem_total_bytes) * 100}
                  text={`${formatBytes(system.data.mem_used_bytes)} / ${formatBytes(system.data.mem_total_bytes)}`}
                />
                <dl className="kv" style={{ gridTemplateColumns: "110px 1fr" }}>
                  <dt>HOUND memory</dt>
                  <dd className="mono">{formatBytes(system.data.process_mem_bytes)}</dd>
                  <dt>CPU</dt>
                  <dd>
                    {system.data.cpu_brand} · {system.data.cpu_cores} threads
                  </dd>
                  <dt>OS</dt>
                  <dd>{system.data.os}</dd>
                </dl>
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-header">
              <h2>AI provider</h2>
              <span className="badge">Disabled</span>
            </div>
            <p className="muted" style={{ fontSize: 13 }}>
              No AI provider is configured. Local (Ollama), Gemini and bring-your-own-key providers arrive in Phase 2.
              HOUND remains fully usable without AI.
            </p>
          </section>

          <section className="card">
            <div className="card-header">
              <h2>Recent activity</h2>
            </div>
            {activity.status === "error" && <ErrorState error={activity.error} onRetry={activity.reload} />}
            {activity.data && activity.data.length === 0 && <p className="faint">No activity yet.</p>}
            {activity.data && activity.data.length > 0 && (
              <div className="list">
                {activity.data.map((a) => (
                  <div key={a.id} className="list-item" style={{ padding: "8px 0" }}>
                    <span style={{ fontSize: 13 }}>{a.message}</span>
                    <span className="spacer" />
                    <span className="faint mono" style={{ fontSize: 11.5 }}>
                      {formatRelative(a.created_at)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}

function Stat({ label, value, note }: { label: string; value?: number | string; note?: string }) {
  return (
    <div className="card">
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value ?? "—"}</div>
      {note && <div className="stat-note">{note}</div>}
    </div>
  );
}

function Meter({ label, value, text }: { label: string; value: number; text: string }) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div>
      <div className="row" style={{ fontSize: 13, marginBottom: 6 }}>
        <span className="muted">{label}</span>
        <span className="spacer" />
        <span className="mono">{text}</span>
      </div>
      <div className="meter" role="meter" aria-label={label} aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
        <span style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
