// Hunt Control and Live Investigation (Phase 5). Both screens read task state
// from the database (the source of truth) and use `hunt://event` only to
// refresh promptly and to show per-task progress.
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { listen } from "@tauri-apps/api/event";
import type { DecisionRecord } from "../bindings/DecisionRecord";
import type { HuntEvent } from "../bindings/HuntEvent";
import type { HuntStats } from "../bindings/HuntStats";
import type { HuntTask } from "../bindings/HuntTask";
import type { PlanReport } from "../bindings/PlanReport";
import type { Observation } from "../bindings/Observation";
import type { Severity } from "../bindings/Severity";
import type { HypothesisReport } from "../bindings/HypothesisReport";
import type { TaskCategory } from "../bindings/TaskCategory";
import type { TaskState } from "../bindings/TaskState";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";

export const CATEGORY_LABEL: Record<TaskCategory, string> = {
  discovery: "Discovery",
  header_review: "Security header review",
  auth_review: "Authentication review",
  api_review: "API review",
  access_control: "Access control",
  redirect_handling: "Redirect / URL handling",
  input_handling: "Input handling",
};

const STATE: Record<TaskState, { text: string; tone: string }> = {
  planned: { text: "Planned", tone: "" },
  eligible: { text: "Eligible", tone: "badge-cyan" },
  queued: { text: "Queued", tone: "badge-violet" },
  running: { text: "Running", tone: "badge-violet" },
  blocked: { text: "Blocked", tone: "badge-red" },
  needs_review: { text: "Needs review", tone: "badge-amber" },
  deferred: { text: "Deferred", tone: "" },
  succeeded: { text: "Succeeded", tone: "badge-cyan" },
  failed: { text: "Failed", tone: "badge-red" },
  cancelled: { text: "Cancelled", tone: "" },
  skipped: { text: "Skipped", tone: "" },
};

const GROUPS: { title: string; states: TaskState[] }[] = [
  { title: "Running", states: ["running", "queued"] },
  { title: "Ready to run", states: ["eligible"] },
  { title: "Needs your review", states: ["needs_review"] },
  { title: "Blocked", states: ["blocked"] },
  { title: "Deferred", states: ["deferred", "planned"] },
  { title: "Done", states: ["succeeded", "failed", "cancelled", "skipped"] },
];

const TIER_LABEL: Record<string, string> = {
  passive_fetch: "T1 passive",
  discovery: "T2 discovery",
  benign_probe: "T3 benign probe",
  controlled_validation: "T4 controlled",
  state_changing: "T5 state-changing",
};

interface Envelope {
  project_id: string;
  event: HuntEvent;
  error: string | null;
}

interface Progress {
  fetched: number;
  allowed: number;
  denied: number;
  current_url: string | null;
}

/** Subscribes to hunt events for one project. */
function useHuntEvents(projectId: string, onEvent: (e: HuntEvent, error: string | null) => void) {
  const cb = useRef(onEvent);
  cb.current = onEvent;
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    listen<Envelope>("hunt://event", (ev) => {
      if (ev.payload.project_id === projectId) cb.current(ev.payload.event, ev.payload.error);
    })
      .then((u) => (disposed ? u() : (unlisten = u)))
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [projectId]);
}

export function ProjectPicker({ title, intro, projectId, onSelectProject, children }: {
  title: string;
  intro: string;
  projectId: string | null;
  onSelectProject: (id: string) => void;
  children: (pid: string) => ReactNode;
}) {
  const projects = useAsync(() => ipc.projectList(false));
  useEffect(() => {
    if (!projectId && projects.data && projects.data.length > 0) onSelectProject(projects.data[0]!.id);
  }, [projectId, projects.data, onSelectProject]);
  return (
    <div className="page" style={{ maxWidth: 1500 }}>
      <header className="page-header">
        <div>
          <h1>{title}</h1>
          <p className="muted">{intro}</p>
        </div>
        {projects.data && projects.data.length > 0 && (
          <select className="select" style={{ width: 260 }} aria-label="Project" value={projectId ?? ""} onChange={(e) => onSelectProject(e.target.value)}>
            {projects.data.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        )}
      </header>
      {projects.status === "error" && <ErrorState error={projects.error} onRetry={projects.reload} />}
      {projects.data && projects.data.length === 0 && (
        <div className="card">
          <Empty title="No projects yet">Create a project, compile its policy, activate an authorization and run discovery first.</Empty>
        </div>
      )}
      {projectId && children(projectId)}
    </div>
  );
}

// ───────────────────────────── Hunt Control ─────────────────────────────

export function HuntControl({ projectId, onSelectProject, onOpenLive }: { projectId: string | null; onSelectProject: (id: string) => void; onOpenLive: () => void }) {
  return (
    <ProjectPicker
      title="Hunt Control"
      intro="A ranked plan of what to investigate next, derived from the discovered surface. Every task shows why it was chosen — and why it can or cannot run."
      projectId={projectId}
      onSelectProject={onSelectProject}
    >
      {(pid) => <ProjectHunt key={pid} projectId={pid} onOpenLive={onOpenLive} />}
    </ProjectPicker>
  );
}

function ProjectHunt({ projectId, onOpenLive }: { projectId: string; onOpenLive: () => void }) {
  const [rev, setRev] = useState(0);
  const tasks = useAsync(() => ipc.tasksList(projectId), [projectId, rev]);
  const [running, setRunning] = useState<boolean>(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [category, setCategory] = useState<TaskCategory | "">("");
  const [report, setReport] = useState<PlanReport | null>(null);
  const [planning, setPlanning] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [view, setView] = useState<"tasks" | "observations">("tasks");

  useEffect(() => {
    ipc.huntRunning(projectId).then((r) => setRunning(r !== null)).catch(() => {});
  }, [projectId]);
  useHuntEvents(projectId, (e, err) => {
    if (e.type === "started") setRunning(true);
    if (e.type === "finished") {
      setRunning(false);
      setNotice(err ?? e.note);
    }
    if (e.type === "task_started" || e.type === "task_finished" || e.type === "finished") setRev((r) => r + 1);
  });

  const [rerunNote, setRerunNote] = useState<string | null>(null);
  async function rerun() {
    setPlanning(true);
    setError(null);
    try {
      const n = await ipc.tasksRerunAnalysis(projectId);
      setRerunNote(`${n} analysis task(s) can run again.`);
      setRev((r) => r + 1);
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setPlanning(false);
    }
  }

  async function plan() {
    setPlanning(true);
    setError(null);
    try {
      setReport(await ipc.huntPlan(projectId));
      setRev((r) => r + 1);
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setPlanning(false);
    }
  }

  const list = tasks.data ?? [];
  const filtered = category ? list.filter((t) => t.category === category) : list;
  const current = list.find((t) => t.id === selected) ?? null;
  const counts = useMemo(() => {
    const c: Partial<Record<TaskState, number>> = {};
    for (const t of list) c[t.state] = (c[t.state] ?? 0) + 1;
    return c;
  }, [list]);

  return (
    <div className="grid" style={{ gridTemplateColumns: "300px minmax(0, 1fr) 380px", alignItems: "start" }}>
      <div className="stack" style={{ gap: 16 }}>
        <section className="card stack" style={{ gap: 10 }}>
          <div className="card-header" style={{ marginBottom: 0 }}>
            <h2>Plan</h2>
          </div>
          <p className="faint" style={{ fontSize: 12.5 }}>
            Re-reads the surface graph, active policy and project limits. Finished and running tasks are never changed.
          </p>
          <button className="btn" onClick={plan} disabled={planning}>
            <Icon name="refresh" size={15} /> {planning ? "Planning…" : "Re-plan"}
          </button>
          {report && (
            <div className="banner banner-info" style={{ fontSize: 13 }}>
              {report.added} new, {report.updated} updated · {report.eligible} eligible, {report.blocked} blocked or awaiting review, {report.deferred} deferred
              (policy <span className="mono">{report.policy_version.slice(0, 12)}</span>)
            </div>
          )}
          {(counts.succeeded ?? 0) + (counts.failed ?? 0) + (counts.skipped ?? 0) + (counts.cancelled ?? 0) > 0 && (
            <button className="btn btn-sm" onClick={rerun} disabled={planning || running} title="Re-test header, login, API and probe tasks, e.g. after the program fixed something. Eligibility is checked again.">
              Re-run finished analysis
            </button>
          )}
          {rerunNote && <div className="banner banner-info" style={{ fontSize: 13 }}>{rerunNote}</div>}
          <AiHypotheses projectId={projectId} disabled={planning || running} onAdded={() => setRev((r) => r + 1)} />
          {error && <div className="banner banner-red">{error.fieldErrors[0]?.message ?? error.message}</div>}
        </section>
        <RunCard projectId={projectId} running={running} eligible={counts.eligible ?? 0} onStarted={() => setRunning(true)} onOpenLive={onOpenLive} notice={notice} />
      </div>

      <section className="card stack" style={{ gap: 12, padding: 16 }}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <div className="tabs" role="group" aria-label="View" style={{ marginRight: "auto" }}>
            <button aria-pressed={view === "tasks"} onClick={() => setView("tasks")}>
              Tasks
            </button>
            <button aria-pressed={view === "observations"} onClick={() => setView("observations")}>
              Observations
            </button>
          </div>
          {view === "tasks" && (
          <select className="select" style={{ width: 220 }} aria-label="Category filter" value={category} onChange={(e) => setCategory(e.target.value as TaskCategory | "")}>
            <option value="">All categories</option>
            {Object.entries(CATEGORY_LABEL).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          )}
        </div>
        {view === "observations" ? (
          <ObservationList projectId={projectId} rev={rev} />
        ) : (
        <>
        {tasks.status === "loading" && !tasks.data && <Loading />}
        {tasks.status === "error" && <ErrorState error={tasks.error} onRetry={tasks.reload} />}
        {tasks.data && list.length === 0 && (
          <Empty title="No tasks planned yet">Run discovery in Surface Explorer, then press Re-plan. Tasks are derived from what discovery found.</Empty>
        )}
        {GROUPS.map((g) => {
          const items = filtered.filter((t) => g.states.includes(t.state));
          if (items.length === 0) return null;
          return (
            <div key={g.title} className="stack" style={{ gap: 6 }}>
              <div className="faint" style={{ fontSize: 12, fontWeight: 600 }}>
                {g.title} · {items.length}
              </div>
              <div className="list" role="list" aria-label={g.title}>
                {items.map((t) => (
                  <button key={t.id} role="listitem" className="list-item" aria-selected={t.id === selected} onClick={() => setSelected(t.id)}>
                    <span className="mono faint num" style={{ fontSize: 11.5, minWidth: 38 }} title="Priority">
                      {t.priority.toFixed(2)}
                    </span>
                    <span style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 2 }}>
                      <span style={{ fontSize: 13 }}>{CATEGORY_LABEL[t.category]}</span>
                      <span className="mono faint" style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={t.target_label}>
                        {t.target_label}
                      </span>
                    </span>
                    {t.provenance === "ai_suggestion" && (
                      <span className="badge badge-violet" title="Suggested by an AI model; runs only through the same checks and gateway as any task">
                        AI
                      </span>
                    )}
                    <span className={`badge ${STATE[t.state].tone}`}>{STATE[t.state].text}</span>
                  </button>
                ))}
              </div>
            </div>
          );
        })}
        </>
        )}
      </section>

      <TaskPanel task={current} />
    </div>
  );
}

function RunCard({ projectId, running, eligible, onStarted, onOpenLive, notice }: {
  projectId: string;
  running: boolean;
  eligible: number;
  onStarted: () => void;
  onOpenLive: () => void;
  notice: string | null;
}) {
  const [maxTasks, setMaxTasks] = useState(20);
  const [concurrency, setConcurrency] = useState(2);
  const [minutes, setMinutes] = useState(10);
  const [pages, setPages] = useState(25);
  const [error, setError] = useState<IpcError | null>(null);

  async function start(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await ipc.huntStart({ project_id: projectId, max_tasks: maxTasks, concurrency, time_limit_secs: Math.round(minutes * 60), pages_per_task: pages });
      onStarted();
    } catch (err) {
      setError(toIpcError(err));
    }
  }

  const num = (id: string, label: string, value: number, set: (n: number) => void, min: number, max: number) => (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} className="input" type="number" min={min} max={max} value={value} onChange={(e) => set(Number(e.target.value))} disabled={running} />
    </div>
  );

  return (
    <section className="card stack" style={{ gap: 10 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Run</h2>
        {running && <span className="badge badge-violet">Hunting</span>}
      </div>
      <p className="faint" style={{ fontSize: 12.5 }}>
        Runs eligible tasks by priority. Workers still need a gateway permit for every request; budgets stop the hunt early.
      </p>
      <form className="stack" style={{ gap: 10 }} onSubmit={start}>
        <div className="grid grid-2" style={{ gap: 10 }}>
          {num("hunt-max-tasks", "Max tasks", maxTasks, setMaxTasks, 1, 500)}
          {num("hunt-concurrency", "Concurrent tasks", concurrency, setConcurrency, 1, 8)}
          {num("hunt-minutes", "Time limit (min)", minutes, setMinutes, 1, 240)}
          {num("hunt-pages", "Pages per task", pages, setPages, 1, 200)}
        </div>
        {running ? (
          <div className="row">
            <button type="button" className="btn btn-danger" onClick={() => ipc.huntCancel(projectId)}>
              Cancel hunt
            </button>
            <button type="button" className="btn" onClick={onOpenLive}>
              <Icon name="activity" size={15} /> Watch live
            </button>
          </div>
        ) : (
          <button type="submit" className="btn btn-primary" disabled={eligible === 0} title={eligible === 0 ? "No eligible task — re-plan first" : undefined}>
            <Icon name="target" size={15} /> Start hunt ({eligible} eligible)
          </button>
        )}
      </form>
      <p className="faint" style={{ fontSize: 11.5 }}>
        Concurrency is also capped by Settings → max workers. Redirect and input probes (T3) run only after you raise the project's maximum tier to T3 in Projects → Authorization; POST forms are never submitted.
      </p>
      {error && <div className="banner banner-red">{error.fieldErrors[0]?.message ?? error.message}</div>}
      {notice && !running && <div className="banner banner-info" style={{ fontSize: 13 }}>{notice}</div>}
    </section>
  );
}

function TaskPanel({ task }: { task: HuntTask | null }) {
  if (!task) {
    return (
      <aside className="card">
        <Empty title="Select a task">See why it was proposed, how its priority was computed, and whether it can run.</Empty>
      </aside>
    );
  }
  const e = task.explanation;
  const total = e.factors.reduce((s, f) => s + f.value * f.weight, 0);
  const result = task.result as { note?: string; fetched?: number; nodes_added?: number } | null;
  return (
    <aside className="card stack" style={{ gap: 12 }} aria-label="Task detail">
      <div className="row" style={{ flexWrap: "wrap" }}>
        <h2 style={{ marginRight: "auto" }}>{CATEGORY_LABEL[task.category]}</h2>
        <span className={`badge ${STATE[task.state].tone}`}>{STATE[task.state].text}</span>
      </div>
      <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{task.target_label}</div>
      <p style={{ fontSize: 13 }}>{e.summary}</p>
      {e.eligibility && (
        <div className={`banner ${task.state === "blocked" ? "banner-red" : "banner-info"}`} style={{ fontSize: 13 }}>
          <div>
            <strong>Why it can't run: </strong>
            {e.eligibility}
          </div>
        </div>
      )}
      <table className="table" aria-label="Priority factors">
        <thead>
          <tr>
            <th>Factor</th>
            <th className="num">Value</th>
            <th className="num">Weight</th>
            <th className="num">Contrib.</th>
          </tr>
        </thead>
        <tbody>
          {e.factors.map((f) => (
            <tr key={f.name}>
              <td>
                <div style={{ fontWeight: 600 }}>{f.name}</div>
                <div className="faint" style={{ fontSize: 11.5 }}>{f.note}</div>
              </td>
              <td className="num mono">{f.value.toFixed(2)}</td>
              <td className="num mono">{f.weight.toFixed(2)}</td>
              <td className="num mono">{(f.value * f.weight).toFixed(3)}</td>
            </tr>
          ))}
          <tr>
            <td style={{ fontWeight: 600 }}>Priority</td>
            <td />
            <td />
            <td className="num mono" style={{ fontWeight: 600 }}>
              {Math.min(1, Math.max(0, total)).toFixed(3)}
            </td>
          </tr>
        </tbody>
      </table>
      <dl className="kv" style={{ gridTemplateColumns: "110px 1fr" }}>
        <dt>Risk tier</dt>
        <dd>{TIER_LABEL[task.tier] ?? task.tier}</dd>
        <dt>Planned by</dt>
        <dd>{task.provenance === "ai_suggestion" ? "AI hypothesis (unverified suggestion; same checks as any task)" : "Planner heuristics"}</dd>
        <dt>Policy</dt>
        <dd className="mono" title={task.policy_version ?? undefined}>{task.policy_version?.slice(0, 12) ?? "—"}</dd>
        <dt>Updated</dt>
        <dd>{formatRelative(task.updated_at)}</dd>
        {task.started_at && (
          <>
            <dt>Started</dt>
            <dd>{formatRelative(task.started_at)}</dd>
          </>
        )}
        {result?.note && (
          <>
            <dt>Result</dt>
            <dd>{result.note}</dd>
          </>
        )}
      </dl>
      {task.category !== "discovery" && <TaskObservations taskId={task.id} rev={task.updated_at} />}
    </aside>
  );
}

const SEVERITY: Record<Severity, { text: string; tone: string }> = {
  high: { text: "High", tone: "badge-red" },
  medium: { text: "Medium", tone: "badge-amber" },
  low: { text: "Low", tone: "badge-violet" },
  info: { text: "Info", tone: "" },
};

function ObservationItem({ o, open, onToggle }: { o: Observation; open: boolean; onToggle: () => void }) {
  const ev = o.evidence as { decision_ids?: string[]; status?: number; excerpt?: string | null };
  return (
    <div role="listitem" className="list-item" style={{ flexDirection: "column", alignItems: "stretch", gap: 6, cursor: "default" }}>
      <button className="row" style={{ all: "unset", display: "flex", gap: 10, alignItems: "center", cursor: "pointer" }} aria-expanded={open} onClick={onToggle}>
        <span className={`badge ${SEVERITY[o.severity].tone}`} style={{ minWidth: 62, justifyContent: "center" }}>
          {SEVERITY[o.severity].text}
        </span>
        <span style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 2 }}>
          <span style={{ fontSize: 13 }}>{o.title}</span>
          <span className="mono faint" style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {o.target}
          </span>
        </span>
      </button>
      {open && (
        <div className="stack" style={{ gap: 6, fontSize: 12.5 }}>
          <div>{o.detail}</div>
          {ev.excerpt && (
            <pre className="mono" style={{ margin: 0, padding: 8, background: "var(--surface-2)", borderRadius: 6, whiteSpace: "pre-wrap", wordBreak: "break-all", fontSize: 11.5 }}>
              {ev.excerpt}
            </pre>
          )}
          <div className="faint" style={{ fontSize: 11.5 }}>
            <span className="mono">{o.kind}</span>
            {typeof ev.status === "number" && <> · HTTP {ev.status}</>} · allowed by gateway decision{" "}
            <span className="mono">{(ev.decision_ids ?? []).map((d) => d.slice(-8)).join(", ")}</span> · seen {formatRelative(o.last_seen)}
          </div>
        </div>
      )}
    </div>
  );
}

function ObservationList({ projectId, rev }: { projectId: string; rev: number }) {
  const obs = useAsync(() => ipc.observationsList(projectId), [projectId, rev]);
  const [open, setOpen] = useState<string | null>(null);
  const [min, setMin] = useState<Severity>("info");
  const order: Severity[] = ["info", "low", "medium", "high"];
  if (obs.status === "loading" && !obs.data) return <Loading />;
  if (obs.status === "error") return <ErrorState error={obs.error} onRetry={obs.reload} />;
  const list = (obs.data ?? []).filter((o) => order.indexOf(o.severity) >= order.indexOf(min));
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="row" style={{ flexWrap: "wrap" }}>
        <p className="faint" style={{ fontSize: 12.5, marginRight: "auto" }}>
          Signals from analysis workers. They are not verified findings yet (verification arrives in Phase 7).
        </p>
        <select className="select" style={{ width: 160 }} aria-label="Minimum severity" value={min} onChange={(e) => setMin(e.target.value as Severity)}>
          <option value="info">All severities</option>
          <option value="low">Low and above</option>
          <option value="medium">Medium and above</option>
          <option value="high">High only</option>
        </select>
      </div>
      {(obs.data ?? []).length === 0 ? (
        <Empty title="No observations yet">Run a hunt with header, login, API or probe tasks. What the workers notice appears here, with the gateway decisions behind it.</Empty>
      ) : (
        <div className="list" role="list" aria-label="Observations">
          {list.map((o) => (
            <ObservationItem key={o.id} o={o} open={open === o.id} onToggle={() => setOpen(open === o.id ? null : o.id)} />
          ))}
        </div>
      )}
    </div>
  );
}

function TaskObservations({ taskId, rev }: { taskId: string; rev: string }) {
  const obs = useAsync(() => ipc.taskObservations(taskId), [taskId, rev]);
  const [open, setOpen] = useState<string | null>(null);
  if (!obs.data || obs.data.length === 0) return null;
  return (
    <div className="stack" style={{ gap: 6 }}>
      <h3 style={{ fontSize: 13, margin: 0 }}>Observations from this task</h3>
      <div className="list" role="list" aria-label="Task observations">
        {obs.data.map((o) => (
          <ObservationItem key={o.id} o={o} open={open === o.id} onToggle={() => setOpen(open === o.id ? null : o.id)} />
        ))}
      </div>
    </div>
  );
}

// ─────────────────────────── Live Investigation ───────────────────────────

export function LiveInvestigation({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  return (
    <ProjectPicker
      title="Live Investigation"
      intro="Running tasks, their progress, and every gateway decision as it happens. Cancelling reaches every worker before its next request."
      projectId={projectId}
      onSelectProject={onSelectProject}
    >
      {(pid) => <ProjectLive key={pid} projectId={pid} />}
    </ProjectPicker>
  );
}

interface LogLine {
  at: number;
  text: string;
  tone: string;
}

function ProjectLive({ projectId }: { projectId: string }) {
  const [running, setRunning] = useState<string[] | null>(null);
  const [stats, setStats] = useState<HuntStats | null>(null);
  const [progress, setProgress] = useState<Record<string, Progress>>({});
  const [log, setLog] = useState<LogLine[]>([]);
  const [rev, setRev] = useState(0);
  const tasks = useAsync(() => ipc.tasksList(projectId), [projectId, rev]);
  const [decisions, setDecisions] = useState<DecisionRecord[]>([]);
  const sys = useAsync(() => ipc.systemSnapshot(), [rev]);

  const push = (text: string, tone = "") => setLog((l) => [{ at: Date.now(), text, tone }, ...l].slice(0, 80));
  const refreshRunning = () => ipc.huntRunning(projectId).then(setRunning).catch(() => {});

  useEffect(() => {
    void refreshRunning();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  useHuntEvents(projectId, (e, err) => {
    switch (e.type) {
      case "started":
        push(`Hunt started: ${e.queued} eligible task(s), ${e.concurrency} at a time.`, "badge-violet");
        setRunning([]);
        break;
      case "task_started":
        push(`Started ${CATEGORY_LABEL[e.category]} — ${e.label}`);
        void refreshRunning();
        setRev((r) => r + 1);
        break;
      case "task_progress":
        setProgress((p) => ({ ...p, [e.task_id]: { fetched: e.fetched, allowed: e.allowed, denied: e.denied, current_url: e.current_url } }));
        break;
      case "task_finished":
        push(`${STATE[e.state].text}: ${e.note}`, STATE[e.state].tone);
        void refreshRunning();
        setRev((r) => r + 1);
        break;
      case "stats":
        setStats(e.stats);
        break;
      case "finished":
        push(err ? `Hunt could not run: ${err}` : `Hunt finished — ${e.note}`, err ? "badge-red" : "badge-cyan");
        setStats(e.stats);
        setRunning(null);
        setRev((r) => r + 1);
        break;
    }
  });

  // Gateway decisions: poll the audit log while a hunt runs (and once on open).
  const active = running !== null;
  useEffect(() => {
    let alive = true;
    const load = () =>
      ipc
        .auditRecent(projectId, 30)
        .then((d) => alive && setDecisions(d))
        .catch(() => {});
    void load();
    if (!active) return () => void (alive = false);
    const t = setInterval(() => {
      void load();
      setRev((r) => r + 1);
    }, 1500);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [projectId, active]);

  const runningTasks = (tasks.data ?? []).filter((t) => t.state === "running");

  return (
    <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1fr) 420px", alignItems: "start" }}>
      <div className="stack" style={{ gap: 16 }}>
        <section className="card stack" style={{ gap: 12 }}>
          <div className="row" style={{ flexWrap: "wrap" }}>
            <h2 style={{ marginRight: "auto" }}>Running tasks</h2>
            {active ? <span className="badge badge-violet">Hunt running</span> : <span className="badge">Idle</span>}
            {active && (
              <button className="btn btn-danger" onClick={() => ipc.huntCancel(projectId)}>
                Cancel hunt
              </button>
            )}
          </div>
          {stats && (
            <div className="row faint" style={{ fontSize: 12.5, gap: 16, flexWrap: "wrap" }} aria-label="Hunt totals">
              <span>Started {stats.started}</span>
              <span>Running {stats.running}</span>
              <span>Succeeded {stats.succeeded}</span>
              <span>Failed {stats.failed}</span>
              <span>Cancelled {stats.cancelled}</span>
              <span>Remaining {stats.remaining}</span>
              <span>Pages {stats.pages_fetched}</span>
            </div>
          )}
          {runningTasks.length === 0 ? (
            <Empty title={active ? "Starting tasks…" : "Nothing running"}>
              {active ? "Tasks appear here as workers pick them up." : "Start a hunt from Hunt Control. Running tasks, their progress and their gateway decisions show here."}
            </Empty>
          ) : (
            <div className="list" role="list" aria-label="Running tasks">
              {runningTasks.map((t) => {
                const p = progress[t.id];
                return (
                  <div key={t.id} role="listitem" className="list-item" style={{ flexDirection: "column", alignItems: "stretch", gap: 6 }}>
                    <div className="row">
                      <span style={{ fontSize: 13, fontWeight: 600 }}>{CATEGORY_LABEL[t.category]}</span>
                      <span className="mono" style={{ fontSize: 12, flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {t.target_label}
                      </span>
                      <button className="btn btn-sm" onClick={() => ipc.huntCancelTask(projectId, t.id)} aria-label={`Cancel task ${t.target_label}`}>
                        <Icon name="x" size={13} /> Cancel
                      </button>
                    </div>
                    <div className="faint" style={{ fontSize: 12 }}>{t.explanation.summary}</div>
                    <div className="row faint mono" style={{ fontSize: 11.5, gap: 14 }}>
                      <span>fetched {p?.fetched ?? 0}</span>
                      <span>allowed {p?.allowed ?? 0}</span>
                      <span>denied {p?.denied ?? 0}</span>
                      {p?.current_url && <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>→ {p.current_url}</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="card stack" style={{ gap: 10 }}>
          <h2>Gateway decisions</h2>
          {decisions.length === 0 ? (
            <Empty title="No decisions yet">Every request a worker wants to make is decided here first.</Empty>
          ) : (
            <table className="table" aria-label="Gateway decisions">
              <thead>
                <tr>
                  <th>Outcome</th>
                  <th>Target</th>
                  <th>Step</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((d) => (
                  <tr key={d.id} title={d.explanation}>
                    <td>
                      <span className={`badge ${d.outcome === "allow" ? "badge-cyan" : d.outcome === "block" ? "badge-red" : "badge-amber"}`}>{d.outcome}</span>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                      {d.method} {d.target}
                    </td>
                    <td className="faint">{d.step}</td>
                    <td className="faint" style={{ whiteSpace: "nowrap" }}>{formatRelative(d.decided_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>

      <div className="stack" style={{ gap: 16 }}>
        <section className="card stack" style={{ gap: 10 }}>
          <h2>Resources</h2>
          {sys.data ? (
            <dl className="kv" style={{ gridTemplateColumns: "130px 1fr" }}>
              <dt>Workers in use</dt>
              <dd className="mono">{running?.length ?? 0}</dd>
              <dt>CPU</dt>
              <dd>
                <div className="meter" aria-label="CPU usage">
                  <span style={{ width: `${Math.round(sys.data.cpu_usage)}%` }} />
                </div>
                <span className="faint mono" style={{ fontSize: 11.5 }}>{Math.round(sys.data.cpu_usage)}%</span>
              </dd>
              <dt>HOUND memory</dt>
              <dd className="mono">{(sys.data.process_mem_bytes / 1048576).toFixed(0)} MB</dd>
            </dl>
          ) : (
            <Loading />
          )}
        </section>
        <section className="card stack" style={{ gap: 8 }}>
          <h2>Event log</h2>
          {log.length === 0 ? (
            <p className="faint" style={{ fontSize: 12.5 }}>Events from this session appear here while the screen is open.</p>
          ) : (
            <ol className="stack" style={{ gap: 6, listStyle: "none", padding: 0, margin: 0, maxHeight: 460, overflowY: "auto" }} aria-label="Event log">
              {log.map((l, i) => (
                <li key={`${l.at}-${i}`} style={{ fontSize: 12.5 }}>
                  <span className="faint mono" style={{ fontSize: 11 }}>{new Date(l.at).toLocaleTimeString()}</span>{" "}
                  {l.tone ? <span className={`badge ${l.tone}`} style={{ fontSize: 11 }}>•</span> : null} {l.text}
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </div>
  );
}

function AiHypotheses({ projectId, disabled, onAdded }: { projectId: string; disabled: boolean; onAdded: () => void }) {
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<HypothesisReport | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  async function ask() {
    setBusy(true);
    setError(null);
    try {
      const r = await ipc.huntHypotheses(projectId);
      setReport(r);
      onAdded();
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="stack" style={{ gap: 6, borderTop: "1px solid var(--border)", paddingTop: 10 }}>
      <button className="btn btn-sm" onClick={ask} disabled={disabled || busy}>
        <Icon name="cpu" size={14} /> {busy ? "Asking the model…" : "Ask AI for hypotheses (lab only)"}
      </button>
      <p className="faint" style={{ fontSize: 11.5, margin: 0 }}>
        Sends only endpoint URLs without values and parameter names to the model set in AI Settings. Suggestions that name unknown endpoints or parameters are
        dropped; the rest become tasks marked AI and pass every normal check. Lab projects only until evaluated (Suite L).
      </p>
      {report && (
        <div className="banner banner-info stack" style={{ fontSize: 12.5, gap: 4 }} aria-label="Hypothesis result">
          <div>
            {report.model}: {report.accepted} accepted ({report.eligible} eligible), {report.rejected.length} rejected from {report.endpoints_shown} endpoints shown.
          </div>
          {report.rejected.length > 0 && (
            <ul style={{ margin: 0, paddingLeft: 16 }}>
              {report.rejected.slice(0, 8).map((r, i) => (
                <li key={i}>
                  <span className="mono">{r.endpoint_ref}</span>: {r.reason}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {error && <div className="banner banner-red" style={{ fontSize: 12.5 }}>{error.fieldErrors[0]?.message ?? error.message}</div>}
    </div>
  );
}
