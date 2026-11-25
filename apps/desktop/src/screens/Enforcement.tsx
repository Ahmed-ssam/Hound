import { useEffect, useState, type FormEvent } from "react";
import type { AuditVerification } from "../bindings/AuditVerification";
import type { DecisionOutcome } from "../bindings/DecisionOutcome";
import type { DecisionRecord } from "../bindings/DecisionRecord";
import type { RiskTier } from "../bindings/RiskTier";
import type { TestCategory } from "../bindings/TestCategory";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { CATEGORY_LABELS } from "../lib/policy";
import { useAsync } from "../lib/useAsync";
import { TIERS } from "./AuthorizationPanel";

export const OUTCOME: Record<DecisionOutcome, { text: string; tone: string }> = {
  allow: { text: "Allow", tone: "badge-cyan" },
  block: { text: "Block", tone: "badge-red" },
  require_review: { text: "Review", tone: "badge-amber" },
  suspend: { text: "Suspend", tone: "badge-amber" },
};

export function Enforcement({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  const projects = useAsync(() => ipc.projectList(false));
  useEffect(() => {
    if (!projectId && projects.data && projects.data.length > 0) onSelectProject(projects.data[0]!.id);
  }, [projectId, projects.data, onSelectProject]);
  const [rev, setRev] = useState(0);

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Enforcement</h1>
          <p className="muted">Every target-facing operation needs a permit from the gateway. Every decision is recorded in a tamper-evident log.</p>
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
          <Empty title="No projects yet">Create a project, compile its policy and activate an authorization first.</Empty>
        </div>
      )}
      {projectId && (
        <div className="grid grid-main-side">
          <div className="stack" style={{ gap: 16 }}>
            <Simulator key={projectId} projectId={projectId} onDecided={() => setRev((r) => r + 1)} />
            <AuditLog projectId={projectId} rev={rev} />
          </div>
          <div className="stack" style={{ gap: 16 }}>
            <KillSwitch />
            <section className="card stack" style={{ gap: 10 }}>
              <h2>How decisions are made</h2>
              <ol className="muted" style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.75 }}>
                <li>Kill switch</li>
                <li>Policy version the task was planned on</li>
                <li>Active compiled policy</li>
                <li>Active, unexpired authorization</li>
                <li>URL canonicalization (no credentials, http/https only)</li>
                <li>Exclusions first, then an explicit in-scope rule</li>
                <li>Prohibited test categories</li>
                <li>Risk tier within the project limit</li>
                <li>Daily request budget</li>
                <li>DNS: every address checked; internal addresses only for listed lab targets; cloud metadata never</li>
                <li>Rate limit (lowest of policy and your setting)</li>
              </ol>
              <p className="faint" style={{ fontSize: 12 }}>The first check that fails decides. Anything not explicitly allowed is blocked. AI plays no part.</p>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}

function KillSwitch() {
  const [on, setOn] = useState<boolean | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  useEffect(() => {
    ipc.killSwitchGet().then(setOn).catch((e) => setError(toIpcError(e)));
  }, []);
  async function toggle() {
    setError(null);
    try {
      setOn(await ipc.killSwitchSet(!on));
    } catch (e) {
      setError(toIpcError(e));
    }
  }
  return (
    <section className="card stack" style={{ gap: 10 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Kill switch</h2>
        {on !== null && <span className={`badge ${on ? "badge-red" : "badge-cyan"}`}>{on ? "Engaged" : "Off"}</span>}
      </div>
      <p className="faint" style={{ fontSize: 12.5 }}>
        Engaging it suspends every new decision and makes egress refuse permits already issued. It resets when HOUND restarts.
      </p>
      {error && <div className="banner banner-red">{error.message}</div>}
      <button className={`btn ${on ? "" : "btn-danger"}`} onClick={toggle} disabled={on === null}>
        {on ? "Release kill switch" : "Stop all target traffic"}
      </button>
    </section>
  );
}

function Simulator({ projectId, onDecided }: { projectId: string; onDecided: () => void }) {
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState("GET");
  const [tier, setTier] = useState<RiskTier>("passive_fetch");
  const [category, setCategory] = useState<TestCategory | "">("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DecisionRecord | null>(null);
  const [error, setError] = useState<IpcError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const r = await ipc.gatewaySimulate({
        project_id: projectId,
        url,
        method,
        tier,
        categories: category ? [category] : [],
        expected_policy_version: null,
        reviewed: false,
        redirect_from: null,
        dry_run: true,
      });
      setResult(r);
      onDecided();
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack" style={{ gap: 14 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Gateway simulator</h2>
        <span className="badge badge-plain">dry run</span>
      </div>
      <p className="faint" style={{ fontSize: 12.5 }}>
        Runs the real decision procedure, including a DNS lookup of the host, and records it in the audit log as a simulation. No request is sent
        to the target and the permit cannot be used.
      </p>
      <form className="stack" style={{ gap: 10 }} onSubmit={submit}>
        <div className="field">
          <label htmlFor="sim-url">URL</label>
          <input id="sim-url" className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://app.example.com/login" />
        </div>
        <div className="grid" style={{ gridTemplateColumns: "110px 1fr 1fr", gap: 10 }}>
          <div className="field">
            <label htmlFor="sim-method">Method</label>
            <select id="sim-method" className="select" value={method} onChange={(e) => setMethod(e.target.value)}>
              {["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="sim-tier">Risk tier</label>
            <select id="sim-tier" className="select" value={tier} onChange={(e) => setTier(e.target.value as RiskTier)}>
              {TIERS.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="sim-cat">Test category</label>
            <select id="sim-cat" className="select" value={category} onChange={(e) => setCategory(e.target.value as TestCategory | "")}>
              <option value="">(none)</option>
              {Object.entries(CATEGORY_LABELS).map(([k, l]) => (
                <option key={k} value={k}>
                  {l}
                </option>
              ))}
            </select>
          </div>
        </div>
        <button className="btn btn-primary" type="submit" disabled={busy || !url.trim()} style={{ alignSelf: "flex-start" }}>
          {busy ? "Deciding…" : "Ask the gateway"}
        </button>
      </form>
      {error && <div className="banner banner-red">{error.fieldErrors[0]?.message ?? error.message}</div>}
      {result && <DecisionCard d={result} />}
    </section>
  );
}

export function DecisionCard({ d }: { d: DecisionRecord }) {
  const o = OUTCOME[d.outcome];
  return (
    <div className={`banner ${d.outcome === "allow" ? "banner-info" : d.outcome === "block" ? "banner-red" : ""}`} role="status">
      <div className="stack" style={{ gap: 6, flex: 1, fontSize: 13 }}>
        <div className="row">
          <span className={`badge ${o.tone}`}>{o.text}</span>
          <span className="faint mono" style={{ fontSize: 11.5 }}>step: {d.step}</span>
        </div>
        <div className="selectable">{d.explanation}</div>
        <div className="faint mono" style={{ fontSize: 11.5, overflowWrap: "anywhere" }}>
          {d.method} {d.target}
          {d.pinned_addr && ` → ${d.pinned_addr}`}
          {d.rule_ids.length > 0 && ` · rules: ${d.rule_ids.join(", ")}`}
          {d.restrictions && ` · ${d.restrictions.rate_rps} req/s`}
          {d.restrictions && d.restrictions.required_headers.length > 0 && ` · adds ${d.restrictions.required_headers.map((h) => h.name).join(", ")}`}
        </div>
      </div>
    </div>
  );
}

function AuditLog({ projectId, rev }: { projectId: string; rev: number }) {
  const log = useAsync(() => ipc.auditRecent(projectId, 50), [projectId, rev]);
  const [verify, setVerify] = useState<AuditVerification | null>(null);
  const [open, setOpen] = useState<string | null>(null);

  async function check() {
    try {
      setVerify(await ipc.auditVerify());
    } catch (e) {
      setVerify({ ok: false, rows_checked: 0, first_bad_seq: null, message: toIpcError(e).message });
    }
  }

  return (
    <section className="card">
      <div className="card-header">
        <h2>Audit log</h2>
        <button className="btn" onClick={check}>
          <Icon name="shield" size={15} /> Verify chain
        </button>
      </div>
      {verify && (
        <div className={`banner ${verify.ok ? "banner-info" : "banner-red"}`} role="status" style={{ marginBottom: 12, fontSize: 13 }}>
          {verify.ok ? "Intact: " : `Tampering detected at entry ${verify.first_bad_seq ?? "?"}: `}
          {verify.message}
        </div>
      )}
      {log.status === "loading" && !log.data && <Loading />}
      {log.status === "error" && <ErrorState error={log.error} onRetry={log.reload} />}
      {log.data && log.data.length === 0 && <p className="faint" style={{ fontSize: 13 }}>No decisions yet for this project.</p>}
      <div className="list">
        {log.data?.map((d) => (
          <div key={d.id}>
            <button className="list-item" onClick={() => setOpen(open === d.id ? null : d.id)} aria-expanded={open === d.id}>
              <span className={`badge ${OUTCOME[d.outcome].tone}`} style={{ minWidth: 74, justifyContent: "center" }}>
                {OUTCOME[d.outcome].text}
              </span>
              <span className="mono" style={{ fontSize: 12, flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {d.method} {d.target}
              </span>
              {d.dry_run && <span className="badge badge-plain">sim</span>}
              <span className="faint mono" style={{ fontSize: 11 }}>{formatRelative(d.decided_at)}</span>
            </button>
            {open === d.id && (
              <div style={{ padding: "4px 8px 12px" }}>
                <DecisionCard d={d} />
              </div>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
