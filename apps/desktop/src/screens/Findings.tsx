// Findings (Phase 7): evidence-backed findings with explicit verification
// states. Rules verify on stored evidence; a person can verify or dismiss
// with a note. AI never verifies anything.
import { useState, type FormEvent } from "react";
import type { Finding } from "../bindings/Finding";
import type { FindingAction } from "../bindings/FindingAction";
import type { FindingSeverity } from "../bindings/FindingSeverity";
import type { FindingState } from "../bindings/FindingState";
import type { SyncReport } from "../bindings/SyncReport";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";
import { ProjectPicker } from "./Hunt";

export const FINDING_STATE: Record<FindingState, { text: string; tone: string; help: string }> = {
  verified: { text: "Verified", tone: "badge-red", help: "Confirmed by a deterministic rule or by you." },
  strong_evidence: { text: "Strong evidence", tone: "badge-amber", help: "Consistent evidence, not confirmed. Check it manually." },
  suspected: { text: "Suspected", tone: "badge-violet", help: "Observed once; no rule could confirm it." },
  needs_review: { text: "Needs review", tone: "badge-violet", help: "Re-opened or waiting for your decision." },
  informational: { text: "Informational", tone: "", help: "Worth knowing, not a vulnerability by itself." },
  false_positive: { text: "False positive", tone: "", help: "Dismissed by you; never reported." },
  closed: { text: "Closed", tone: "", help: "Handled." },
};

export const FINDING_SEVERITY: Record<FindingSeverity, { text: string; tone: string }> = {
  critical: { text: "Critical", tone: "badge-red" },
  high: { text: "High", tone: "badge-red" },
  medium: { text: "Medium", tone: "badge-amber" },
  low: { text: "Low", tone: "badge-violet" },
  none: { text: "Info", tone: "" },
};

const GROUPS: { title: string; states: FindingState[] }[] = [
  { title: "Verified", states: ["verified"] },
  { title: "Strong evidence", states: ["strong_evidence"] },
  { title: "To review", states: ["suspected", "needs_review"] },
  { title: "Informational", states: ["informational"] },
  { title: "Dismissed and closed", states: ["false_positive", "closed"] },
];

export function Findings({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  return (
    <ProjectPicker
      title="Findings"
      intro="Evidence-backed findings. Rules confirm them on stored evidence (no new requests); you can verify or dismiss with a note. AI never verifies a finding."
      projectId={projectId}
      onSelectProject={onSelectProject}
    >
      {(pid) => <ProjectFindings key={pid} projectId={pid} />}
    </ProjectPicker>
  );
}

function ProjectFindings({ projectId }: { projectId: string }) {
  const [rev, setRev] = useState(0);
  const list = useAsync(() => ipc.findingsList(projectId), [projectId, rev]);
  const [selected, setSelected] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [report, setReport] = useState<SyncReport | null>(null);
  const [error, setError] = useState<IpcError | null>(null);

  async function sync() {
    setSyncing(true);
    setError(null);
    try {
      setReport(await ipc.findingsSync(projectId));
      setRev((r) => r + 1);
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setSyncing(false);
    }
  }

  const items = list.data ?? [];
  return (
    <div className="grid" style={{ gridTemplateColumns: "minmax(0, 1fr) 460px", alignItems: "start" }}>
      <section className="card stack" style={{ gap: 12, padding: 16 }}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <h2 style={{ marginRight: "auto" }}>Findings</h2>
          <button className="btn" onClick={sync} disabled={syncing} title="Turn new observations into findings and run the verification rules">
            <Icon name="refresh" size={15} /> {syncing ? "Checking…" : "Update from observations"}
          </button>
        </div>
        {report && (
          <div className="banner banner-info" style={{ fontSize: 13 }}>
            {report.findings_created} new finding(s), {report.evidence_linked} evidence link(s); rules verified {report.verified} and found strong evidence for{" "}
            {report.strong_evidence}.
          </div>
        )}
        {error && <div className="banner banner-red">{error.message}</div>}
        {list.status === "loading" && !list.data && <Loading />}
        {list.status === "error" && <ErrorState error={list.error} onRetry={list.reload} />}
        {list.data && items.length === 0 && (
          <Empty title="No findings yet">
            Findings come from what analysis workers observed during a hunt. They are created automatically when a hunt ends, or press Update from observations.
          </Empty>
        )}
        {GROUPS.map((g) => {
          const group = items.filter((f) => g.states.includes(f.state));
          if (group.length === 0) return null;
          return (
            <div key={g.title} className="stack" style={{ gap: 6 }}>
              <div className="faint" style={{ fontSize: 12, fontWeight: 600 }}>
                {g.title} · {group.length}
              </div>
              <div className="list" role="list" aria-label={g.title}>
                {group.map((f) => (
                  <button key={f.id} role="listitem" className="list-item" aria-selected={f.id === selected} onClick={() => setSelected(f.id)}>
                    <span className={`badge ${FINDING_SEVERITY[f.severity].tone}`} style={{ minWidth: 62, justifyContent: "center" }}>
                      {FINDING_SEVERITY[f.severity].text}
                    </span>
                    <span style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 2 }}>
                      <span style={{ fontSize: 13 }}>{f.title}</span>
                      <span className="mono faint" style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {f.target}
                      </span>
                    </span>
                    <span className={`badge ${FINDING_STATE[f.state].tone}`}>{FINDING_STATE[f.state].text}</span>
                  </button>
                ))}
              </div>
            </div>
          );
        })}
      </section>
      {selected ? (
        <FindingPanel key={selected} findingId={selected} rev={rev} onChanged={() => setRev((r) => r + 1)} />
      ) : (
        <aside className="card">
          <Empty title="Select a finding">See its evidence, the gateway decision behind it, and how it was verified.</Empty>
        </aside>
      )}
    </div>
  );
}

type ActionKind = FindingAction["action"];

function actionsFor(f: Finding): { kind: ActionKind; label: string; needsNote: boolean; danger?: boolean }[] {
  const a: { kind: ActionKind; label: string; needsNote: boolean; danger?: boolean }[] = [];
  if (["suspected", "strong_evidence", "needs_review"].includes(f.state)) a.push({ kind: "verify", label: "Verify manually", needsNote: true });
  if (["suspected", "strong_evidence", "needs_review", "verified"].includes(f.state))
    a.push({ kind: "false_positive", label: "False positive", needsNote: true, danger: true });
  if (["verified", "informational"].includes(f.state)) a.push({ kind: "close", label: "Close", needsNote: false });
  if (["verified", "informational", "false_positive", "closed"].includes(f.state))
    a.push({ kind: "reopen", label: "Re-open", needsNote: false });
  return a;
}

function FindingPanel({ findingId, rev, onChanged }: { findingId: string; rev: number; onChanged: () => void }) {
  const [local, setLocal] = useState(0);
  const d = useAsync(() => ipc.findingDetail(findingId), [findingId, rev, local]);
  const [pending, setPending] = useState<ActionKind | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<IpcError | null>(null);

  if (d.status === "loading" && !d.data) return <aside className="card"><Loading /></aside>;
  if (d.status === "error") return <aside className="card"><ErrorState error={d.error} onRetry={d.reload} /></aside>;
  if (!d.data) return null;
  const { finding: f, evidence, history } = d.data;
  const actions = actionsFor(f);
  const chosen = actions.find((a) => a.kind === pending);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!chosen) return;
    setError(null);
    const n = note.trim();
    const action: FindingAction =
      chosen.kind === "verify"
        ? { action: "verify", note: n }
        : chosen.kind === "false_positive"
          ? { action: "false_positive", note: n }
          : chosen.kind === "close"
            ? { action: "close", note: n || null }
            : { action: "reopen", note: n || null };
    try {
      await ipc.findingAction(findingId, action);
      setPending(null);
      setNote("");
      setLocal((x) => x + 1);
      onChanged();
    } catch (err) {
      setError(toIpcError(err));
    }
  }

  return (
    <aside className="card stack" style={{ gap: 12 }} aria-label="Finding detail">
      <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
        <h2 style={{ marginRight: "auto" }}>{f.title}</h2>
        <span className={`badge ${FINDING_SEVERITY[f.severity].tone}`}>{FINDING_SEVERITY[f.severity].text}</span>
        <span className={`badge ${FINDING_STATE[f.state].tone}`} title={FINDING_STATE[f.state].help}>
          {FINDING_STATE[f.state].text}
        </span>
      </div>
      <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{f.target}</div>
      <p className="faint" style={{ fontSize: 12.5, margin: 0 }}>
        {FINDING_STATE[f.state].help} Confidence {Math.round(f.confidence * 100)}%.
      </p>
      <div className="stack" style={{ gap: 6, fontSize: 13 }}>
        <div><strong>Description.</strong> {f.description}</div>
        <div><strong>Impact.</strong> {f.impact}</div>
        <div><strong>Remediation.</strong> {f.remediation}</div>
        {f.limitations && <div className="banner banner-info" style={{ fontSize: 12.5 }}><strong>Limitations.</strong> {f.limitations}</div>}
      </div>

      {actions.length > 0 && (
        <div className="stack" style={{ gap: 8 }}>
          <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
            {actions.map((a) => (
              <button
                key={a.kind}
                className={`btn btn-sm ${a.danger ? "btn-danger" : ""}`}
                aria-pressed={pending === a.kind}
                onClick={() => {
                  setPending(pending === a.kind ? null : a.kind);
                  setError(null);
                }}
              >
                {a.label}
              </button>
            ))}
          </div>
          {chosen && (
            <form className="stack" style={{ gap: 8 }} onSubmit={submit}>
              <div className="field">
                <label htmlFor="finding-note">
                  {chosen.needsNote ? "What did you check? (required, appears in reports)" : "Note (optional)"}
                </label>
                <textarea id="finding-note" className="textarea" style={{ minHeight: 70 }} value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} />
              </div>
              <div className="row">
                <button type="submit" className="btn btn-primary btn-sm" disabled={chosen.needsNote && note.trim().length === 0}>
                  Confirm: {chosen.label}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setPending(null)}>
                  Cancel
                </button>
              </div>
              {error && <div className="banner banner-red">{error.fieldErrors[0]?.message ?? error.message}</div>}
            </form>
          )}
        </div>
      )}

      <div className="stack" style={{ gap: 6 }}>
        <h3 style={{ fontSize: 13, margin: 0 }}>Evidence</h3>
        {evidence.length === 0 ? (
          <p className="faint" style={{ fontSize: 12.5 }}>No stored evidence.</p>
        ) : (
          evidence.map((e) => (
            <div key={e.evidence.id} className="stack" style={{ gap: 4 }}>
              <div className="faint" style={{ fontSize: 11.5 }}>
                {e.evidence.summary} · gateway decision <span className="mono">{e.evidence.decision_id.slice(-8)}</span> · {formatRelative(e.evidence.collected_at)}
                {e.evidence.redactions > 0 && <> · {e.evidence.redactions} secret(s) removed</>}
              </div>
              <pre
                className="mono"
                aria-label="Evidence exchange"
                style={{ margin: 0, padding: 8, background: "var(--surface-2)", borderRadius: 6, whiteSpace: "pre-wrap", wordBreak: "break-all", fontSize: 11.5, maxHeight: 260, overflow: "auto" }}
              >
                {e.excerpt}
              </pre>
            </div>
          ))
        )}
      </div>

      <div className="stack" style={{ gap: 6 }}>
        <h3 style={{ fontSize: 13, margin: 0 }}>Verification history</h3>
        {history.length === 0 ? (
          <p className="faint" style={{ fontSize: 12.5 }}>No decisions yet.</p>
        ) : (
          <ol className="stack" style={{ gap: 6, margin: 0, paddingLeft: 18, fontSize: 12.5 }} aria-label="Verification history">
            {history.map((h) => (
              <li key={h.id}>
                {FINDING_STATE[h.from_state].text} → <strong>{FINDING_STATE[h.to_state].text}</strong>{" "}
                {h.method_kind === "deterministic" ? (
                  <>by rule <span className="mono">{h.method}</span></>
                ) : h.method_kind === "manual" ? (
                  "by you"
                ) : (
                  "(AI advisory)"
                )}{" "}
                <span className="faint">· {formatRelative(h.created_at)}</span>
                {h.note && <div className="faint">{h.note}</div>}
              </li>
            ))}
          </ol>
        )}
      </div>
    </aside>
  );
}
