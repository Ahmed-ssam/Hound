import { useEffect, useMemo, useState, type FormEvent } from "react";
import type { IngestReport } from "../bindings/IngestReport";
import type { PolicyConflict } from "../bindings/PolicyConflict";
import type { PolicyRule } from "../bindings/PolicyRule";
import type { PolicySource } from "../bindings/PolicySource";
import type { ReviewAction } from "../bindings/ReviewAction";
import type { RuleBody } from "../bindings/RuleBody";
import type { ScopeCheck } from "../bindings/ScopeCheck";
import type { SourceKind } from "../bindings/SourceKind";
import type { TestCategory } from "../bindings/TestCategory";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { CATEGORY_LABELS, KIND_LABELS, rawTarget, ruleText, sliceChars, targetText } from "../lib/policy";
import { useAsync } from "../lib/useAsync";

type Filter = "review" | "effective" | "rejected" | "all";

export function PolicyCenter({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  const projects = useAsync(() => ipc.projectList(false));
  useEffect(() => {
    if (!projectId && projects.data && projects.data.length > 0) onSelectProject(projects.data[0]!.id);
  }, [projectId, projects.data, onSelectProject]);

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Policy Center</h1>
          <p className="muted">Turn program policies into reviewed, enforceable rules. Every rule links to the passage it came from.</p>
        </div>
        {projects.data && projects.data.length > 0 && (
          <select
            className="select"
            style={{ width: 260 }}
            aria-label="Project"
            value={projectId ?? ""}
            onChange={(e) => onSelectProject(e.target.value)}
          >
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
          <Empty title="No projects yet">Create a project first; policies belong to a project.</Empty>
        </div>
      )}
      {projectId && <ProjectPolicy key={projectId} projectId={projectId} />}
    </div>
  );
}

function ProjectPolicy({ projectId }: { projectId: string }) {
  const [rev, setRev] = useState(0);
  const bump = () => setRev((r) => r + 1);
  const sources = useAsync(() => ipc.policySources(projectId), [rev]);
  const rules = useAsync(() => ipc.policyRules(projectId), [rev]);
  const conflicts = useAsync(() => ipc.policyConflicts(projectId), [rev]);
  const versions = useAsync(() => ipc.policyVersions(projectId), [rev]);
  const [report, setReport] = useState<(IngestReport & { title?: string }) | null>(null);
  const [evidenceFor, setEvidenceFor] = useState<PolicyRule | null>(null);

  const blocking = conflicts.data?.filter((c) => c.severity === "blocking" && !c.resolution).length ?? 0;
  const pending = rules.data?.filter((r) => r.review_state === "proposed").length ?? 0;

  return (
    <div className="stack" style={{ gap: 16 }}>
      {report && <IngestBanner report={report} onClose={() => setReport(null)} />}
      <div className="grid grid-main-side">
        <div className="stack" style={{ gap: 16 }}>
          <RulesCard
            projectId={projectId}
            state={rules}
            pending={pending}
            onChanged={bump}
            onEvidence={setEvidenceFor}
          />
          <ConflictsCard state={conflicts} rules={rules.data ?? []} onChanged={bump} />
        </div>
        <div className="stack" style={{ gap: 16 }}>
          <SourcesCard
            projectId={projectId}
            state={sources}
            onIngested={(r) => {
              setReport(r);
              bump();
            }}
          />
          <CompileCard projectId={projectId} versions={versions} blocking={blocking} pending={pending} onChanged={bump} />
        </div>
      </div>
      {evidenceFor && <EvidenceModal rule={evidenceFor} onClose={() => setEvidenceFor(null)} />}
    </div>
  );
}

// ── Ingest result ─────────────────────────────────────────────────────────

function IngestBanner({ report: r, onClose }: { report: IngestReport & { title?: string }; onClose: () => void }) {
  return (
    <div className={`banner ${r.new_snapshot ? "banner-info" : ""}`} role="status">
      <Icon name="file" />
      <div style={{ flex: 1, fontSize: 13 }}>
        {r.title ? (
          <strong>{r.title}</strong>
        ) : r.new_snapshot ? (
          <strong>
            Document ingested: {r.rules_added} new rule{r.rules_added === 1 ? "" : "s"} ({r.rules_auto_accepted} restrictive rule
            {r.rules_auto_accepted === 1 ? "" : "s"} applied automatically), {r.rules_unchanged} already known.
          </strong>
        ) : (
          <strong>No new snapshot — the document has not changed.</strong>
        )}
        {r.warnings.map((w) => (
          <div key={w} className="muted">
            {w}
          </div>
        ))}
      </div>
      <button className="btn btn-ghost" onClick={onClose} aria-label="Dismiss">
        <Icon name="x" size={15} />
      </button>
    </div>
  );
}

// ── Sources ───────────────────────────────────────────────────────────────

function SourcesCard({
  projectId,
  state,
  onIngested,
}: {
  projectId: string;
  state: ReturnType<typeof useAsync<PolicySource[]>>;
  onIngested: (r: IngestReport & { title?: string }) => void;
}) {
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const ai = useAsync(() => ipc.aiSettingsGet());
  const aiOn = ai.data && ai.data.settings.mode !== "disabled";

  async function analyze(snapshotId: string) {
    setBusy(snapshotId);
    setError(null);
    try {
      const r = await ipc.aiPolicyExtract(snapshotId);
      onIngested({
        title: `AI analysis: ${r.rules_added} new rule(s) for review, ${r.rules_unchanged} matched rules you already have.`,
        source_id: "",
        snapshot_id: snapshotId,
        new_snapshot: true,
        rules_added: r.rules_added,
        rules_auto_accepted: 0,
        rules_unchanged: r.rules_unchanged,
        conflicts: 0,
        warnings: [
          `AI (${r.provider}/${r.model}${r.cached ? ", cached answer" : ""}) proposed ${r.proposed} rule(s); ${r.discarded} discarded because they were not grounded in the document. All AI rules need your review.`,
          ...(r.redactions > 0 ? [`${r.redactions} secret(s) or e-mail address(es) were redacted before sending.`] : []),
          ...r.warnings,
        ],
      });
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(null);
    }
  }

  async function refresh(id: string) {
    setBusy(id);
    setError(null);
    try {
      onIngested(await ipc.policySourceRefresh(id));
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="card">
      <div className="card-header">
        <h2>Sources</h2>
        <button className="btn" onClick={() => setAdding(true)}>
          <Icon name="plus" size={15} /> Add source
        </button>
      </div>
      {error && (
        <div className="banner banner-red" role="alert" style={{ marginBottom: 12 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}
      {state.status === "loading" && !state.data && <Loading />}
      {state.status === "error" && <ErrorState error={state.error} onRetry={state.reload} />}
      {state.data && state.data.length === 0 && (
        <p className="faint" style={{ fontSize: 13 }}>
          No sources yet. Add the program's scope page, rules of engagement or any document you were given.
        </p>
      )}
      <div className="list">
        {state.data?.map((s) => (
          <div key={s.id} className="list-item" style={{ alignItems: "flex-start" }}>
            <Icon name={s.kind === "url" ? "graph" : "file"} />
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ overflowWrap: "anywhere" }}>{s.label ?? s.latest?.title ?? s.location ?? "Pasted text"}</div>
              <div className="faint mono" style={{ fontSize: 11.5, overflowWrap: "anywhere" }}>
                {s.kind === "url" ? (s.latest?.final_url ?? s.location) : s.kind === "file" ? s.location : "pasted"} ·{" "}
                {s.snapshot_count} snapshot{s.snapshot_count === 1 ? "" : "s"}
                {s.latest && ` · ${formatRelative(s.latest.fetched_at)}`}
              </div>
            </div>
            {s.latest && (
              <button
                className="btn btn-ghost"
                onClick={() => analyze(s.latest!.id)}
                disabled={busy !== null || !aiOn}
                title={aiOn ? "Analyze with AI (proposals need your review)" : "AI is disabled — enable it in AI Settings"}
                aria-label="Analyze with AI"
              >
                {busy === s.latest.id ? <span className="spinner" style={{ width: 15, height: 15 }} /> : <Icon name="cpu" size={15} />}
              </button>
            )}
            {s.kind === "url" && (
              <button className="btn btn-ghost" onClick={() => refresh(s.id)} disabled={busy !== null} title="Fetch again">
                <Icon name="refresh" size={15} />
              </button>
            )}
          </div>
        ))}
      </div>
      {adding && (
        <AddSourceModal
          projectId={projectId}
          onClose={() => setAdding(false)}
          onDone={(r) => {
            setAdding(false);
            onIngested(r);
          }}
        />
      )}
    </section>
  );
}

const MAX_FILE = 10 * 1024 * 1024;

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function AddSourceModal({ projectId, onClose, onDone }: { projectId: string; onClose: () => void; onDone: (r: IngestReport) => void }) {
  const [kind, setKind] = useState<SourceKind>("url");
  const [url, setUrl] = useState("");
  const [label, setLabel] = useState("");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<IpcError | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      let content_base64: string | null = null;
      if (kind === "file") {
        if (!file) throw toIpcError({ kind: "validation", detail: [{ field: "location", message: "Choose a file." }] });
        if (file.size > MAX_FILE) throw toIpcError({ kind: "validation", detail: [{ field: "location", message: "Files are limited to 10 MB." }] });
        content_base64 = toBase64(await file.arrayBuffer());
      }
      const r = await ipc.policySourceAdd({
        project_id: projectId,
        kind,
        location: kind === "url" ? url : kind === "file" ? (file?.name ?? null) : null,
        label: label || null,
        text: kind === "paste" ? text : null,
        content_base64,
      });
      onDone(r);
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  const fieldError = error?.fieldErrors[0]?.message;
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <form className="modal" onSubmit={submit} aria-labelledby="add-source-title" noValidate>
        <div className="modal-header">
          <h2 id="add-source-title">Add policy source</h2>
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close" disabled={busy}>
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack" style={{ gap: 16 }}>
          <div className="tabs" role="group" aria-label="Source type">
            {(["url", "file", "paste"] as const).map((k) => (
              <button type="button" key={k} aria-pressed={kind === k} onClick={() => setKind(k)}>
                {k === "url" ? "Web page" : k === "file" ? "File" : "Paste text"}
              </button>
            ))}
          </div>
          {kind === "url" && (
            <div className="field">
              <label htmlFor="src-url">Policy page URL</label>
              <input id="src-url" className="input mono" placeholder="https://" value={url} onChange={(e) => setUrl(e.target.value)} autoFocus />
              <span className="hint">
                HOUND downloads this one page (no cookies, 10 MB limit, up to 5 redirects). It does not crawl or contact any target.
              </span>
            </div>
          )}
          {kind === "file" && (
            <div className="field">
              <label htmlFor="src-file">Document</label>
              <input id="src-file" type="file" accept=".html,.htm,.md,.markdown,.txt,.pdf" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              <span className="hint">HTML, Markdown, text or PDF, up to 10 MB.</span>
            </div>
          )}
          {kind === "paste" && (
            <div className="field">
              <label htmlFor="src-text">Policy text</label>
              <textarea id="src-text" className="textarea mono" style={{ minHeight: 200 }} value={text} onChange={(e) => setText(e.target.value)} autoFocus />
            </div>
          )}
          <div className="field">
            <label htmlFor="src-label">
              Label <span className="faint">(optional)</span>
            </label>
            <input id="src-label" className="input" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Scope page" />
          </div>
          {error && (
            <div className="banner banner-red" role="alert">
              {fieldError ?? error.message}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? (kind === "url" ? "Fetching…" : "Reading…") : "Add and extract rules"}
          </button>
        </div>
      </form>
    </div>
  );
}

// ── Rules ─────────────────────────────────────────────────────────────────

const STATE_BADGE: Record<PolicyRule["review_state"], { text: string; tone: string }> = {
  proposed: { text: "Needs review", tone: "badge-amber" },
  accepted: { text: "Accepted", tone: "badge-cyan" },
  edited: { text: "Edited", tone: "badge-cyan" },
  rejected: { text: "Rejected", tone: "" },
};

function RulesCard({
  projectId,
  state,
  pending,
  onChanged,
  onEvidence,
}: {
  projectId: string;
  state: ReturnType<typeof useAsync<PolicyRule[]>>;
  pending: number;
  onChanged: () => void;
  onEvidence: (r: PolicyRule) => void;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const [busy, setBusy] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [editText, setEditText] = useState("");
  const [error, setError] = useState<IpcError | null>(null);
  const [adding, setAdding] = useState(false);

  const shown = useMemo(() => {
    const all = state.data ?? [];
    const f = all.filter((r) =>
      filter === "review" ? r.review_state === "proposed" : filter === "effective" ? r.review_state === "accepted" || r.review_state === "edited" : filter === "rejected" ? r.review_state === "rejected" : true,
    );
    const order: RuleBody["kind"][] = ["scope_include", "scope_exclude", "prohibit_category", "rate_limit", "required_header", "note"];
    return [...f].sort((a, b) => order.indexOf(a.body.kind) - order.indexOf(b.body.kind));
  }, [state.data, filter]);

  async function act(rule: PolicyRule, action: ReviewAction) {
    setBusy(rule.id);
    setError(null);
    try {
      await ipc.policyRuleReview(rule.id, action);
      setEditing(null);
      onChanged();
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(null);
    }
  }

  function startEdit(r: PolicyRule) {
    setEditing(r.id);
    setEditText(r.body.kind === "scope_include" || r.body.kind === "scope_exclude" ? targetText(r.body.target) : r.body.kind === "rate_limit" ? String(r.body.requests_per_second) : "");
  }

  function editedBody(r: PolicyRule): RuleBody | null {
    if (r.body.kind === "scope_include") return { kind: "scope_include", target: rawTarget(editText) };
    if (r.body.kind === "scope_exclude") return { kind: "scope_exclude", target: rawTarget(editText) };
    if (r.body.kind === "rate_limit") return { kind: "rate_limit", requests_per_second: Number(editText) };
    return null;
  }

  return (
    <section className="card">
      <div className="card-header">
        <div className="row">
          <h2>Rules</h2>
          {pending > 0 && <span className="badge badge-amber">{pending} need review</span>}
        </div>
        <div className="row">
          <div className="tabs" role="group" aria-label="Rule filter">
            {(
              [
                ["all", "All"],
                ["review", "Needs review"],
                ["effective", "Effective"],
                ["rejected", "Rejected"],
              ] as const
            ).map(([k, l]) => (
              <button key={k} aria-pressed={filter === k} onClick={() => setFilter(k)}>
                {l}
              </button>
            ))}
          </div>
          <button className="btn" onClick={() => setAdding(true)}>
            <Icon name="plus" size={15} /> Add rule
          </button>
        </div>
      </div>
      <p className="faint" style={{ fontSize: 12.5, marginBottom: 12 }}>
        In-scope rules always need your review. Restrictive rules found by the deterministic extractor (exclusions, prohibitions, rate limits) apply
        automatically; you can still reject them.
      </p>
      {error && (
        <div className="banner banner-red" role="alert" style={{ marginBottom: 12 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}
      {state.status === "loading" && !state.data && <Loading />}
      {state.status === "error" && <ErrorState error={state.error} onRetry={state.reload} />}
      {state.data && shown.length === 0 && (
        <Empty title={state.data.length === 0 ? "No rules yet" : "No rules match this filter"}>
          {state.data.length === 0 && "Add a policy source to extract rules, or add a rule manually."}
        </Empty>
      )}
      <div className="list" role="list">
        {shown.map((r) => {
          const badge = STATE_BADGE[r.review_state];
          const editable = r.body.kind === "scope_include" || r.body.kind === "scope_exclude" || r.body.kind === "rate_limit";
          return (
            <div key={r.id} role="listitem" className="list-item" style={{ alignItems: "flex-start", opacity: r.review_state === "rejected" ? 0.55 : 1 }}>
              <span className={`badge badge-plain ${r.body.kind === "scope_include" ? "badge-violet" : r.body.kind === "scope_exclude" ? "badge-red" : ""}`} style={{ minWidth: 104, justifyContent: "center" }}>
                {KIND_LABELS[r.body.kind]}
              </span>
              <div style={{ minWidth: 0, flex: 1 }}>
                {editing === r.id ? (
                  <form
                    className="row"
                    onSubmit={(e) => {
                      e.preventDefault();
                      const b = editedBody(r);
                      if (b) void act(r, { action: "edit", body: b });
                    }}
                  >
                    <input className="input mono" aria-label="Edited value" value={editText} onChange={(e) => setEditText(e.target.value)} autoFocus />
                    <button className="btn btn-primary" type="submit" disabled={busy === r.id}>
                      Save
                    </button>
                    <button className="btn" type="button" onClick={() => setEditing(null)}>
                      Cancel
                    </button>
                  </form>
                ) : (
                  <div className={r.body.kind.startsWith("scope") || r.body.kind === "required_header" ? "mono selectable" : "selectable"} style={{ overflowWrap: "anywhere" }}>
                    {ruleText(r.body)}
                  </div>
                )}
                <div className="faint" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {r.extractor === "user" ? "added by you" : `${r.extractor} · confidence ${Math.round(r.confidence * 100)}%`}
                  {r.evidence.length > 0 && (
                    <>
                      {" · "}
                      <button className="btn-link" onClick={() => onEvidence(r)}>
                        source passage{r.evidence.length > 1 ? `s (${r.evidence.length})` : ""}
                      </button>
                    </>
                  )}
                </div>
              </div>
              <span className={`badge ${badge.tone}`}>{badge.text}</span>
              <div className="row" style={{ gap: 4 }}>
                {r.review_state === "proposed" && (
                  <button className="btn" onClick={() => act(r, { action: "accept" })} disabled={busy === r.id}>
                    Accept
                  </button>
                )}
                {r.review_state !== "rejected" && (
                  <button className="btn btn-ghost" onClick={() => act(r, { action: "reject" })} disabled={busy === r.id}>
                    Reject
                  </button>
                )}
                {r.review_state !== "proposed" && r.extractor !== "user" && (
                  <button className="btn btn-ghost" onClick={() => act(r, { action: "reset" })} disabled={busy === r.id} title="Back to needs review">
                    Undo
                  </button>
                )}
                {editable && editing !== r.id && (
                  <button className="btn btn-ghost" onClick={() => startEdit(r)} aria-label="Edit rule" title="Edit">
                    <Icon name="edit" size={15} />
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {adding && (
        <AddRuleModal
          projectId={projectId}
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            onChanged();
          }}
        />
      )}
    </section>
  );
}

function AddRuleModal({ projectId, onClose, onDone }: { projectId: string; onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<RuleBody["kind"]>("scope_include");
  const [value, setValue] = useState("");
  const [value2, setValue2] = useState("");
  const [category, setCategory] = useState<TestCategory>("denial_of_service");
  const [error, setError] = useState<IpcError | null>(null);
  const [busy, setBusy] = useState(false);

  function body(): RuleBody {
    switch (kind) {
      case "scope_include":
        return { kind, target: rawTarget(value) };
      case "scope_exclude":
        return { kind, target: rawTarget(value) };
      case "prohibit_category":
        return { kind, category };
      case "rate_limit":
        return { kind, requests_per_second: Number(value) };
      case "required_header":
        return { kind, name: value.trim(), value: value2.trim() };
      case "note":
        return { kind, text: value };
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await ipc.policyRuleAdd(projectId, body());
      onDone();
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <form className="modal" onSubmit={submit} aria-labelledby="add-rule-title" noValidate>
        <div className="modal-header">
          <h2 id="add-rule-title">Add rule</h2>
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close" disabled={busy}>
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack" style={{ gap: 16 }}>
          <div className="field">
            <label htmlFor="rule-kind">Rule type</label>
            <select id="rule-kind" className="select" value={kind} onChange={(e) => { setKind(e.target.value as RuleBody["kind"]); setValue(""); setValue2(""); }}>
              {Object.entries(KIND_LABELS).map(([k, l]) => (
                <option key={k} value={k}>
                  {l}
                </option>
              ))}
            </select>
          </div>
          {(kind === "scope_include" || kind === "scope_exclude") && (
            <div className="field">
              <label htmlFor="rule-target">Target</label>
              <input id="rule-target" className="input mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="app.example.com, *.example.com or https://example.com/api/" autoFocus />
              <span className="hint">Wildcards (*.example.com) cover subdomains only, not example.com itself.</span>
            </div>
          )}
          {kind === "prohibit_category" && (
            <div className="field">
              <label htmlFor="rule-cat">Category</label>
              <select id="rule-cat" className="select" value={category} onChange={(e) => setCategory(e.target.value as TestCategory)}>
                {Object.entries(CATEGORY_LABELS).map(([k, l]) => (
                  <option key={k} value={k}>
                    {l}
                  </option>
                ))}
              </select>
            </div>
          )}
          {kind === "rate_limit" && (
            <div className="field">
              <label htmlFor="rule-rps">Requests per second</label>
              <input id="rule-rps" className="input" type="number" step={0.1} min={0.01} value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
          )}
          {kind === "required_header" && (
            <div className="grid grid-2">
              <div className="field">
                <label htmlFor="rule-hname">Header name</label>
                <input id="rule-hname" className="input mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="X-Bug-Bounty" />
              </div>
              <div className="field">
                <label htmlFor="rule-hval">Value</label>
                <input id="rule-hval" className="input mono" value={value2} onChange={(e) => setValue2(e.target.value)} />
              </div>
            </div>
          )}
          {kind === "note" && (
            <div className="field">
              <label htmlFor="rule-note">Note</label>
              <textarea id="rule-note" className="textarea" value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
          )}
          {error && (
            <div className="banner banner-red" role="alert">
              {error.fieldErrors[0]?.message ?? error.message}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            Add rule
          </button>
        </div>
      </form>
    </div>
  );
}

// ── Evidence ──────────────────────────────────────────────────────────────

function EvidenceModal({ rule, onClose }: { rule: PolicyRule; onClose: () => void }) {
  const [i, setI] = useState(0);
  const ev = rule.evidence[i];
  const snap = useAsync(() => (ev ? ipc.policySnapshotText(ev.snapshot_id) : Promise.resolve(null)), [ev?.snapshot_id]);

  let context: [string, string, string] | null = null;
  if (ev && snap.data) {
    const [before, hit, after] = sliceChars(snap.data.text, ev.span_start, ev.span_end);
    context = [before.slice(-400), hit, after.slice(0, 400)];
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-labelledby="evidence-title" style={{ width: "min(820px, 100%)" }}>
        <div className="modal-header">
          <h2 id="evidence-title">Source passage</h2>
          <span className="faint mono" style={{ fontSize: 12 }}>
            {KIND_LABELS[rule.body.kind]} · {ruleText(rule.body)}
          </span>
          <span className="spacer" />
          <button className="btn btn-ghost" onClick={onClose} aria-label="Close">
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack">
          {rule.evidence.length > 1 && (
            <div className="tabs" role="group" aria-label="Passages">
              {rule.evidence.map((_, k) => (
                <button key={k} aria-pressed={k === i} onClick={() => setI(k)}>
                  Passage {k + 1}
                </button>
              ))}
            </div>
          )}
          {snap.status === "loading" && <Loading />}
          {snap.status === "error" && <ErrorState error={snap.error} onRetry={snap.reload} />}
          {snap.data && context && (
            <>
              <div className="faint" style={{ fontSize: 12 }}>
                {snap.data.title ?? "Untitled document"} · characters {ev!.span_start}–{ev!.span_end}
              </div>
              <pre className="evidence mono selectable">
                <span className="faint">{context[0]}</span>
                <mark>{context[1]}</mark>
                <span className="faint">{context[2]}</span>
              </pre>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Conflicts ─────────────────────────────────────────────────────────────

function ConflictsCard({ state, rules, onChanged }: { state: ReturnType<typeof useAsync<PolicyConflict[]>>; rules: PolicyRule[]; onChanged: () => void }) {
  const [noteFor, setNoteFor] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<IpcError | null>(null);
  if (!state.data || state.data.length === 0) {
    return state.status === "error" ? <ErrorState error={state.error} onRetry={state.reload} /> : null;
  }

  async function ack(id: string) {
    setError(null);
    try {
      await ipc.policyConflictAcknowledge(id, note);
      setNoteFor(null);
      setNote("");
      onChanged();
    } catch (e) {
      setError(toIpcError(e));
    }
  }

  const ruleLabel = (id: string) => {
    const r = rules.find((x) => x.id === id);
    return r ? `${KIND_LABELS[r.body.kind]}: ${ruleText(r.body)}` : id;
  };

  return (
    <section className="card">
      <div className="card-header">
        <h2>Conflicts</h2>
      </div>
      {error && (
        <div className="banner banner-red" role="alert" style={{ marginBottom: 12 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}
      <div className="list">
        {state.data.map((c) => (
          <div key={c.id} className="list-item" style={{ alignItems: "flex-start" }}>
            <span className={`badge ${c.severity === "blocking" ? "badge-red" : c.severity === "warning" ? "badge-amber" : ""}`}>
              {c.severity === "blocking" ? "Blocking" : c.severity === "warning" ? "Warning" : "Info"}
            </span>
            <div style={{ flex: 1, minWidth: 0, fontSize: 13 }}>
              <div>{c.description}</div>
              <div className="faint mono" style={{ fontSize: 11.5 }}>
                {c.rule_ids.map(ruleLabel).join(" · ")}
              </div>
              {c.resolution && <div className="muted" style={{ fontSize: 12 }}>Acknowledged: {c.resolution}</div>}
              {noteFor === c.id && (
                <form className="row" style={{ marginTop: 8 }} onSubmit={(e) => { e.preventDefault(); void ack(c.id); }}>
                  <input className="input" aria-label="Acknowledgement note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why this is acceptable" autoFocus />
                  <button className="btn btn-primary" type="submit">
                    Save
                  </button>
                </form>
              )}
            </div>
            {c.severity !== "blocking" && !c.resolution && noteFor !== c.id && (
              <button className="btn btn-ghost" onClick={() => setNoteFor(c.id)}>
                Acknowledge
              </button>
            )}
          </div>
        ))}
      </div>
      {state.data.some((c) => c.severity === "blocking") && (
        <p className="faint" style={{ fontSize: 12.5, marginTop: 8 }}>
          Blocking conflicts are resolved by accepting, editing or rejecting the rules involved.
        </p>
      )}
    </section>
  );
}

// ── Compile & check ───────────────────────────────────────────────────────

function CompileCard({
  projectId,
  versions,
  blocking,
  pending,
  onChanged,
}: {
  projectId: string;
  versions: ReturnType<typeof useAsync<import("../bindings/PolicyVersionInfo").PolicyVersionInfo[]>>;
  blocking: number;
  pending: number;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [checkInput, setCheckInput] = useState("");
  const [checkResult, setCheckResult] = useState<ScopeCheck | null>(null);
  const active = versions.data?.find((v) => v.is_active);

  async function compile() {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      const r = await ipc.policyCompile(projectId);
      const d = r.diff;
      const parts = [
        d.include_added.length && `+${d.include_added.length} in scope`,
        d.include_removed.length && `−${d.include_removed.length} in scope`,
        d.exclude_added.length && `+${d.exclude_added.length} excluded`,
        d.exclude_removed.length && `−${d.exclude_removed.length} excluded`,
        d.rate_changed && "rate limit changed",
        d.prohibited_changed && "prohibitions changed",
      ].filter(Boolean);
      setMsg(`Version ${r.version.version.slice(0, 12)} is active. ${parts.length ? parts.join(", ") + "." : "No changes from the previous version."}`);
      onChanged();
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(false);
    }
  }

  async function check(e: FormEvent) {
    e.preventDefault();
    setCheckResult(null);
    try {
      setCheckResult(await ipc.policyScopeCheck(projectId, checkInput));
    } catch (err) {
      setCheckResult({ result: "invalid", reason: toIpcError(err).message });
    }
  }

  return (
    <section className="card stack" style={{ gap: 14 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Compiled policy</h2>
        {active ? <span className="badge badge-cyan">Active</span> : <span className="badge">None</span>}
      </div>
      {active ? (
        <dl className="kv">
          <dt>Version</dt>
          <dd className="mono selectable">{active.version.slice(0, 16)}</dd>
          <dt>In scope</dt>
          <dd>{active.policy.include.length} target(s)</dd>
          <dt>Excluded</dt>
          <dd>{active.policy.exclude.length} target(s)</dd>
          <dt>Prohibited</dt>
          <dd>{active.policy.prohibited.length} categor{active.policy.prohibited.length === 1 ? "y" : "ies"}</dd>
          <dt>Rate limit</dt>
          <dd>{active.policy.max_rps != null ? `${active.policy.max_rps} req/s` : "not stated"}</dd>
          <dt>Activated</dt>
          <dd>{active.activated_at ? formatRelative(active.activated_at) : "—"}</dd>
        </dl>
      ) : (
        <p className="faint" style={{ fontSize: 13 }}>
          No policy is active. Compiling turns your accepted rules into the single, versioned policy the enforcement gateway will use (Phase 3).
        </p>
      )}
      {blocking > 0 && <div className="banner banner-red">{blocking} blocking conflict(s) must be resolved before compiling.</div>}
      {pending > 0 && blocking === 0 && (
        <p className="faint" style={{ fontSize: 12.5 }}>
          {pending} rule(s) still need review and will not be included.
        </p>
      )}
      <button className="btn btn-primary" onClick={compile} disabled={busy || blocking > 0}>
        {busy ? "Compiling…" : "Compile & activate"}
      </button>
      {msg && <div className="banner banner-info" role="status" style={{ fontSize: 13 }}>{msg}</div>}
      {error && (
        <div className="banner banner-red" role="alert" style={{ fontSize: 13 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}

      <form className="stack" style={{ gap: 8, borderTop: "1px solid var(--border)", paddingTop: 14 }} onSubmit={check}>
        <label htmlFor="scope-check" style={{ fontSize: 13, fontWeight: 500 }}>
          Check a URL or host against the active policy
        </label>
        <div className="row">
          <input id="scope-check" className="input mono" value={checkInput} onChange={(e) => setCheckInput(e.target.value)} placeholder="https://app.example.com/login" disabled={!active} />
          <button className="btn" type="submit" disabled={!active || !checkInput.trim()}>
            Check
          </button>
        </div>
        <span className="hint" style={{ fontSize: 12, color: "var(--text-faint)" }}>
          A dry run: nothing is sent over the network.
        </span>
        {checkResult && <ScopeCheckResult r={checkResult} />}
      </form>
      {versions.data && versions.data.length > 1 && (
        <details>
          <summary className="muted" style={{ cursor: "pointer", fontSize: 13 }}>
            Version history ({versions.data.length})
          </summary>
          <div className="list" style={{ marginTop: 8 }}>
            {versions.data.map((v) => (
              <div key={v.version} className="list-item mono" style={{ fontSize: 12 }}>
                {v.version.slice(0, 16)}
                <span className="spacer" />
                <span className="faint">{formatRelative(v.created_at)}</span>
                {v.is_active && <span className="badge badge-cyan">active</span>}
              </div>
            ))}
          </div>
        </details>
      )}
    </section>
  );
}

function ScopeCheckResult({ r }: { r: ScopeCheck }) {
  switch (r.result) {
    case "in_scope":
      return <div className="banner banner-info" role="status"><span className="badge badge-cyan">In scope</span> matched <span className="mono">{targetText(r.matched)}</span></div>;
    case "excluded":
      return <div className="banner banner-red" role="status"><span className="badge badge-red">Excluded</span> by <span className="mono">{targetText(r.matched)}</span></div>;
    case "not_listed":
      return <div className="banner" role="status"><span className="badge badge-amber">Not listed</span> Not in the policy — treated as out of scope.</div>;
    case "invalid":
      return <div className="banner banner-red" role="status">{r.reason}</div>;
  }
}
