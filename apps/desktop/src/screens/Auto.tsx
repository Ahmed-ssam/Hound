// Auto mode: one guided run. Paste the program's rules (or a URL), confirm the
// scope and your authorization once, and HOUND compiles the policy, discovers,
// hunts, verifies findings and (optionally) drafts submissions with AI — each
// step still going through the same gateway and the same checks. This screen
// only drives the existing, tested commands; it adds no new way to send traffic.
import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import type { PolicyRule } from "../bindings/PolicyRule";
import type { RiskTier } from "../bindings/RiskTier";
import { Icon } from "../components/Icon";
import { ErrorState } from "../components/States";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";

type Phase = "input" | "preparing" | "confirm" | "running" | "done";

interface Prepared {
  projectId: string;
  rules: PolicyRule[];
  warnings: string[];
  aiUsed: boolean;
}

interface StepState {
  key: string;
  label: string;
  status: "pending" | "active" | "done" | "skip" | "fail";
  detail?: string;
}

function targetLabel(r: PolicyRule): string {
  const b = r.body;
  if (b.kind === "scope_include" || b.kind === "scope_exclude") {
    const t = b.target;
    const host = (t.wildcard ? "*." : "") + t.host + (t.port ? `:${t.port}` : "");
    return host + (t.path_prefix ?? "");
  }
  return "";
}

/** Resolve once an event matching the predicate arrives; always unlistens. */
function waitFor<T>(name: string, match: (p: T) => boolean, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    let un: (() => void) | undefined;
    const timer = setTimeout(() => {
      un?.();
      reject(new Error("timed out waiting for the run to progress"));
    }, timeoutMs);
    listen<T>(name, (ev) => {
      if (!match(ev.payload)) return;
      clearTimeout(timer);
      un?.();
      resolve(ev.payload);
    })
      .then((u) => (un = u))
      .catch((e) => {
        clearTimeout(timer);
        reject(e);
      });
  });
}

export function Auto({ onGoFindings, onGoReports }: { onGoFindings: () => void; onGoReports: () => void }) {
  const ai = useMemo(() => ipc.aiSettingsGet().catch(() => null), []);
  const [aiReady, setAiReady] = useState(false);
  const [aiLabel, setAiLabel] = useState("");
  useEffect(() => {
    ai.then((v) => {
      if (!v) return;
      const prov = v.providers.find((p) => p.config.enabled && p.config.model);
      setAiReady(v.settings.mode !== "disabled" && !!prov);
      setAiLabel(prov ? `${prov.config.label} · ${prov.config.model}` : "");
    });
  }, [ai]);

  const [phase, setPhase] = useState<Phase>("input");
  const [name, setName] = useState("");
  const [sourceKind, setSourceKind] = useState<"paste" | "url">("paste");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [useAiExtract, setUseAiExtract] = useState(false);
  const [useAiReport, setUseAiReport] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [prepared, setPrepared] = useState<Prepared | null>(null);
  const [maxTier, setMaxTier] = useState<RiskTier>("discovery");
  const [rate, setRate] = useState(1);
  const [authorized, setAuthorized] = useState(false);
  const [endDate, setEndDate] = useState(() => {
    const d = new Date();
    d.setMonth(d.getMonth() + 1);
    return d.toISOString().slice(0, 10);
  });

  const [steps, setSteps] = useState<StepState[]>([]);
  const [summary, setSummary] = useState<string | null>(null);
  const cancelled = useRef(false);

  async function prepare() {
    setError(null);
    setFormError(null);
    if (!name.trim()) {
      setFormError("Give the project a name.");
      return;
    }
    setPhase("preparing");
    try {
      const project = await ipc.projectCreate({ name: name.trim(), program_name: name.trim(), program_url: sourceKind === "url" ? url.trim() || null : null, platform: "Bugcrowd", notes: null, authorization: null });
      const ingest =
        sourceKind === "paste"
          ? await ipc.policySourceAdd({ project_id: project.id, kind: "paste", text, location: null, label: "Rules of engagement", content_base64: null })
          : await ipc.policySourceAdd({ project_id: project.id, kind: "url", text: null, location: url.trim(), label: "Rules of engagement", content_base64: null });
      let aiUsed = false;
      if (useAiExtract && aiReady) {
        try {
          await ipc.aiPolicyExtract(ingest.snapshot_id);
          aiUsed = true;
        } catch {
          /* fall back to deterministic rules */
        }
      }
      const rules = await ipc.policyRules(project.id);
      setPrepared({ projectId: project.id, rules, warnings: ingest.warnings, aiUsed });
      setPhase("confirm");
    } catch (e) {
      setError(toIpcError(e));
      setPhase("input");
    }
  }

  const includes = prepared?.rules.filter((r) => r.body.kind === "scope_include") ?? [];
  const excludes = prepared?.rules.filter((r) => r.body.kind === "scope_exclude") ?? [];
  const prohibited = prepared?.rules.filter((r) => r.body.kind === "prohibit_category") ?? [];
  const rateRule = prepared?.rules.find((r) => r.body.kind === "rate_limit");

  const setStep = (key: string, status: StepState["status"], detail?: string) =>
    setSteps((prev) => prev.map((s) => (s.key === key ? { ...s, status, detail: detail ?? s.detail } : s)));

  async function run() {
    if (!prepared) return;
    const pid = prepared.projectId;
    cancelled.current = false;
    const plan: StepState[] = [
      { key: "policy", label: "Compile and activate the policy", status: "pending" },
      { key: "auth", label: "Record your authorization", status: "pending" },
      { key: "discover", label: "Discover the in-scope surface", status: "pending" },
      { key: "hunt", label: "Plan and run the investigation", status: "pending" },
      { key: "verify", label: "Turn observations into findings", status: "pending" },
      { key: "draft", label: "Draft submissions with AI", status: useAiReport && aiReady ? "pending" : "skip" },
      { key: "report", label: "Export the report", status: "pending" },
    ];
    setSteps(plan);
    setSummary(null);
    setPhase("running");
    try {
      // 1. Accept the proposed in-scope targets (your one confirmation), then compile.
      setStep("policy", "active");
      for (const r of includes.filter((r) => r.review_state === "proposed")) {
        await ipc.policyRuleReview(r.id, { action: "accept" });
      }
      await ipc.policyCompile(pid);
      if (rate > 0) await ipc.settingsUpdate({ default_rps: rate, max_workers: null, theme: null, reduce_motion: null, log_level: null });
      setStep("policy", "done", `${includes.length} target(s) in scope`);

      // 2. Authorization.
      setStep("auth", "active");
      const grant = await ipc.grantCreate(pid, { basis: "bug_bounty_program", attestation: `I am authorized to test the ${name.trim()} program and will test only its listed targets under its rules.`, valid_until: endDate });
      await ipc.grantActivate(grant.id, true);
      await ipc.projectLimitsSet(pid, { max_tier: maxTier, daily_request_budget: null, header_values: [] });
      setStep("auth", "done");

      // 3. Discovery (waits for the background run to finish).
      setStep("discover", "active");
      const discDone = waitFor<{ project_id: string; done: boolean; stats?: { fetched: number }; error?: string | null }>("discovery://progress", (p) => p.project_id === pid && p.done, 20 * 60_000);
      await ipc.discoveryStart({ project_id: pid, seeds: [], max_pages: 40, max_depth: 2, seed_policy_targets: true });
      const disc = await discDone;
      if (disc.error) throw new Error(disc.error);
      setStep("discover", "done", `${disc.stats?.fetched ?? 0} page(s) fetched`);
      if (cancelled.current) return;

      // 4. Plan and hunt.
      setStep("hunt", "active");
      const report = await ipc.huntPlan(pid);
      if (report.eligible === 0) {
        setStep("hunt", "done", "nothing eligible to run (common for JavaScript apps)");
      } else {
        const huntDone = waitFor<{ project_id: string; event: { type: string; stats?: { succeeded: number } } }>("hunt://event", (p) => p.project_id === pid && p.event.type === "finished", 30 * 60_000);
        await ipc.huntStart({ project_id: pid, max_tasks: 40, concurrency: 2, time_limit_secs: 900, pages_per_task: 5 });
        const fin = await huntDone;
        setStep("hunt", "done", `${fin.event.stats?.succeeded ?? 0} task(s) completed`);
      }
      if (cancelled.current) return;

      // 5. Findings (the hunt already syncs on finish; make sure chains are built).
      setStep("verify", "active");
      const sync = await ipc.findingsSync(pid);
      const findings = await ipc.findingsList(pid);
      const notable = findings.filter((f) => (f.state === "verified" || f.state === "strong_evidence") && f.severity !== "none").length;
      setStep("verify", "done", `${findings.length} finding(s), ${notable} worth a look`);
      void sync;

      // 6. AI drafts (optional).
      if (useAiReport && aiReady) {
        setStep("draft", "active");
        try {
          const d = await ipc.findingsDraftAi(pid);
          setStep("draft", "done", `${d.drafted} drafted${d.skipped.length ? `, ${d.skipped.length} skipped` : ""}`);
        } catch (e) {
          setStep("draft", "fail", toIpcError(e).message);
        }
      }

      // 7. Report.
      setStep("report", "active");
      const exported = await ipc.reportExport(pid, { format: "html", include_informational: false, include_unconfirmed: true });
      setStep("report", "done", exported.path);
      setSummary(`Done. ${notable} finding(s) worth reviewing. Report saved to ${exported.path}.`);
      setPhase("done");
    } catch (e) {
      const msg = toIpcError(e).message;
      setSteps((prev) => prev.map((s) => (s.status === "active" ? { ...s, status: "fail", detail: msg } : s)));
      setSummary(`Stopped: ${msg}`);
      setPhase("done");
    }
  }

  return (
    <div className="page" style={{ maxWidth: 820 }}>
      <header className="page-header">
        <div>
          <h1>Auto mode</h1>
          <p className="muted">Paste a program's rules, confirm scope and authorization once, and let HOUND run end to end. Every request still goes through the gateway.</p>
        </div>
      </header>

      <div className="banner banner-amber" style={{ fontSize: 13, marginBottom: 16 }}>
        Only use this on programs you are authorized to test, and only when their rules allow automated testing. HOUND sends nothing until you confirm scope and authorization below.
      </div>

      {error && <ErrorState error={error} />}
      {formError && <div className="banner banner-red" style={{ fontSize: 13, marginBottom: 12 }} role="alert">{formError}</div>}

      {phase === "input" && (
        <section className="card stack" style={{ gap: 14 }}>
          <div className="field">
            <label htmlFor="auto-name">Project / program name</label>
            <input id="auto-name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Example Corp" />
          </div>
          <div className="tabs" role="group" aria-label="Rules source">
            <button aria-pressed={sourceKind === "paste"} onClick={() => setSourceKind("paste")}>Paste the rules</button>
            <button aria-pressed={sourceKind === "url"} onClick={() => setSourceKind("url")}>From a URL</button>
          </div>
          {sourceKind === "paste" ? (
            <div className="field">
              <label htmlFor="auto-text">Scope and rules</label>
              <textarea id="auto-text" className="textarea mono" style={{ minHeight: 160 }} value={text} onChange={(e) => setText(e.target.value)} placeholder={"In scope:\n- https://app.example.com\n\nOut of scope:\n- Any subdomain not listed.\n\nRules:\n- Maximum 1 request per second.\n- No denial of service."} />
            </div>
          ) : (
            <div className="field">
              <label htmlFor="auto-url">Program page URL</label>
              <input id="auto-url" className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" />
              <span className="hint">JavaScript-heavy pages (like Bugcrowd) often give little text; pasting is more reliable.</span>
            </div>
          )}
          <label className="check" style={{ fontSize: 13 }}>
            <input type="checkbox" checked={useAiExtract} disabled={!aiReady} onChange={(e) => setUseAiExtract(e.target.checked)} />
            <span>Use AI to help read the rules {aiReady ? <span className="faint">({aiLabel})</span> : <span className="faint">(enable a model in AI Settings)</span>}</span>
          </label>
          <label className="check" style={{ fontSize: 13 }}>
            <input type="checkbox" checked={useAiReport} disabled={!aiReady} onChange={(e) => setUseAiReport(e.target.checked)} />
            <span>Draft submissions with AI at the end {!aiReady && <span className="faint">(needs a model)</span>}</span>
          </label>
          <div className="row">
            <button className="btn btn-primary" onClick={prepare}>
              <Icon name="cpu" size={15} /> Read the rules
            </button>
          </div>
        </section>
      )}

      {phase === "preparing" && (
        <section className="card"><p className="faint">Reading the rules…</p></section>
      )}

      {phase === "confirm" && prepared && (
        <section className="card stack" style={{ gap: 14 }}>
          <h2>Confirm scope and authorization</h2>
          {includes.length === 0 ? (
            <div className="banner banner-red" style={{ fontSize: 13 }}>
              No in-scope targets were found in the text. Go back and list them clearly (e.g. <span className="mono">In scope: https://app.example.com</span>), or add them in Policy Center.
            </div>
          ) : (
            <div className="stack" style={{ gap: 6 }}>
              <div className="faint" style={{ fontSize: 12, fontWeight: 600 }}>HOUND will test only these ({prepared.aiUsed ? "AI-assisted, " : ""}you confirm):</div>
              <div className="list" role="list" aria-label="In scope">
                {includes.map((r) => (
                  <div key={r.id} role="listitem" className="list-item"><span className="badge badge-cyan">in scope</span><span className="mono" style={{ fontSize: 12 }}>{targetLabel(r)}</span></div>
                ))}
              </div>
              {(excludes.length > 0 || prohibited.length > 0 || rateRule) && (
                <div className="faint" style={{ fontSize: 12 }}>
                  Also applied automatically: {excludes.length} exclusion(s), {prohibited.length} prohibited type(s)
                  {rateRule && rateRule.body.kind === "rate_limit" ? `, ${rateRule.body.requests_per_second}/s limit` : ""}.
                </div>
              )}
            </div>
          )}
          {prepared.warnings.length > 0 && <div className="banner banner-info" style={{ fontSize: 12.5 }}>{prepared.warnings.join(" ")}</div>}

          <div className="grid grid-2" style={{ gap: 12 }}>
            <div className="field">
              <label htmlFor="auto-tier">Highest risk tier</label>
              <select id="auto-tier" className="select" value={maxTier} onChange={(e) => setMaxTier(e.target.value as RiskTier)}>
                <option value="discovery">T2 — discovery only (safest)</option>
                <option value="benign_probe">T3 — add harmless probes</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="auto-rate">Max requests / second</label>
              <input id="auto-rate" className="input" type="number" min={0.1} max={10} step={0.1} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
            </div>
          </div>
          <div className="field">
            <label htmlFor="auto-end">Authorization valid until</label>
            <input id="auto-end" className="input" type="date" value={endDate} onChange={(e) => setEndDate(e.target.value)} />
          </div>
          <label className="check">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span>I am authorized to test the targets listed above, and the program's rules allow automated testing at this rate.</span>
          </label>
          <div className="row">
            <button className="btn btn-primary" disabled={!authorized || includes.length === 0} onClick={run}>
              <Icon name="target" size={15} /> Start the run
            </button>
            <button className="btn" onClick={() => setPhase("input")}>Back</button>
          </div>
        </section>
      )}

      {(phase === "running" || phase === "done") && (
        <section className="card stack" style={{ gap: 10 }}>
          <div className="row">
            <h2 style={{ marginRight: "auto" }}>{phase === "done" ? "Run finished" : "Running…"}</h2>
            {phase === "running" && <span className="badge badge-violet">in progress</span>}
          </div>
          <ol className="stack" style={{ gap: 8, listStyle: "none", margin: 0, padding: 0 }} aria-label="Run steps">
            {steps.map((s) => (
              <li key={s.key} className="row" style={{ gap: 10, alignItems: "flex-start", opacity: s.status === "skip" ? 0.5 : 1 }}>
                <StepIcon status={s.status} />
                <span style={{ flex: 1 }}>
                  <span style={{ fontSize: 13 }}>{s.label}</span>
                  {s.detail && <span className="faint mono" style={{ display: "block", fontSize: 11.5, wordBreak: "break-all" }}>{s.detail}</span>}
                </span>
              </li>
            ))}
          </ol>
          {summary && <div className={`banner ${summary.startsWith("Stopped") ? "banner-red" : "banner-info"}`} style={{ fontSize: 13 }}>{summary}</div>}
          {phase === "done" && (
            <div className="row">
              <button className="btn btn-primary" onClick={onGoFindings}>See findings</button>
              <button className="btn" onClick={onGoReports}>Open report</button>
              <button className="btn" onClick={() => { setPhase("input"); setPrepared(null); setText(""); setAuthorized(false); }}>New run</button>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

function StepIcon({ status }: { status: StepState["status"] }) {
  if (status === "done") return <span style={{ color: "var(--cyan)" }}>●</span>;
  if (status === "active") return <span className="spin" style={{ color: "var(--violet)" }}>◐</span>;
  if (status === "fail") return <span style={{ color: "var(--red)" }}>✕</span>;
  if (status === "skip") return <span className="faint">—</span>;
  return <span className="faint">○</span>;
}
