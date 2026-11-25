// Reports (Phase 7): Markdown, HTML or JSON; PDF by printing the HTML.
// Every report is scrubbed of secrets on export, and the HTML preview runs in
// a sandboxed frame with scripts disabled (the report also carries its own
// no-script CSP).
import { useRef, useState } from "react";
import type { ExportedReport } from "../bindings/ExportedReport";
import type { RenderedReport } from "../bindings/RenderedReport";
import type { ReportFormat } from "../bindings/ReportFormat";
import { Icon } from "../components/Icon";
import { Empty } from "../components/States";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { ProjectPicker } from "./Hunt";

export function Reports({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  return (
    <ProjectPicker
      title="Reports"
      intro="Assessment reports built from your findings, with evidence and how each finding was verified. Secrets are removed on export."
      projectId={projectId}
      onSelectProject={onSelectProject}
    >
      {(pid) => <ProjectReports key={pid} projectId={pid} />}
    </ProjectPicker>
  );
}

const FORMATS: { value: ReportFormat; label: string }[] = [
  { value: "html", label: "HTML (also for PDF)" },
  { value: "markdown", label: "Markdown" },
  { value: "json", label: "JSON" },
];

function ProjectReports({ projectId }: { projectId: string }) {
  const [format, setFormat] = useState<ReportFormat>("html");
  const [info, setInfo] = useState(false);
  const [unconfirmed, setUnconfirmed] = useState(true);
  const [preview, setPreview] = useState<RenderedReport | null>(null);
  const [exported, setExported] = useState<ExportedReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const frame = useRef<HTMLIFrameElement>(null);
  const options = { format, include_informational: info, include_unconfirmed: unconfirmed };

  async function run<T>(f: () => Promise<T>): Promise<T | null> {
    setBusy(true);
    setError(null);
    try {
      return await f();
    } catch (e) {
      setError(toIpcError(e));
      return null;
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid" style={{ gridTemplateColumns: "320px minmax(0, 1fr)", alignItems: "start" }}>
      <section className="card stack" style={{ gap: 12 }}>
        <h2>Report</h2>
        <div className="field">
          <label htmlFor="report-format">Format</label>
          <select id="report-format" className="select" value={format} onChange={(e) => { setFormat(e.target.value as ReportFormat); setPreview(null); }}>
            {FORMATS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.label}
              </option>
            ))}
          </select>
        </div>
        <label className="check" style={{ fontSize: 13 }}>
          <input type="checkbox" checked={unconfirmed} onChange={(e) => setUnconfirmed(e.target.checked)} />
          <span>Include unconfirmed findings (suspected, needs review)</span>
        </label>
        <label className="check" style={{ fontSize: 13 }}>
          <input type="checkbox" checked={info} onChange={(e) => setInfo(e.target.checked)} />
          <span>Include informational findings</span>
        </label>
        <p className="faint" style={{ fontSize: 12 }}>False positives are never listed; the report only says how many were dismissed.</p>
        <button className="btn" disabled={busy} onClick={() => run(() => ipc.reportPreview(projectId, options)).then((r) => r && setPreview(r))}>
          <Icon name="file" size={15} /> Preview
        </button>
        <button
          className="btn btn-primary"
          disabled={busy}
          onClick={() => run(() => ipc.reportExport(projectId, options)).then((r) => r && setExported(r))}
        >
          Export file
        </button>
        {format === "html" && preview && (
          <button className="btn" onClick={() => frame.current?.contentWindow?.print()} title="Use “Save as PDF” or “Microsoft Print to PDF” in the print dialog">
            Print / save as PDF
          </button>
        )}
        {exported && (
          <div className="banner banner-info stack" style={{ fontSize: 12.5, gap: 6 }}>
            <div>
              Saved {exported.findings} finding(s){exported.redactions > 0 ? `, ${exported.redactions} secret(s) removed` : ""}:
            </div>
            <div className="mono" style={{ wordBreak: "break-all" }}>{exported.path}</div>
            <div>
              <button className="btn btn-sm" onClick={() => run(() => ipc.reportsOpenFolder())}>
                Open folder
              </button>
            </div>
          </div>
        )}
        {error && <div className="banner banner-red">{error.message}</div>}
      </section>

      <section className="card stack" style={{ gap: 10, padding: 16, minHeight: 400 }}>
        {!preview ? (
          <Empty title="No preview yet">Choose a format and press Preview. Findings are taken from the Findings screen as they are now.</Empty>
        ) : (
          <>
            <div className="faint" style={{ fontSize: 12 }}>
              {preview.file_name} · {preview.findings} finding(s)
              {preview.redactions > 0 && <> · {preview.redactions} secret(s) removed</>}
            </div>
            {preview.format === "html" ? (
              <iframe
                ref={frame}
                title="Report preview"
                // No scripts; same origin only so the app can open the print dialog.
                sandbox="allow-same-origin allow-modals"
                srcDoc={preview.content}
                style={{ width: "100%", height: 720, border: "1px solid var(--border)", borderRadius: 8, background: "#fff" }}
              />
            ) : (
              <pre
                aria-label="Report preview"
                className="mono"
                style={{ margin: 0, padding: 12, background: "var(--surface-2)", borderRadius: 8, whiteSpace: "pre-wrap", wordBreak: "break-word", fontSize: 12, maxHeight: 720, overflow: "auto" }}
              >
                {preview.content}
              </pre>
            )}
          </>
        )}
      </section>
    </div>
  );
}
