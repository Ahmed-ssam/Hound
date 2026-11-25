import { useEffect, useMemo, useState, type FormEvent } from "react";
import { listen } from "@tauri-apps/api/event";
import type { DiscoverySession } from "../bindings/DiscoverySession";
import type { DiscoveryStats } from "../bindings/DiscoveryStats";
import type { NodeAuthz } from "../bindings/NodeAuthz";
import type { NodeKind } from "../bindings/NodeKind";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";
import { SurfaceGraphView } from "./SurfaceGraphView";

const KINDS: { value: NodeKind; label: string }[] = [
  { value: "asset", label: "Assets" },
  { value: "host", label: "Hosts" },
  { value: "endpoint", label: "Endpoints" },
  { value: "input", label: "Inputs" },
];
const AUTHZ: Record<NodeAuthz, { text: string; tone: string }> = {
  in_scope: { text: "In scope", tone: "badge-cyan" },
  out_of_scope: { text: "Out of scope", tone: "badge-red" },
  unknown: { text: "Unknown", tone: "" },
  review: { text: "Review", tone: "badge-amber" },
};
const STATE_TONE: Record<string, string> = { completed: "badge-cyan", running: "badge-violet", cancelled: "", suspended: "badge-amber", failed: "badge-red" };

interface ProgressEvent {
  project_id: string;
  stats: DiscoveryStats;
  done: boolean;
  session: DiscoverySession | null;
  error: string | null;
}

export function SurfaceExplorer({ projectId, onSelectProject }: { projectId: string | null; onSelectProject: (id: string) => void }) {
  const projects = useAsync(() => ipc.projectList(false));
  useEffect(() => {
    if (!projectId && projects.data && projects.data.length > 0) onSelectProject(projects.data[0]!.id);
  }, [projectId, projects.data, onSelectProject]);

  return (
    <div className="page" style={{ maxWidth: 1600 }}>
      <header className="page-header">
        <div>
          <h1>Surface Explorer</h1>
          <p className="muted">The application surface discovered within your compiled policy. Out-of-scope links are mapped, never requested.</p>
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
      {projectId && <ProjectSurface key={projectId} projectId={projectId} />}
    </div>
  );
}

function ProjectSurface({ projectId }: { projectId: string }) {
  const [rev, setRev] = useState(0);
  const [kinds, setKinds] = useState<NodeKind[]>([]);
  const [authz, setAuthz] = useState<NodeAuthz | "">("");
  const [search, setSearch] = useState("");
  const [view, setView] = useState<"graph" | "list">("graph");
  const [selected, setSelected] = useState<string | null>(null);
  const graph = useAsync(
    () => ipc.surfaceGraph(projectId, { kinds, authz: authz ? [authz] : [], search: search || null, limit: 5000 }),
    [projectId, rev, kinds.join(","), authz, search],
  );

  return (
    <div className="grid" style={{ gridTemplateColumns: "290px minmax(0, 1fr) 310px", alignItems: "start" }}>
      <DiscoveryCard projectId={projectId} onProgress={() => setRev((r) => r + 1)} />
      <section className="card stack" style={{ gap: 12, padding: 16 }}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <div className="tabs" role="group" aria-label="View">
            <button aria-pressed={view === "graph"} onClick={() => setView("graph")}>
              Graph
            </button>
            <button aria-pressed={view === "list"} onClick={() => setView("list")}>
              List
            </button>
          </div>
          {KINDS.map((k) => (
            <label key={k.value} className="check" style={{ fontSize: 13 }}>
              <input
                type="checkbox"
                checked={kinds.length === 0 || kinds.includes(k.value)}
                onChange={(e) => {
                  const all = kinds.length === 0 ? KINDS.map((x) => x.value) : kinds;
                  const next = e.target.checked ? [...all, k.value] : all.filter((x) => x !== k.value);
                  setKinds(next.length === KINDS.length ? [] : next);
                }}
              />
              <span>{k.label}</span>
            </label>
          ))}
          <select className="select" style={{ width: 150 }} aria-label="Authorization filter" value={authz} onChange={(e) => setAuthz(e.target.value as NodeAuthz | "")}>
            <option value="">Any status</option>
            <option value="in_scope">In scope</option>
            <option value="out_of_scope">Out of scope</option>
            <option value="unknown">Unknown</option>
          </select>
          <input className="input" style={{ width: 180 }} aria-label="Search" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        {graph.status === "loading" && !graph.data && <Loading />}
        {graph.status === "error" && <ErrorState error={graph.error} onRetry={graph.reload} />}
        {graph.data && graph.data.total_nodes === 0 && (
          <Empty title="Nothing discovered yet">Run discovery to map the in-scope surface. Every request is decided by the enforcement gateway.</Empty>
        )}
        {graph.data && graph.data.total_nodes > 0 && (
          <>
            <div className="faint" style={{ fontSize: 12 }}>
              {graph.data.nodes.length} of {graph.data.total_nodes} nodes · {graph.data.edges.length} edges
              {graph.data.truncated && " · showing the first 5000; narrow the filters to see the rest"}
            </div>
            {view === "graph" ? (
              <SurfaceGraphView graph={graph.data} selected={selected} onSelect={setSelected} />
            ) : (
              <div className="list" role="list" style={{ maxHeight: 620, overflowY: "auto" }}>
                {graph.data.nodes.map((n) => (
                  <button key={n.id} role="listitem" className="list-item" aria-selected={n.id === selected} onClick={() => setSelected(n.id)}>
                    <span className="badge badge-plain" style={{ minWidth: 70, justifyContent: "center" }}>
                      {n.kind}
                    </span>
                    <span className="mono" style={{ fontSize: 12, flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {n.label}
                    </span>
                    {typeof n.attrs.status === "number" && <span className="faint mono" style={{ fontSize: 11 }}>{n.attrs.status as number}</span>}
                    <span className={`badge ${AUTHZ[n.authz].tone}`}>{AUTHZ[n.authz].text}</span>
                  </button>
                ))}
              </div>
            )}
            <div className="row faint" style={{ fontSize: 11.5, gap: 14 }}>
              <span>◆ asset</span>
              <span>▬ host</span>
              <span>● endpoint</span>
              <span>▲ input</span>
              <span style={{ color: "var(--cyan)" }}>■ in scope</span>
              <span style={{ color: "var(--red)" }}>■ out of scope (never requested)</span>
              <span style={{ color: "var(--amber)" }}>- - redirect</span>
            </div>
          </>
        )}
      </section>
      <NodePanel nodeId={selected} onSelect={setSelected} rev={rev} />
    </div>
  );
}

function DiscoveryCard({ projectId, onProgress }: { projectId: string; onProgress: () => void }) {
  const [running, setRunning] = useState(false);
  const [stats, setStats] = useState<DiscoveryStats | null>(null);
  const [seeds, setSeeds] = useState("");
  const [maxPages, setMaxPages] = useState(200);
  const [maxDepth, setMaxDepth] = useState(3);
  const [error, setError] = useState<IpcError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const sessions = useAsync(() => ipc.discoverySessions(projectId), [projectId, running]);

  useEffect(() => {
    ipc.discoveryRunning(projectId).then(setRunning).catch(() => {});
    let unlisten: (() => void) | undefined;
    let last = 0;
    listen<ProgressEvent>("discovery://progress", (ev) => {
      if (ev.payload.project_id !== projectId) return;
      setStats(ev.payload.stats);
      if (ev.payload.done) {
        setRunning(false);
        setNotice(ev.payload.error ?? (ev.payload.session ? describe(ev.payload.session) : null));
        onProgress();
      } else if (Date.now() - last > 1500) {
        last = Date.now();
        onProgress();
      }
    })
      .then((u) => (unlisten = u))
      .catch(() => {});
    return () => unlisten?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  async function start(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await ipc.discoveryStart({
        project_id: projectId,
        seeds: seeds.split(/\s+/).map((s) => s.trim()).filter(Boolean),
        max_pages: maxPages,
        max_depth: maxDepth,
        seed_policy_targets: true,
      });
      setStats(null);
      setRunning(true);
    } catch (err) {
      setError(toIpcError(err));
    }
  }

  return (
    <section className="card stack" style={{ gap: 12 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2>Discovery</h2>
        {running && <span className="badge badge-violet">Running</span>}
      </div>
      <p className="faint" style={{ fontSize: 12.5 }}>
        Starts from your in-scope targets, honours robots.txt, records out-of-scope links without requesting them, and maps forms without submitting
        them. Every request needs a gateway permit.
      </p>
      <form className="stack" style={{ gap: 10 }} onSubmit={start}>
        <div className="field">
          <label htmlFor="seeds">
            Extra start URLs <span className="faint">(optional)</span>
          </label>
          <textarea id="seeds" className="textarea mono" style={{ minHeight: 60 }} value={seeds} onChange={(e) => setSeeds(e.target.value)} disabled={running} />
        </div>
        <div className="grid grid-2" style={{ gap: 10 }}>
          <div className="field">
            <label htmlFor="max-pages">Max pages</label>
            <input id="max-pages" className="input" type="number" min={1} max={5000} value={maxPages} onChange={(e) => setMaxPages(Number(e.target.value))} disabled={running} />
          </div>
          <div className="field">
            <label htmlFor="max-depth">Max depth</label>
            <input id="max-depth" className="input" type="number" min={0} max={10} value={maxDepth} onChange={(e) => setMaxDepth(Number(e.target.value))} disabled={running} />
          </div>
        </div>
        {running ? (
          <button type="button" className="btn btn-danger" onClick={() => ipc.discoveryCancel(projectId)}>
            Cancel discovery
          </button>
        ) : (
          <button type="submit" className="btn btn-primary">
            <Icon name="graph" size={15} /> Start discovery
          </button>
        )}
      </form>
      {error && <div className="banner banner-red">{error.fieldErrors[0]?.message ?? error.message}</div>}
      {notice && <div className="banner banner-info" style={{ fontSize: 13 }}>{notice}</div>}
      {stats && (
        <dl className="kv" style={{ gridTemplateColumns: "130px 1fr" }}>
          <dt>Pages fetched</dt>
          <dd className="mono">{stats.fetched}</dd>
          <dt>Gateway allowed</dt>
          <dd className="mono">{stats.allowed}</dd>
          <dt>Gateway denied</dt>
          <dd className="mono">{stats.denied}</dd>
          <dt>Out-of-scope links</dt>
          <dd className="mono">{stats.out_of_scope_links}</dd>
          <dt>robots.txt skipped</dt>
          <dd className="mono">{stats.robots_skipped}</dd>
          <dt>Queued</dt>
          <dd className="mono">{stats.queued}</dd>
          {stats.current_url && (
            <>
              <dt>Now</dt>
              <dd className="mono" style={{ fontSize: 11.5 }}>{stats.current_url}</dd>
            </>
          )}
        </dl>
      )}
      {sessions.data && sessions.data.length > 0 && (
        <div className="stack" style={{ gap: 6 }}>
          <h3>Recent runs</h3>
          {sessions.data.slice(0, 5).map((s) => (
            <div key={s.id} className="row" style={{ fontSize: 12.5 }} title={s.stop_reason ?? ""}>
              <span className={`badge ${STATE_TONE[s.state] ?? ""}`}>{s.state}</span>
              <span className="mono faint">{s.stats.fetched} pages</span>
              <span className="spacer" />
              <span className="faint">{formatRelative(s.started_at)}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function describe(s: DiscoverySession): string {
  const base = `Run ${s.state}: ${s.stats.fetched} page(s) fetched, ${s.stats.nodes_added} node(s) added, ${s.stats.out_of_scope_links} out-of-scope link(s) recorded.`;
  return s.stop_reason ? `${base} ${s.stop_reason}` : base;
}

function NodePanel({ nodeId, onSelect, rev }: { nodeId: string | null; onSelect: (id: string) => void; rev: number }) {
  const detail = useAsync(() => (nodeId ? ipc.surfaceNode(nodeId) : Promise.resolve(null)), [nodeId, rev]);
  const attrs = useMemo(() => Object.entries(detail.data?.node.attrs ?? {}).filter(([, v]) => v !== null && v !== ""), [detail.data]);
  if (!nodeId) {
    return (
      <aside className="card">
        <Empty title="No node selected">Select a node in the graph or list.</Empty>
      </aside>
    );
  }
  const d = detail.data;
  return (
    <aside className="card stack" style={{ gap: 12 }}>
      {detail.status === "loading" && !d && <Loading />}
      {detail.status === "error" && <ErrorState error={detail.error} onRetry={detail.reload} />}
      {d && (
        <>
          <div className="row">
            <span className="badge badge-plain">{d.node.kind}</span>
            <span className={`badge ${AUTHZ[d.node.authz].tone}`}>{AUTHZ[d.node.authz].text}</span>
          </div>
          <div className="mono selectable" style={{ fontSize: 12.5, overflowWrap: "anywhere" }}>
            {d.node.label}
          </div>
          {attrs.length > 0 && (
            <dl className="kv" style={{ gridTemplateColumns: "110px 1fr", fontSize: 12 }}>
              {attrs.map(([k, v]) => (
                <span key={k} style={{ display: "contents" }}>
                  <dt>{k.replace(/_/g, " ")}</dt>
                  <dd className="mono selectable" style={{ fontSize: 11.5 }}>
                    {typeof v === "string" ? v : JSON.stringify(v)}
                  </dd>
                </span>
              ))}
            </dl>
          )}
          <div className="faint" style={{ fontSize: 11.5 }}>
            First seen {formatRelative(d.node.first_seen)} · last seen {formatRelative(d.node.last_seen)} · source {String(d.node.provenance.source ?? "—")}
          </div>
          {[
            ["Linked from", d.incoming],
            ["Links to", d.outgoing],
          ].map(([title, list]) =>
            (list as typeof d.incoming).length > 0 ? (
              <div key={title as string} className="stack" style={{ gap: 4 }}>
                <h3>
                  {title as string} ({(list as typeof d.incoming).length})
                </h3>
                {(list as typeof d.incoming).slice(0, 30).map(([e, n]) => (
                  <button key={e.id} className="list-item" style={{ padding: "4px 6px", fontSize: 12 }} onClick={() => onSelect(n.id)}>
                    <span className="faint" style={{ minWidth: 82 }}>{e.kind.replace(/_/g, " ")}</span>
                    <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {n.label}
                    </span>
                  </button>
                ))}
              </div>
            ) : null,
          )}
        </>
      )}
    </aside>
  );
}
