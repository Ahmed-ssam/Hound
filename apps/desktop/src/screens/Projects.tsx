import { useState } from "react";
import type { Project } from "../bindings/Project";
import { AuthorizationBadge } from "../components/AuthorizationBadge";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Loading } from "../components/States";
import { formatDate, formatRelative } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";
import { AuthorizationPanel } from "./AuthorizationPanel";
import { ProjectForm } from "./ProjectForm";

export function Projects({
  selectedId,
  onSelect,
  createOpen,
  setCreateOpen,
}: {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  createOpen: boolean;
  setCreateOpen: (v: boolean) => void;
}) {
  const [showArchived, setShowArchived] = useState(false);
  const list = useAsync(() => ipc.projectList(showArchived), [showArchived]);
  const selected = list.data?.find((p) => p.id === selectedId) ?? null;

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Projects</h1>
          <p className="muted">One project per program or engagement.</p>
        </div>
        <div className="row">
          <div className="tabs" role="group" aria-label="Filter">
            <button aria-pressed={!showArchived} onClick={() => setShowArchived(false)}>
              Active
            </button>
            <button aria-pressed={showArchived} onClick={() => setShowArchived(true)}>
              All
            </button>
          </div>
          <button className="btn btn-primary" onClick={() => setCreateOpen(true)}>
            <Icon name="plus" /> New Project
          </button>
        </div>
      </header>

      <div className="grid grid-main-side">
        <section className="card" style={{ padding: 12 }}>
          {list.status === "loading" && !list.data && <Loading />}
          {list.status === "error" && <ErrorState error={list.error} onRetry={list.reload} />}
          {list.data && list.data.length === 0 && (
            <Empty
              title={showArchived ? "No projects" : "No active projects"}
              action={
                <button className="btn btn-primary" onClick={() => setCreateOpen(true)}>
                  <Icon name="plus" /> New Project
                </button>
              }
            />
          )}
          {list.data && list.data.length > 0 && (
            <div className="list" role="listbox" aria-label="Projects">
              {list.data.map((p) => (
                <button
                  key={p.id}
                  role="option"
                  className="list-item"
                  aria-selected={p.id === selectedId}
                  onClick={() => onSelect(p.id)}
                >
                  <Icon name={p.status === "archived" ? "archive" : "folder"} />
                  <div style={{ minWidth: 0 }}>
                    <div>
                      {p.name} {p.status === "archived" && <span className="faint">(archived)</span>}
                    </div>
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

        <aside className="card">
          {selected ? (
            <ProjectDetail key={selected.id} project={selected} onChanged={list.reload} />
          ) : (
            <Empty title="No project selected">Select a project to see its details.</Empty>
          )}
        </aside>
      </div>

      {createOpen && (
        <ProjectForm
          onClose={() => setCreateOpen(false)}
          onSaved={(p) => {
            setCreateOpen(false);
            setShowArchived(false);
            onSelect(p.id);
            void list.reload();
          }}
        />
      )}
    </div>
  );
}

function ProjectDetail({ project: p, onChanged }: { project: Project; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);

  async function toggleArchive() {
    setBusy(true);
    setError(null);
    try {
      await ipc.projectSetStatus(p.id, p.status === "active" ? "archived" : "active");
      onChanged();
    } catch (e) {
      setError(toIpcError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack" style={{ gap: 20 }}>
      <div>
        <h2 className="selectable">{p.name}</h2>
        <p className="faint mono" style={{ fontSize: 11.5, marginTop: 4 }}>
          {p.id}
        </p>
      </div>
      {error && (
        <div className="banner banner-red" role="alert">
          {error.message}
        </div>
      )}
      <dl className="kv">
        <dt>Program</dt>
        <dd className="selectable">{p.program_name ?? "—"}</dd>
        <dt>Platform</dt>
        <dd className="selectable">{p.platform ?? "—"}</dd>
        <dt>Program page</dt>
        <dd className="selectable mono">{p.program_url ?? "—"}</dd>
        <dt>Created</dt>
        <dd>{formatDate(p.created_at)}</dd>
        <dt>Status</dt>
        <dd>{p.status === "active" ? "Active" : "Archived"}</dd>
      </dl>

      <AuthorizationPanel projectId={p.id} onChanged={onChanged} />

      {p.notes && (
        <div className="stack" style={{ gap: 6 }}>
          <h3>Notes</h3>
          <p className="muted selectable" style={{ whiteSpace: "pre-wrap", fontSize: 13 }}>
            {p.notes}
          </p>
        </div>
      )}

      <div className="row">
        <button className="btn" onClick={() => setEditing(true)} disabled={busy}>
          <Icon name="edit" size={15} /> Edit
        </button>
        <button className={`btn ${p.status === "active" ? "btn-danger" : ""}`} onClick={toggleArchive} disabled={busy}>
          <Icon name={p.status === "active" ? "archive" : "restore"} size={15} />
          {p.status === "active" ? "Archive" : "Restore"}
        </button>
      </div>

      {editing && (
        <ProjectForm
          project={p}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            onChanged();
          }}
        />
      )}
    </div>
  );
}
