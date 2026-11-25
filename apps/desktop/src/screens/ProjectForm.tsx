import { useState, type FormEvent, type ReactNode } from "react";
import type { AuthorizationBasis } from "../bindings/AuthorizationBasis";
import type { NewProject } from "../bindings/NewProject";
import type { Project } from "../bindings/Project";
import { Icon } from "../components/Icon";
import { isoDateFromToday } from "../lib/format";
import { ipc, IpcError, toIpcError } from "../lib/ipc";

const BASIS_OPTIONS: { value: AuthorizationBasis; label: string }[] = [
  { value: "bug_bounty_program", label: "Bug bounty / VDP program enrollment" },
  { value: "written_contract", label: "Written contract or engagement letter" },
  { value: "own_asset", label: "Systems I own or operate" },
  { value: "lab", label: "Local laboratory environment" },
];

interface Props {
  /** When set, the form edits this project; otherwise it creates one. */
  project?: Project;
  onClose: () => void;
  onSaved: (p: Project) => void;
}

export function ProjectForm({ project, onClose, onSaved }: Props) {
  const editing = !!project;
  const [name, setName] = useState(project?.name ?? "");
  const [programName, setProgramName] = useState(project?.program_name ?? "");
  const [programUrl, setProgramUrl] = useState(project?.program_url ?? "");
  const [platform, setPlatform] = useState(project?.platform ?? "");
  const [notes, setNotes] = useState(project?.notes ?? "");
  const [recordAuth, setRecordAuth] = useState(false);
  const [basis, setBasis] = useState<AuthorizationBasis>("bug_bounty_program");
  const [attestation, setAttestation] = useState("");
  const [validUntil, setValidUntil] = useState(isoDateFromToday(30));
  const [error, setError] = useState<IpcError | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      let saved: Project;
      if (editing) {
        saved = await ipc.projectUpdate(project.id, {
          name,
          program_name: programName,
          program_url: programUrl,
          platform,
          notes,
        });
      } else {
        const input: NewProject = {
          name,
          program_name: programName || null,
          program_url: programUrl || null,
          platform: platform || null,
          notes: notes || null,
          authorization: recordAuth ? { basis, attestation, valid_until: validUntil } : null,
        };
        saved = await ipc.projectCreate(input);
      }
      onSaved(saved);
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setSaving(false);
    }
  }

  const fe = (f: string) => error?.field(f);

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !saving && onClose()}>
      <form className="modal" onSubmit={submit} aria-labelledby="project-form-title" noValidate>
        <div className="modal-header">
          <h2 id="project-form-title">{editing ? "Edit project" : "New project"}</h2>
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close" disabled={saving}>
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack" style={{ gap: 16 }}>
          {error && error.kind !== "validation" && (
            <div className="banner banner-red" role="alert">
              {error.message}
            </div>
          )}
          <Field id="name" label="Project name" error={fe("name")}>
            <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} autoFocus aria-invalid={!!fe("name")} />
          </Field>
          <div className="grid grid-2">
            <Field id="program_name" label="Program name" error={fe("program_name")} optional>
              <input id="program_name" className="input" value={programName} onChange={(e) => setProgramName(e.target.value)} aria-invalid={!!fe("program_name")} />
            </Field>
            <Field id="platform" label="Platform" error={fe("platform")} optional hint="e.g. HackerOne, Bugcrowd, private, lab">
              <input id="platform" className="input" value={platform} onChange={(e) => setPlatform(e.target.value)} aria-invalid={!!fe("platform")} />
            </Field>
          </div>
          <Field
            id="program_url"
            label="Program page URL"
            error={fe("program_url")}
            optional
            hint="For your reference only. HOUND does not contact this URL in Phase 1."
          >
            <input id="program_url" className="input mono" value={programUrl} onChange={(e) => setProgramUrl(e.target.value)} placeholder="https://" aria-invalid={!!fe("program_url")} />
          </Field>
          <Field id="notes" label="Notes" error={fe("notes")} optional>
            <textarea id="notes" className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)} aria-invalid={!!fe("notes")} />
          </Field>

          {!editing && (
            <div className="form-section stack">
              <h3>Authorization</h3>
              <label className="check">
                <input type="checkbox" checked={recordAuth} onChange={(e) => setRecordAuth(e.target.checked)} />
                <span>
                  Record my authorization statement now
                  <span className="hint" style={{ display: "block" }}>
                    It is saved as a <strong>draft</strong>. Drafts never permit any testing; activating an authorization
                    against a compiled policy arrives in Phase 3.
                  </span>
                </span>
              </label>
              {recordAuth && (
                <>
                  <Field id="basis" label="Basis of authorization">
                    <select id="basis" className="select" value={basis} onChange={(e) => setBasis(e.target.value as AuthorizationBasis)}>
                      {BASIS_OPTIONS.map((o) => (
                        <option key={o.value} value={o.value}>
                          {o.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field
                    id="attestation"
                    label="Statement"
                    error={fe("authorization.attestation")}
                    hint="Describe why you are permitted to test, e.g. program enrollment, contract reference."
                  >
                    <textarea
                      id="attestation"
                      className="textarea"
                      value={attestation}
                      onChange={(e) => setAttestation(e.target.value)}
                      aria-invalid={!!fe("authorization.attestation")}
                    />
                  </Field>
                  <Field id="valid_until" label="Valid until" error={fe("authorization.valid_until")} hint="At most 365 days from today.">
                    <input
                      id="valid_until"
                      type="date"
                      className="input"
                      value={validUntil}
                      min={isoDateFromToday(0)}
                      max={isoDateFromToday(365)}
                      onChange={(e) => setValidUntil(e.target.value)}
                      aria-invalid={!!fe("authorization.valid_until")}
                    />
                  </Field>
                </>
              )}
              <div className="banner banner-info">
                <Icon name="lock" />
                <span className="muted" style={{ fontSize: 13 }}>
                  Policy sources (scope pages, rules of engagement) are added in the Policy Center, available in Phase 2.
                </span>
              </div>
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? "Saving…" : editing ? "Save changes" : "Create project"}
          </button>
        </div>
      </form>
    </div>
  );
}

function Field({
  id,
  label,
  error,
  hint,
  optional,
  children,
}: {
  id: string;
  label: string;
  error?: string;
  hint?: string;
  optional?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="field">
      <label htmlFor={id}>
        {label} {optional && <span className="faint">(optional)</span>}
      </label>
      {children}
      {error ? (
        <span className="error" role="alert">
          {error}
        </span>
      ) : (
        hint && <span className="hint">{hint}</span>
      )}
    </div>
  );
}
