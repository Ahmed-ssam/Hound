import { useState, type FormEvent } from "react";
import type { AuthorizationBasis } from "../bindings/AuthorizationBasis";
import type { AuthorizationGrant } from "../bindings/AuthorizationGrant";
import type { RequiredHeader } from "../bindings/RequiredHeader";
import type { RiskTier } from "../bindings/RiskTier";
import { AuthorizationBadge, authorizationHelp } from "../components/AuthorizationBadge";
import { Icon } from "../components/Icon";
import { ErrorState, Loading } from "../components/States";
import { formatDate, formatUtcDate, isoDateFromToday } from "../lib/format";
import { ipc, toIpcError, type IpcError } from "../lib/ipc";
import { useAsync } from "../lib/useAsync";

const BASIS: Record<AuthorizationBasis, string> = {
  bug_bounty_program: "Bug bounty / VDP program",
  written_contract: "Written contract",
  own_asset: "Own systems",
  lab: "Local lab",
};

export const TIERS: { value: RiskTier; label: string }[] = [
  { value: "passive_fetch", label: "T1 — Passive fetch" },
  { value: "discovery", label: "T2 — Bounded discovery" },
  { value: "benign_probe", label: "T3 — Benign probes" },
  { value: "controlled_validation", label: "T4 — Controlled validation (per-task review)" },
  { value: "state_changing", label: "T5 — State-changing (lab only)" },
];

/** Authorization lifecycle and runtime limits for one project. */
export function AuthorizationPanel({ projectId, onChanged }: { projectId: string; onChanged: () => void }) {
  const [rev, setRev] = useState(0);
  const grants = useAsync(() => ipc.grantsList(projectId), [projectId, rev]);
  const limits = useAsync(() => ipc.projectLimitsGet(projectId), [projectId, rev]);
  const versions = useAsync(() => ipc.policyVersions(projectId), [projectId, rev]);
  const [attesting, setAttesting] = useState<AuthorizationGrant | null>(null);
  const [recording, setRecording] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);
  const refresh = () => {
    setRev((r) => r + 1);
    onChanged();
  };

  const current = grants.data?.[0] ?? null;
  const active = grants.data?.find((g) => g.state === "active") ?? null;
  const shown = active ?? current;
  const activePolicy = versions.data?.find((v) => v.is_active) ?? null;
  const canActivate = shown && (shown.state === "draft" || shown.state === "needs_reattestation" || shown.state === "needs_review");
  const needsNew = !shown || shown.state === "expired" || shown.state === "revoked";

  async function revoke(g: AuthorizationGrant) {
    setError(null);
    try {
      await ipc.grantRevoke(g.id);
      refresh();
    } catch (e) {
      setError(toIpcError(e));
    }
  }

  async function setTier(max_tier: RiskTier) {
    if (!limits.data) return;
    setError(null);
    try {
      await ipc.projectLimitsSet(projectId, { ...limits.data, max_tier });
      limits.reload();
    } catch (e) {
      setError(toIpcError(e));
    }
  }

  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="row">
        <h3>Authorization</h3>
        <span className="spacer" />
        <AuthorizationBadge state={shown?.state ?? "none"} />
      </div>
      {grants.status === "loading" && !grants.data && <Loading />}
      {grants.status === "error" && <ErrorState error={grants.error} onRetry={grants.reload} />}
      {shown && (
        <dl className="kv">
          <dt>Basis</dt>
          <dd>{BASIS[shown.basis]}</dd>
          <dt>Valid until</dt>
          <dd>{formatUtcDate(shown.valid_until)}</dd>
          {shown.policy_version && (
            <>
              <dt>Attested policy</dt>
              <dd className="mono">{shown.policy_version.slice(0, 12)}</dd>
            </>
          )}
          <dt>Recorded</dt>
          <dd>{formatDate(shown.created_at)}</dd>
        </dl>
      )}
      <p className="faint" style={{ fontSize: 12.5 }}>
        {shown?.state === "active"
          ? "Active: the enforcement gateway may allow in-scope operations until the end date."
          : authorizationHelp(shown?.state ?? "none")}
      </p>
      {error && (
        <div className="banner banner-red" role="alert" style={{ fontSize: 13 }}>
          {error.fieldErrors[0]?.message ?? error.message}
        </div>
      )}
      <div className="row" style={{ flexWrap: "wrap" }}>
        {canActivate && (
          <button className="btn btn-primary" onClick={() => setAttesting(shown)} disabled={!activePolicy} title={activePolicy ? "" : "Compile and activate a policy first"}>
            <Icon name="shield" size={15} /> {shown.state === "draft" ? "Attest & activate" : "Re-attest"}
          </button>
        )}
        {shown?.state === "active" && (
          <button className="btn btn-danger" onClick={() => revoke(shown)}>
            Revoke
          </button>
        )}
        {needsNew && (
          <button className="btn" onClick={() => setRecording(true)}>
            <Icon name="plus" size={15} /> Record authorization
          </button>
        )}
      </div>
      {canActivate && !activePolicy && (
        <p className="faint" style={{ fontSize: 12 }}>
          An authorization is attested against a specific policy version — compile one in the Policy Center first.
        </p>
      )}
      {limits.data && (
        <div className="field" style={{ marginTop: 6 }}>
          <label htmlFor="max-tier">Highest allowed risk tier</label>
          <select id="max-tier" className="select" value={limits.data.max_tier} onChange={(e) => setTier(e.target.value as RiskTier)}>
            {TIERS.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
          <span className="hint">
            Daily request budget: {limits.data.daily_request_budget ?? "unlimited"}. The gateway also applies the policy's prohibitions and rate limit.
          </span>
        </div>
      )}
      {limits.data && activePolicy && activePolicy.policy.required_headers.length > 0 && (
        <HeaderValues
          required={activePolicy.policy.required_headers}
          values={limits.data.header_values}
          onSave={async (header_values) => {
            setError(null);
            try {
              await ipc.projectLimitsSet(projectId, { ...limits.data!, header_values });
              limits.reload();
            } catch (e) {
              setError(toIpcError(e));
            }
          }}
        />
      )}
      {attesting && activePolicy && (
        <AttestModal
          grant={attesting}
          policyVersion={activePolicy.version}
          includeCount={activePolicy.policy.include.length}
          onClose={() => setAttesting(null)}
          onDone={() => {
            setAttesting(null);
            refresh();
          }}
        />
      )}
      {recording && (
        <RecordModal
          projectId={projectId}
          onClose={() => setRecording(false)}
          onDone={() => {
            setRecording(false);
            refresh();
          }}
        />
      )}
    </div>
  );
}

function AttestModal({
  grant,
  policyVersion,
  includeCount,
  onClose,
  onDone,
}: {
  grant: AuthorizationGrant;
  policyVersion: string;
  includeCount: number;
  onClose: () => void;
  onDone: () => void;
}) {
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await ipc.grantActivate(grant.id, confirmed);
      onDone();
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <form className="modal" onSubmit={submit} aria-labelledby="attest-title">
        <div className="modal-header">
          <h2 id="attest-title">Attest authorization</h2>
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close" disabled={busy}>
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack" style={{ gap: 14 }}>
          <p className="muted" style={{ fontSize: 13.5 }}>Your statement:</p>
          <blockquote className="card selectable" style={{ margin: 0, padding: 14, fontSize: 13.5 }}>
            {grant.attestation}
          </blockquote>
          <dl className="kv">
            <dt>Basis</dt>
            <dd>{BASIS[grant.basis]}</dd>
            <dt>Policy version</dt>
            <dd className="mono">{policyVersion.slice(0, 16)} ({includeCount} in-scope target{includeCount === 1 ? "" : "s"})</dd>
            <dt>Valid until</dt>
            <dd>{formatUtcDate(grant.valid_until)}</dd>
          </dl>
          <label className="check">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            <span>
              I confirm that I am authorized to test the in-scope targets of this policy version under the rules it contains, until the date
              above. HOUND records this attestation; it cannot verify it for me.
            </span>
          </label>
          {error && (
            <div className="banner banner-red" role="alert" style={{ fontSize: 13 }}>
              {error.fieldErrors[0]?.message ?? error.message}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={!confirmed || busy}>
            Activate authorization
          </button>
        </div>
      </form>
    </div>
  );
}

function RecordModal({ projectId, onClose, onDone }: { projectId: string; onClose: () => void; onDone: () => void }) {
  const [basis, setBasis] = useState<AuthorizationBasis>("bug_bounty_program");
  const [attestation, setAttestation] = useState("");
  const [validUntil, setValidUntil] = useState(isoDateFromToday(30));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<IpcError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await ipc.grantCreate(projectId, { basis, attestation, valid_until: validUntil });
      onDone();
    } catch (err) {
      setError(toIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <form className="modal" onSubmit={submit} aria-labelledby="record-title" noValidate>
        <div className="modal-header">
          <h2 id="record-title">Record authorization</h2>
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close" disabled={busy}>
            <Icon name="x" />
          </button>
        </div>
        <div className="modal-body stack" style={{ gap: 14 }}>
          <div className="field">
            <label htmlFor="rec-basis">Basis of authorization</label>
            <select id="rec-basis" className="select" value={basis} onChange={(e) => setBasis(e.target.value as AuthorizationBasis)}>
              {Object.entries(BASIS).map(([k, l]) => (
                <option key={k} value={k}>
                  {l}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="rec-att">Statement</label>
            <textarea id="rec-att" className="textarea" value={attestation} onChange={(e) => setAttestation(e.target.value)} />
            {error?.field("attestation") && <span className="error">{error.field("attestation")}</span>}
          </div>
          <div className="field">
            <label htmlFor="rec-until">Valid until</label>
            <input id="rec-until" type="date" className="input" value={validUntil} min={isoDateFromToday(0)} max={isoDateFromToday(365)} onChange={(e) => setValidUntil(e.target.value)} />
            {error?.field("valid_until") && <span className="error">{error.field("valid_until")}</span>}
          </div>
          <p className="faint" style={{ fontSize: 12.5 }}>Saved as a draft. You attest and activate it in a separate step.</p>
          {error && !error.fieldErrors.length && (
            <div className="banner banner-red" role="alert">
              {error.message}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            Save draft
          </button>
        </div>
      </form>
    </div>
  );
}

/** Values for headers the policy requires; placeholders must be replaced before any traffic. */
function HeaderValues({
  required,
  values,
  onSave,
}: {
  required: RequiredHeader[];
  values: RequiredHeader[];
  onSave: (v: RequiredHeader[]) => void;
}) {
  const current = (name: string) => values.find((v) => v.name.toLowerCase() === name.toLowerCase())?.value ?? "";
  const [draft, setDraft] = useState<Record<string, string>>(() => Object.fromEntries(required.map((h) => [h.name, current(h.name)])));
  return (
    <div className="stack" style={{ gap: 8, marginTop: 6 }}>
      <label style={{ fontSize: 13, fontWeight: 500 }}>Required headers</label>
      {required.map((h) => {
        const placeholder = /[<>{}[\]]/.test(h.value);
        const filled = current(h.name) !== "";
        return (
          <div key={h.name} className="field">
            <span className="mono" style={{ fontSize: 12 }}>
              {h.name} <span className="faint">(policy: {h.value})</span>
            </span>
            <input
              className="input mono"
              aria-label={`Value for ${h.name}`}
              value={draft[h.name] ?? ""}
              placeholder={placeholder ? "Enter your value" : h.value}
              onChange={(e) => setDraft({ ...draft, [h.name]: e.target.value })}
            />
            {placeholder && !filled && <span className="error">Fill this in — the gateway blocks all traffic until you do.</span>}
          </div>
        );
      })}
      <button
        className="btn"
        style={{ alignSelf: "flex-start" }}
        onClick={() => onSave(Object.entries(draft).filter(([, v]) => v.trim()).map(([name, value]) => ({ name, value: value.trim() })))}
      >
        Save header values
      </button>
    </div>
  );
}
