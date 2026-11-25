import type { AuthorizationState } from "../bindings/AuthorizationState";

const LABELS: Record<AuthorizationState, { text: string; tone: string; help: string }> = {
  none: { text: "No authorization", tone: "", help: "No authorization statement recorded. Nothing can run." },
  draft: {
    text: "Draft",
    tone: "badge-amber",
    help: "Recorded but not active. Activation (attestation against a compiled policy) arrives in Phase 3. Nothing can run.",
  },
  active: { text: "Active", tone: "badge-cyan", help: "Active authorization." },
  needs_review: { text: "Needs review", tone: "badge-amber", help: "Ambiguous inputs — review required." },
  needs_reattestation: { text: "Re-attest", tone: "badge-amber", help: "Policy scope widened — re-attest." },
  expired: { text: "Expired", tone: "badge-red", help: "Authorization window has ended." },
  revoked: { text: "Revoked", tone: "badge-red", help: "Authorization was revoked." },
};

export function AuthorizationBadge({ state }: { state: AuthorizationState }) {
  const l = LABELS[state];
  return (
    <span className={`badge ${l.tone}`} title={l.help}>
      {l.text}
    </span>
  );
}

export function authorizationHelp(state: AuthorizationState): string {
  return LABELS[state].help;
}
