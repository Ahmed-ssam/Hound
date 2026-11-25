import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { AuthorizationPanel } from "./AuthorizationPanel";
import { Enforcement } from "./Enforcement";

const PID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const grant = (state: string) => ({
  id: "01JGRANT00000000000000000A",
  project_id: PID,
  state,
  basis: "bug_bounty_program",
  attestation: "Enrolled in the public program",
  policy_version: state === "active" ? "abcdef0123456789" : null,
  valid_from: "2026-11-25T00:00:00Z",
  valid_until: "2026-12-25T23:59:59.999Z",
  created_at: "2026-11-25T00:00:00Z",
  updated_at: "2026-11-25T00:00:00Z",
});
const version = { version: "abcdef0123456789abcd", project_id: PID, is_active: true, created_at: "n", activated_at: "n", parent: null, policy: { include: [{}], exclude: [], prohibited: [], max_rps: null, required_headers: [], rule_ids: [], schema: 1 } };

let data: Record<string, unknown>;
beforeEach(() => {
  invoke.mockReset();
  data = {
    project_list: [{ id: PID, name: "Acme" }],
    grants_list: [grant("draft")],
    project_limits_get: { max_tier: "discovery", daily_request_budget: 2000 },
    policy_versions: [version],
    audit_recent: [],
    kill_switch_get: false,
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("AuthorizationPanel", () => {
  it("activates only after the attestation is explicitly confirmed", async () => {
    render(<AuthorizationPanel projectId={PID} onChanged={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Attest & activate/ }));
    const dialog = screen.getByRole("heading", { name: "Attest authorization" }).closest("form") as HTMLElement;
    const submit = within(dialog).getByRole("button", { name: "Activate authorization" });
    expect(submit).toBeDisabled();
    await userEvent.click(within(dialog).getByRole("checkbox"));
    await userEvent.click(submit);
    expect(invoke).toHaveBeenCalledWith("grant_activate", { grantId: grant("draft").id, confirm: true });
  });

  it("cannot activate before a policy is compiled", async () => {
    data.policy_versions = [];
    render(<AuthorizationPanel projectId={PID} onChanged={() => {}} />);
    expect(await screen.findByRole("button", { name: /Attest & activate/ })).toBeDisabled();
    expect(screen.getByText(/compile one in the Policy Center first/)).toBeInTheDocument();
  });

  it("offers revoke for an active authorization and a new record after expiry", async () => {
    data.grants_list = [grant("active")];
    const { unmount } = render(<AuthorizationPanel projectId={PID} onChanged={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    expect(invoke).toHaveBeenCalledWith("grant_revoke", { grantId: grant("active").id });
    unmount();
    data.grants_list = [grant("expired")];
    render(<AuthorizationPanel projectId={PID} onChanged={() => {}} />);
    expect(await screen.findByRole("button", { name: /Record authorization/ })).toBeInTheDocument();
  });
});

describe("Enforcement", () => {
  it("always sends simulations as dry runs and shows the decision", async () => {
    data.gateway_simulate = {
      id: "D1", project_id: PID, outcome: "block", step: "host_scope", explanation: "evil.example is not covered by any in-scope rule.",
      policy_version: "v", grant_id: null, rule_ids: [], target: "https://evil.example/", method: "GET", tier: "passive_fetch",
      categories: [], dry_run: true, redirect_from: null, pinned_addr: null, restrictions: null, wait_ms: null, decided_at: "2026-11-25T00:00:00Z",
    };
    render(<Enforcement projectId={PID} onSelectProject={() => {}} />);
    await userEvent.type(await screen.findByLabelText("URL"), "https://evil.example/");
    await userEvent.click(screen.getByRole("button", { name: "Ask the gateway" }));
    expect(invoke).toHaveBeenCalledWith("gateway_simulate", { op: expect.objectContaining({ url: "https://evil.example/", dry_run: true }) });
    expect(await screen.findByText(/not covered by any in-scope rule/)).toBeInTheDocument();
    expect(screen.getAllByText("Block").length).toBeGreaterThan(0);
  });

  it("reports a broken audit chain clearly", async () => {
    data.audit_verify = { ok: false, rows_checked: 3, first_bad_seq: 4, message: "hash mismatch: the row or an earlier row was modified" };
    render(<Enforcement projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Verify chain/ }));
    expect(await screen.findByText(/Tampering detected at entry 4/)).toBeInTheDocument();
  });

  it("toggles the kill switch", async () => {
    data.kill_switch_set = true;
    render(<Enforcement projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: "Stop all target traffic" }));
    expect(invoke).toHaveBeenCalledWith("kill_switch_set", { engaged: true });
    expect(await screen.findByText("Engaged")).toBeInTheDocument();
  });
});
