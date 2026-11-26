import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: () => Promise.resolve(() => {}) }));

import { Auto } from "./Auto";

const PID = "01JAUTOPROJECT00000000000A";
const include = (host: string) => ({
  id: `R-${host}`,
  project_id: PID,
  body: { kind: "scope_include", target: { host, wildcard: false, port: null, path_prefix: null } },
  extractor: "deterministic.v1",
  confidence: 1,
  review_state: "proposed",
  widens_scope: true,
  evidence: [],
  created_at: "2026-11-26T00:00:00Z",
  reviewed_at: null,
});
let data: Record<string, unknown>;

beforeEach(() => {
  invoke.mockReset();
  data = {
    ai_settings_get: { settings: { mode: "disabled", providers: [], preferred_provider: null, budget: {}, cloud_tasks: [] }, providers: [], requests_today: 0 },
    project_create: { id: PID, name: "Example" },
    policy_source_add: { source_id: "S1", snapshot_id: "SNAP1", new_snapshot: true, rules_added: 2, rules_auto_accepted: 1, rules_unchanged: 0, conflicts: 0, warnings: [] },
    policy_rules: [include("app.example.com")],
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("Auto mode", () => {
  it("reads the rules, shows the scope to confirm, and gates the run on authorization", async () => {
    render(<Auto onGoFindings={() => {}} onGoReports={() => {}} />);
    await userEvent.type(screen.getByLabelText("Project / program name"), "Example");
    await userEvent.type(screen.getByLabelText("Scope and rules"), "In scope: https://app.example.com");
    await userEvent.click(screen.getByRole("button", { name: /Read the rules/ }));

    const list = await screen.findByRole("list", { name: "In scope" });
    expect(within(list).getByText("app.example.com")).toBeInTheDocument();
    expect(invoke).toHaveBeenCalledWith("policy_source_add", expect.objectContaining({ input: expect.objectContaining({ kind: "paste" }) }));

    const start = screen.getByRole("button", { name: /Start the run/ });
    expect(start).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox", { name: /I am authorized/ }));
    expect(start).toBeEnabled();
  });

  it("requires a project name", async () => {
    render(<Auto onGoFindings={() => {}} onGoReports={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: /Read the rules/ }));
    expect(await screen.findByText(/Give the project a name/)).toBeInTheDocument();
    expect(invoke).not.toHaveBeenCalledWith("project_create", expect.anything());
  });
});
