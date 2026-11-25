import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { PolicyCenter } from "./PolicyCenter";
import { sliceChars, targetText } from "../lib/policy";

const PID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const target = (host: string, wildcard = false) => ({ host, wildcard, port: null, path_prefix: null });
const rule = (id: string, body: object, state: string) => ({
  id,
  project_id: PID,
  body,
  extractor: "deterministic.v1",
  confidence: 0.8,
  review_state: state,
  widens_scope: (body as { kind: string }).kind === "scope_include",
  evidence: [{ snapshot_id: "S", span_start: 0, span_end: 5, passage: "x" }],
  created_at: "2026-11-25T00:00:00Z",
  reviewed_at: null,
});

let data: Record<string, unknown>;

beforeEach(() => {
  invoke.mockReset();
  data = {
    project_list: [{ id: PID, name: "Acme", authorization: { state: "none" } }],
    policy_sources: [],
    policy_rules: [
      rule("R1", { kind: "scope_include", target: target("api.acme.com", true) }, "proposed"),
      rule("R2", { kind: "scope_exclude", target: target("blog.acme.com") }, "accepted"),
    ],
    policy_conflicts: [],
    policy_versions: [],
    ai_settings_get: { settings: { mode: "disabled" }, providers: [], requests_today: 0 },
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("PolicyCenter", () => {
  it("shows rules needing review and sends an accept action", async () => {
    render(<PolicyCenter projectId={PID} onSelectProject={() => {}} />);
    expect(await screen.findByText("*.api.acme.com")).toBeInTheDocument();
    expect(screen.getByText("1 need review")).toBeInTheDocument();
    const row = screen.getByText("*.api.acme.com").closest('[role="listitem"]') as HTMLElement;
    await userEvent.click(within(row).getByRole("button", { name: "Accept" }));
    expect(invoke).toHaveBeenCalledWith("policy_rule_review", { ruleId: "R1", action: { action: "accept" } });
  });

  it("blocks compilation while a blocking conflict exists", async () => {
    data.policy_conflicts = [
      { id: "C1", kind: "include_exclude_same_target", severity: "blocking", rule_ids: ["R1", "R2"], description: "Listed both ways.", resolution: null, created_at: "n" },
    ];
    render(<PolicyCenter projectId={PID} onSelectProject={() => {}} />);
    expect(await screen.findByText("Listed both ways.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Compile & activate" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Acknowledge" })).not.toBeInTheDocument();
  });

  it("disables AI analysis when AI is off", async () => {
    data.policy_sources = [
      { id: "SRC", project_id: PID, kind: "paste", location: null, label: "Scope", created_at: "n", snapshot_count: 1, latest: { id: "SNAP", content_hash: "h", media_type: "text/plain", title: null, fetched_at: "2026-11-25T00:00:00Z", text_chars: 10, final_url: null } },
    ];
    render(<PolicyCenter projectId={PID} onSelectProject={() => {}} />);
    const btn = await screen.findByRole("button", { name: "Analyze with AI" });
    expect(btn).toBeDisabled();
  });
});

describe("policy helpers", () => {
  it("slices by code points so evidence spans line up with Rust char offsets", () => {
    const [before, hit] = sliceChars("😀 Außer: blog.acme.com", 9, 22);
    expect(before).toBe("😀 Außer: ");
    expect(hit).toBe("blog.acme.com");
  });

  it("formats targets", () => {
    expect(targetText({ host: "acme.com", wildcard: true, port: 8443, path_prefix: "/api" })).toBe("*.acme.com:8443/api");
  });
});
