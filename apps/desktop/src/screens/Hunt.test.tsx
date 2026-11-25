import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));
let emit: ((ev: { payload: unknown }) => void) | null = null;
vi.mock("@tauri-apps/api/event", () => ({
  listen: (_: string, cb: (ev: { payload: unknown }) => void) => {
    emit = cb;
    return Promise.resolve(() => {});
  },
}));

import { HuntControl, LiveInvestigation } from "./Hunt";

const PID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const factors = [
  { name: "impact", value: 0.45, weight: 0.45, note: "unexplored surface may hide the rest" },
  { name: "signal", value: 0.6, weight: 0.35, note: "queued when the last crawl's page budget ran out" },
  { name: "novelty", value: 1, weight: 0.2, note: "no similar work done on this host yet" },
  { name: "cost", value: 0.4, weight: -0.25, note: "risk tier T2 (Discovery)" },
];
const task = (id: string, category: string, label: string, state: string, priority: number, eligibility: string | null = null) => ({
  id, project_id: PID, session_id: null, category, tier: category === "access_control" ? "controlled_validation" : "discovery",
  target_node: null, target_label: label, state, priority, est_cost: 0.4,
  explanation: { summary: `Continue discovery from ${label}.`, factors, eligibility },
  provenance: "planner", policy_version: "v1", result: null,
  created_at: "2026-11-25T00:00:00Z", updated_at: "2026-11-25T00:00:00Z", started_at: null, ended_at: null,
});
let data: Record<string, unknown>;

beforeEach(() => {
  invoke.mockReset();
  emit = null;
  data = {
    project_list: [{ id: PID, name: "Lab" }],
    hunt_running: null,
    tasks_list: [
      task("T1", "discovery", "http://127.0.0.1:8781/s1", "eligible", 0.48),
      task("T2", "access_control", "http://127.0.0.1:8781/orders?id", "blocked", 0.6, "Tier T4 is above this project's limit (T2)."),
      task("T3", "header_review", "127.0.0.1:8781", "deferred", 0.2, "No worker can run this category yet (passive analysis workers arrive in Phase 6)."),
    ],
    hunt_plan: { added: 3, updated: 0, eligible: 1, blocked: 1, deferred: 1, policy_version: "v1" },
    audit_recent: [],
    system_snapshot: { os: "Windows", cpu_brand: "x", cpu_cores: 8, cpu_usage: 12, mem_total_bytes: 1, mem_used_bytes: 1, process_mem_bytes: 104857600 },
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("HuntControl", () => {
  it("groups tasks and explains priority and eligibility", async () => {
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    const blocked = await screen.findByRole("list", { name: "Blocked" });
    await userEvent.click(within(blocked).getByText("Access control"));
    const panel = screen.getByLabelText("Task detail");
    expect(within(panel).getByText(/Why it can't run/)).toBeInTheDocument();
    expect(within(panel).getByText(/above this project's limit/)).toBeInTheDocument();
    const table = within(panel).getByRole("table", { name: "Priority factors" });
    expect(within(table).getByText("impact")).toBeInTheDocument();
    expect(within(table).getByText("-0.100")).toBeInTheDocument(); // cost contribution 0.4 × -0.25
    expect(screen.getByRole("list", { name: "Deferred" })).toBeInTheDocument();
  });

  it("re-plans and starts a hunt with the chosen budgets", async () => {
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Re-plan/ }));
    expect(await screen.findByText(/3 new, 0 updated/)).toBeInTheDocument();
    const conc = screen.getByLabelText("Concurrent tasks");
    await userEvent.clear(conc);
    await userEvent.type(conc, "3");
    await userEvent.click(screen.getByRole("button", { name: /Start hunt \(1 eligible\)/ }));
    expect(invoke).toHaveBeenCalledWith("hunt_start", {
      req: { project_id: PID, max_tasks: 20, concurrency: 3, time_limit_secs: 600, pages_per_task: 25 },
    });
    expect(await screen.findByRole("button", { name: "Cancel hunt" })).toBeInTheDocument();
  });

  it("disables starting when nothing is eligible", async () => {
    data.tasks_list = [];
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    expect(await screen.findByText("No tasks planned yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start hunt/ })).toBeDisabled();
  });
});

const obs = (id: string, kind: string, severity: string, title: string, target: string, excerpt: string | null = null) => ({
  id, project_id: PID, task_id: "T4", node_id: null, kind, severity, title, detail: `${title} detail`, target,
  evidence: { decision_ids: ["01JDECISION00000000ABCDEFGH"], status: 302, response_sha256: "x", excerpt },
  first_seen: "2026-11-25T00:00:00Z", last_seen: "2026-11-25T00:00:00Z",
});

describe("Observations", () => {
  it("lists observations by severity with evidence and the gateway decision", async () => {
    data.observations_list = [
      obs("O1", "redirect.open", "high", "Open redirect through next", "http://127.0.0.1:8781/go?next", "Location: https://hound-canary.invalid/r/x"),
      obs("O2", "header.nosniff_missing", "info", "No X-Content-Type-Options: nosniff", "127.0.0.1:8781"),
    ];
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: "Observations" }));
    const list = await screen.findByRole("list", { name: "Observations" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    await userEvent.click(within(list).getByText("Open redirect through next"));
    expect(within(list).getByText(/Location: https:\/\/hound-canary.invalid/)).toBeInTheDocument();
    expect(within(list).getByText("ABCDEFGH")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Minimum severity"), "medium");
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
  });

  it("shows a task's own observations in its detail panel", async () => {
    data.tasks_list = [{ ...task("T4", "redirect_handling", "http://127.0.0.1:8781/go?next", "succeeded", 0.5), tier: "benign_probe" }];
    data.task_observations = [obs("O1", "redirect.open", "high", "Open redirect through next", "http://127.0.0.1:8781/go?next")];
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    await userEvent.click(within(await screen.findByRole("list", { name: "Done" })).getByText("Redirect / URL handling"));
    const own = await screen.findByRole("list", { name: "Task observations" });
    expect(within(own).getByText("Open redirect through next")).toBeInTheDocument();
    expect(invoke).toHaveBeenCalledWith("task_observations", { taskId: "T4" });
  });
});

describe("LiveInvestigation", () => {
  it("shows running tasks with progress and cancels them", async () => {
    data.hunt_running = ["T1"];
    data.tasks_list = [{ ...task("T1", "discovery", "http://127.0.0.1:8781/s1", "running", 0.48) }];
    data.audit_recent = [
      { id: "D1", project_id: PID, outcome: "allow", step: "allow", explanation: "ok", policy_version: "v1", grant_id: "g", rule_ids: [], target: "http://127.0.0.1:8781/s1", method: "GET", tier: "discovery", categories: ["automated_scanning"], dry_run: false, redirect_from: null, pinned_addr: "127.0.0.1:8781", restrictions: null, wait_ms: null, decided_at: "2026-11-25T00:00:00Z" },
    ];
    render(<LiveInvestigation projectId={PID} onSelectProject={() => {}} />);
    const list = await screen.findByRole("list", { name: "Running tasks" });
    expect(within(list).getByText("http://127.0.0.1:8781/s1")).toBeInTheDocument();
    await act(async () => {
      emit?.({ payload: { project_id: PID, error: null, event: { type: "task_progress", task_id: "T1", fetched: 4, allowed: 5, denied: 1, current_url: "http://127.0.0.1:8781/s1/a" } } });
    });
    expect(within(list).getByText("fetched 4")).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "Gateway decisions" })).toBeInTheDocument();

    await userEvent.click(within(list).getByRole("button", { name: /Cancel task/ }));
    expect(invoke).toHaveBeenCalledWith("hunt_cancel_task", { projectId: PID, taskId: "T1" });
    await userEvent.click(screen.getByRole("button", { name: "Cancel hunt" }));
    expect(invoke).toHaveBeenCalledWith("hunt_cancel", { projectId: PID });

    await act(async () => {
      emit?.({ payload: { project_id: PID, error: null, event: { type: "finished", stop: "cancelled", note: "Cancelled by the user.", stats: { started: 1, succeeded: 0, failed: 0, cancelled: 1, running: 0, remaining: 0, pages_fetched: 4 } } } });
    });
    expect(screen.getByText(/Hunt finished — Cancelled by the user./)).toBeInTheDocument();
    expect(screen.getByText("Idle")).toBeInTheDocument();
  });
});

describe("AI hypotheses", () => {
  it("asks the model, shows accepted and rejected hypotheses, and marks AI tasks", async () => {
    data.hunt_hypotheses = {
      model: "qwen3:4b",
      endpoints_shown: 12,
      accepted: 2,
      added: 2,
      eligible: 2,
      rejected: [{ endpoint_ref: "E99", reason: "unknown endpoint ref" }],
      redactions: 0,
    };
    data.tasks_list = [
      { ...task("T9", "redirect_handling", "http://127.0.0.1:8781/out?dest_page", "eligible", 0.5), provenance: "ai_suggestion", tier: "benign_probe", params: ["dest_page"] },
    ];
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Ask AI for hypotheses/ }));
    expect(invoke).toHaveBeenCalledWith("hunt_hypotheses", { projectId: PID });
    const result = await screen.findByLabelText("Hypothesis result");
    expect(within(result).getByText(/2 accepted \(2 eligible\), 1 rejected/)).toBeInTheDocument();
    expect(within(result).getByText(/unknown endpoint ref/)).toBeInTheDocument();
    const ready = await screen.findByRole("list", { name: "Ready to run" });
    expect(within(ready).getByText("AI")).toBeInTheDocument();
    await userEvent.click(within(ready).getByText("Redirect / URL handling"));
    expect(screen.getByText(/AI hypothesis \(unverified suggestion/)).toBeInTheDocument();
  });

  it("shows the lab-only refusal", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "hunt_hypotheses") throw { kind: "validation", detail: [{ field: "project_id", message: "AI hypotheses are lab-only until they have been evaluated (Suite L)" }] };
      return data[cmd] ?? null;
    });
    render(<HuntControl projectId={PID} onSelectProject={() => {}} onOpenLive={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Ask AI for hypotheses/ }));
    expect(await screen.findByText(/lab-only/)).toBeInTheDocument();
  });
});
