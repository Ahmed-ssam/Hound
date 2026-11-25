import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));
let progress: ((ev: { payload: unknown }) => void) | null = null;
vi.mock("@tauri-apps/api/event", () => ({
  listen: (_: string, cb: (ev: { payload: unknown }) => void) => {
    progress = cb;
    return Promise.resolve(() => {});
  },
}));

import { SurfaceExplorer } from "./SurfaceExplorer";

const PID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const node = (id: string, kind: string, label: string, authz: string, attrs = {}) => ({
  id, project_id: PID, kind, canonical_key: label, label, attrs, authz, first_seen: "2026-11-25T00:00:00Z", last_seen: "2026-11-25T00:00:00Z", provenance: { source: "discovery" },
});
let data: Record<string, unknown>;

beforeEach(() => {
  invoke.mockReset();
  progress = null;
  data = {
    project_list: [{ id: PID, name: "Lab" }],
    discovery_running: false,
    discovery_sessions: [],
    surface_graph: {
      nodes: [node("N1", "endpoint", "http://127.0.0.1:8080/a", "in_scope", { status: 200 }), node("N2", "endpoint", "http://evil.example/", "out_of_scope", { not_requested: "not covered by any in-scope rule" })],
      edges: [],
      total_nodes: 2,
      truncated: false,
    },
    surface_node: {
      node: node("N2", "endpoint", "http://evil.example/", "out_of_scope", { not_requested: "not covered by any in-scope rule" }),
      incoming: [],
      outgoing: [],
    },
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("SurfaceExplorer", () => {
  it("starts discovery with the chosen budgets and shows live progress", async () => {
    render(<SurfaceExplorer projectId={PID} onSelectProject={() => {}} />);
    const pages = await screen.findByLabelText("Max pages");
    await userEvent.clear(pages);
    await userEvent.type(pages, "25");
    await userEvent.click(screen.getByRole("button", { name: /Start discovery/ }));
    expect(invoke).toHaveBeenCalledWith("discovery_start", { req: expect.objectContaining({ project_id: PID, max_pages: 25, max_depth: 3, seeds: [] }) });
    expect(await screen.findByRole("button", { name: "Cancel discovery" })).toBeInTheDocument();

    act(() => progress?.({ payload: { project_id: PID, done: false, session: null, error: null, stats: { fetched: 4, allowed: 5, denied: 1, out_of_scope_links: 2, robots_skipped: 1, queued: 3, decisions: 6, errors: 0, nodes_added: 9, edges_added: 8, current_url: "http://127.0.0.1:8080/a" } } }));
    expect(screen.getByText("http://127.0.0.1:8080/a", { selector: "dd" })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Cancel discovery" }));
    expect(invoke).toHaveBeenCalledWith("discovery_cancel", { projectId: PID });
  });

  it("lists nodes with their scope status and explains why a node was not requested", async () => {
    render(<SurfaceExplorer projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: "List" }));
    expect(within(screen.getByRole("list")).getByText("Out of scope")).toBeInTheDocument();
    await userEvent.click(screen.getByText("http://evil.example/"));
    expect(await screen.findByText("not covered by any in-scope rule")).toBeInTheDocument();
  });

  it("filters by authorization status", async () => {
    render(<SurfaceExplorer projectId={PID} onSelectProject={() => {}} />);
    await userEvent.selectOptions(await screen.findByLabelText("Authorization filter"), "out_of_scope");
    expect(invoke).toHaveBeenCalledWith("surface_graph", { projectId: PID, filter: expect.objectContaining({ authz: ["out_of_scope"] }) });
  });
});
