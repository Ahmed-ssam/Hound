import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { App } from "./App";
import { SettingsProvider } from "./lib/settings";
import { BUILD_PHASE, ROUTES } from "./nav";

const responses: Record<string, unknown> = {
  app_info: { name: "HOUND", version: "0.1.0", data_dir: "C:/data", schema_version: 1, phase: 1 },
  settings_get: { theme: "dark", reduce_motion: false, log_level: "info", max_workers: 4, default_rps: 2 },
  project_list: [],
  dashboard_summary: { projects_active: 0, projects_archived: 0, sessions_running: 0, findings_open: 0, policies_active: 0, grants_active: 0 },
  activity_recent: [],
  system_snapshot: { os: "Windows", cpu_brand: "CPU", cpu_cores: 8, cpu_usage: 12, mem_total_bytes: 100, mem_used_bytes: 50, process_mem_bytes: 10 },
};

function renderApp() {
  return render(
    <SettingsProvider>
      <App />
    </SettingsProvider>,
  );
}

describe("App", () => {
  beforeEach(() => {
    invoke.mockReset();
    invoke.mockImplementation(async (cmd: string) => responses[cmd]);
  });

  it("starts on the welcome screen and disables Open Project when there are none", async () => {
    renderApp();
    expect(screen.getByRole("button", { name: /New Project/ })).toBeEnabled();
    expect(await screen.findByRole("button", { name: /Open Project/ })).toBeDisabled();
  });

  it("shows an explicit not-implemented state for every future-phase screen", async () => {
    renderApp();
    await userEvent.click(screen.getByRole("button", { name: /Go to dashboard/ }));
    const nav = screen.getByRole("navigation", { name: "Main" });
    for (const r of ROUTES.filter((x) => x.phase > BUILD_PHASE)) {
      await userEvent.click(within(nav).getByRole("button", { name: new RegExp(r.label) }));
      expect(screen.getByRole("heading", { name: "Not implemented yet" })).toBeInTheDocument();
      expect(screen.getByText(`Phase ${r.phase}`)).toBeInTheDocument();
      // No controls on placeholder screens: every button lives in the sidebar.
      const main = screen.getByRole("main");
      expect(within(main).queryAllByRole("button")).toHaveLength(0);
    }
  });

  it("shows real (zero) counts on the dashboard and the empty project state", async () => {
    renderApp();
    await userEvent.click(screen.getByRole("button", { name: /Go to dashboard/ }));
    expect(await screen.findByText("No projects yet")).toBeInTheDocument();
    expect(screen.getByText("Active projects").nextSibling).toHaveTextContent("0");
  });

  it("shows a clear error when the core is unreachable", async () => {
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "dashboard_summary") throw new Error("no tauri");
      return responses[cmd];
    });
    renderApp();
    await userEvent.click(screen.getByRole("button", { name: /Go to dashboard/ }));
    expect(await screen.findByText("HOUND core unavailable")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /Retry/ }).length).toBeGreaterThan(0);
  });
});
