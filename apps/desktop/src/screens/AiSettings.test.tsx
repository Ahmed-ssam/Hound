import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { AiSettings } from "./AiSettings";

const provider = (id: string, kind: string, enabled: boolean, has_key = false) => ({
  config: { id, kind, label: id, base_url: "https://x", model: null, enabled, data_notice: `${id} notice` },
  has_key,
  needs_key: kind !== "ollama",
});

function viewWith(mode = "disabled") {
  const providers = [provider("ollama", "ollama", true), provider("gemini", "gemini", false, true)];
  return {
    settings: {
      mode,
      providers: providers.map((p) => p.config),
      preferred_provider: "ollama",
      budget: { max_output_tokens_per_task: 4096, max_input_chars_per_task: 60000, max_requests_per_day: 200 },
      cloud_tasks: [],
    },
    providers,
    requests_today: 3,
  };
}

beforeEach(() => {
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string, args?: { settings?: unknown }) => {
    if (cmd === "ai_settings_get") return viewWith();
    if (cmd === "ai_settings_save") return { ...viewWith(), settings: args?.settings };
    if (cmd === "ai_model_advice") return { hardware: { ram_total_bytes: 16e9, cpu_threads: 16, gpus: [] }, installed: [], size_classes: [], local_runtime_reachable: false };
    if (cmd === "ai_usage") return [];
    return null;
  });
});

describe("AiSettings", () => {
  it("saves the selected mode", async () => {
    render(<AiSettings />);
    await userEvent.click(await screen.findByLabelText(/Local only/));
    expect(invoke).toHaveBeenCalledWith("ai_settings_save", { settings: expect.objectContaining({ mode: "local_only" }) });
  });

  it("requires confirmation before enabling a cloud provider", async () => {
    render(<AiSettings />);
    const card = (await screen.findByRole("heading", { name: "gemini" })).closest("section") as HTMLElement;
    await userEvent.click(within(card).getByLabelText("Enabled"));
    expect(invoke).not.toHaveBeenCalledWith("ai_settings_save", expect.anything());
    await userEvent.click(within(card).getByRole("button", { name: "Enable" }));
    expect(invoke).toHaveBeenCalledWith("ai_settings_save", {
      settings: expect.objectContaining({ providers: expect.arrayContaining([expect.objectContaining({ id: "gemini", enabled: true })]) }),
    });
  });

  it("never shows a stored key, only that one exists", async () => {
    render(<AiSettings />);
    const card = (await screen.findByRole("heading", { name: "gemini" })).closest("section") as HTMLElement;
    expect(within(card).getByText("Stored in Windows Credential Manager")).toBeInTheDocument();
    expect(within(card).queryByLabelText("API key")).not.toBeInTheDocument();
  });

  it("explains that hardware estimates are approximate", async () => {
    render(<AiSettings />);
    expect(await screen.findByText(/Estimates only/)).toBeInTheDocument();
    expect(screen.getByText(/Ollama is not reachable/)).toBeInTheDocument();
  });
});
