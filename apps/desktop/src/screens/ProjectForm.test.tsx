import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { ProjectForm } from "./ProjectForm";

const saved = {
  id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
  name: "Acme",
  program_name: null,
  program_url: null,
  platform: null,
  notes: null,
  status: "active",
  authorization: { grant_id: null, state: "none", basis: null, valid_until: null },
  created_at: "2026-11-25T00:00:00.000Z",
  updated_at: "2026-11-25T00:00:00.000Z",
};

describe("ProjectForm", () => {
  beforeEach(() => invoke.mockReset());

  it("creates a project without authorization by default", async () => {
    invoke.mockResolvedValueOnce(saved);
    const onSaved = vi.fn();
    render(<ProjectForm onClose={() => {}} onSaved={onSaved} />);
    await userEvent.type(screen.getByLabelText(/Project name/), "Acme");
    await userEvent.click(screen.getByRole("button", { name: "Create project" }));

    expect(invoke).toHaveBeenCalledWith("project_create", {
      input: expect.objectContaining({ name: "Acme", authorization: null, program_url: null }),
    });
    expect(onSaved).toHaveBeenCalledWith(saved);
  });

  it("sends the authorization statement only when the user opts in", async () => {
    invoke.mockResolvedValueOnce(saved);
    render(<ProjectForm onClose={() => {}} onSaved={() => {}} />);
    await userEvent.type(screen.getByLabelText(/Project name/), "Acme");
    await userEvent.click(screen.getByLabelText(/Record my authorization statement/));
    await userEvent.selectOptions(screen.getByLabelText("Basis of authorization"), "lab");
    await userEvent.type(screen.getByLabelText("Statement"), "Local lab with synthetic data only");
    await userEvent.click(screen.getByRole("button", { name: "Create project" }));

    const input = invoke.mock.calls[0]?.[1]?.input;
    expect(input.authorization).toMatchObject({ basis: "lab", attestation: "Local lab with synthetic data only" });
    expect(input.authorization.valid_until).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("shows field errors returned by the core and keeps the form open", async () => {
    invoke.mockRejectedValueOnce({ kind: "validation", detail: [{ field: "name", message: "Project name is required." }] });
    const onSaved = vi.fn();
    render(<ProjectForm onClose={() => {}} onSaved={onSaved} />);
    await userEvent.click(screen.getByRole("button", { name: "Create project" }));

    expect(await screen.findByText("Project name is required.")).toBeInTheDocument();
    expect(screen.getByLabelText(/Project name/)).toHaveAttribute("aria-invalid", "true");
    expect(onSaved).not.toHaveBeenCalled();
  });

  it("edits an existing project without offering authorization", async () => {
    invoke.mockResolvedValueOnce({ ...saved, name: "Acme 2" });
    render(<ProjectForm project={saved as never} onClose={() => {}} onSaved={() => {}} />);
    expect(screen.queryByLabelText(/Record my authorization statement/)).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/Project name/), " 2");
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(invoke).toHaveBeenCalledWith("project_update", {
      id: saved.id,
      patch: expect.objectContaining({ name: "Acme 2" }),
    });
  });
});
