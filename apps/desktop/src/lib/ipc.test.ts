import { describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { ipc, IpcError, toIpcError } from "./ipc";

describe("toIpcError", () => {
  it("maps validation errors with field lookup", () => {
    const e = toIpcError({ kind: "validation", detail: [{ field: "name", message: "Project name is required." }] });
    expect(e.kind).toBe("validation");
    expect(e.field("name")).toBe("Project name is required.");
    expect(e.field("other")).toBeUndefined();
  });

  it("maps storage and not_found", () => {
    expect(toIpcError({ kind: "storage", detail: "disk full" }).message).toBe("disk full");
    expect(toIpcError({ kind: "not_found", detail: "project x" }).kind).toBe("not_found");
  });

  it("treats anything else as core unavailable", () => {
    const e = toIpcError(new Error("window.__TAURI_INTERNALS__ is undefined"));
    expect(e).toBeInstanceOf(IpcError);
    expect(e.kind).toBe("unavailable");
  });
});

describe("ipc wrappers", () => {
  it("pass camelCase args to Rust commands", async () => {
    invoke.mockResolvedValueOnce([]);
    await ipc.projectList(true);
    expect(invoke).toHaveBeenCalledWith("project_list", { includeArchived: true });
  });

  it("throw IpcError on rejection", async () => {
    invoke.mockRejectedValueOnce({ kind: "internal", detail: "boom" });
    await expect(ipc.appInfo()).rejects.toMatchObject({ kind: "internal", message: "boom" });
  });
});
