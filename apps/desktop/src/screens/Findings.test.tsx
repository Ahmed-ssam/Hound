import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: () => Promise.resolve(() => {}) }));

import { Findings } from "./Findings";
import { Reports } from "./Reports";

const PID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const F1 = "01JFINDING0000000000000001";
const finding = (id: string, title: string, state: string, severity: string) => ({
  id, project_id: PID, kind: "redirect.open", title, target: "http://127.0.0.1:8781/go?next", state, severity, confidence: 0.95,
  description: "desc", impact: "impact text", remediation: "fix text", limitations: "Not followed.", created_at: "2026-11-25T00:00:00Z", updated_at: "2026-11-25T00:00:00Z",
});
let data: Record<string, unknown>;

beforeEach(() => {
  invoke.mockReset();
  data = {
    project_list: [{ id: PID, name: "Lab" }],
    findings_list: [finding(F1, "Open redirect through next", "strong_evidence", "high"), finding("01JFINDING0000000000000002", "No security.txt", "informational", "none")],
    finding_detail: {
      finding: finding(F1, "Open redirect through next", "strong_evidence", "high"),
      evidence: [
        {
          evidence: { id: "E1", project_id: PID, task_id: null, observation_id: "O1", decision_id: "01JDECISION00000000ABCDEFGH", evidence_type: "http_exchange", target: "x", summary: "GET /go → HTTP 302", blob_key: "k", redactions: 1, collected_at: "2026-11-25T00:00:00Z" },
          excerpt: "HTTP/1.1 302\nLocation: https://hound-canary.invalid/r/x\n<script>alert(1)</script>",
        },
      ],
      history: [
        { id: "V1", seq: 1, finding_id: F1, from_state: "suspected", to_state: "strong_evidence", method: "R-REFLECT-1@1", method_kind: "deterministic", confidence: 0.8, note: null, limitations: null, actor: "system", created_at: "2026-11-25T00:00:00Z" },
      ],
    },
    finding_action: finding(F1, "Open redirect through next", "verified", "high"),
    findings_sync: { findings_created: 2, evidence_linked: 2, verified: 1, strong_evidence: 1, unchanged: 0 },
    report_preview: { format: "markdown", file_name: "hound-lab.md", content: "# Security assessment: Lab", redactions: 2, findings: 1 },
    report_export: { path: "C:\\data\\reports\\hound-lab.md", redactions: 2, findings: 1 },
  };
  invoke.mockImplementation(async (cmd: string) => data[cmd] ?? null);
});

describe("Findings", () => {
  it("groups findings and shows evidence as text with its gateway decision and rule", async () => {
    render(<Findings projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(within(await screen.findByRole("list", { name: "Strong evidence" })).getByText("Open redirect through next"));
    const panel = await screen.findByLabelText("Finding detail");
    const ev = within(panel).getByLabelText("Evidence exchange");
    expect(ev.textContent).toContain("<script>alert(1)</script>"); // shown as text, never as markup
    expect(ev.querySelector("script")).toBeNull();
    expect(within(panel).getByText("ABCDEFGH")).toBeInTheDocument();
    expect(within(panel).getByText("R-REFLECT-1@1")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Informational" })).toBeInTheDocument();
  });

  it("requires a note to verify manually and records the action", async () => {
    render(<Findings projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(within(await screen.findByRole("list", { name: "Strong evidence" })).getByText("Open redirect through next"));
    await userEvent.click(await screen.findByRole("button", { name: "Verify manually" }));
    const confirm = screen.getByRole("button", { name: /Confirm: Verify manually/ });
    expect(confirm).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/What did you check/), "Followed the Location header by hand");
    await userEvent.click(confirm);
    expect(invoke).toHaveBeenCalledWith("finding_action", { findingId: F1, action: { action: "verify", note: "Followed the Location header by hand" } });
  });

  it("updates findings from observations", async () => {
    render(<Findings projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Update from observations/ }));
    expect(await screen.findByText(/rules verified 1/)).toBeInTheDocument();
  });
});

describe("Reports", () => {
  it("previews and exports with the chosen options", async () => {
    render(<Reports projectId={PID} onSelectProject={() => {}} />);
    await userEvent.selectOptions(await screen.findByLabelText("Format"), "markdown");
    await userEvent.click(screen.getByLabelText(/Include informational/));
    await userEvent.click(screen.getByRole("button", { name: /Preview/ }));
    expect(invoke).toHaveBeenCalledWith("report_preview", { projectId: PID, options: { format: "markdown", include_informational: true, include_unconfirmed: true } });
    expect((await screen.findByLabelText("Report preview")).textContent).toContain("# Security assessment: Lab");
    expect(screen.getByText(/2 secret\(s\) removed/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Export file" }));
    expect(await screen.findByText("C:\\data\\reports\\hound-lab.md")).toBeInTheDocument();
  });

  it("renders HTML previews in a sandbox without scripts", async () => {
    data.report_preview = { format: "html", file_name: "r.html", content: "<html><body><script>parent.x=1</script>Report</body></html>", redactions: 0, findings: 0 };
    render(<Reports projectId={PID} onSelectProject={() => {}} />);
    await userEvent.click(await screen.findByRole("button", { name: /Preview/ }));
    const frame = (await screen.findByTitle("Report preview")) as HTMLIFrameElement;
    expect(frame.getAttribute("sandbox")).toBe("allow-same-origin allow-modals");
    expect(frame.getAttribute("sandbox")).not.toContain("allow-scripts");
    expect(screen.getByRole("button", { name: /Print \/ save as PDF/ })).toBeInTheDocument();
  });
});
