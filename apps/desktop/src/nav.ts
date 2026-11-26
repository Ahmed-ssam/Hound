import type { IconName } from "./components/Icon";

export type RouteId =
  | "dashboard"
  | "auto"
  | "projects"
  | "policy"
  | "enforcement"
  | "surface"
  | "hunt"
  | "live"
  | "findings"
  | "reports"
  | "ai"
  | "settings";

export interface RouteDef {
  id: RouteId;
  label: string;
  icon: IconName;
  group: "workspace" | "investigation" | "results" | "system";
  /** Phase in which the screen becomes functional. Screens above the current
   *  build phase render an explicit "not implemented yet" state. */
  phase: number;
  /** What the screen will do, shown on its not-yet-implemented state. */
  summary: string;
  planned: string[];
}

export const BUILD_PHASE = 10;

export const ROUTES: RouteDef[] = [
  { id: "dashboard", label: "Dashboard", icon: "dashboard", group: "workspace", phase: 1, summary: "", planned: [] },
  { id: "auto", label: "Auto mode", icon: "target", group: "workspace", phase: 1, summary: "", planned: [] },
  { id: "projects", label: "Projects", icon: "folder", group: "workspace", phase: 1, summary: "", planned: [] },
  {
    id: "policy",
    label: "Policy Center",
    icon: "shield",
    group: "investigation",
    phase: 2,
    summary: "Turn program policies into reviewable, enforceable rules.",
    planned: [
      "Add policy sources (URL, file, paste) with stored snapshots",
      "Rule extraction with the exact source passage for every rule",
      "Review: accept, edit or reject each rule that widens scope",
      "Conflict detection and policy versioning",
    ],
  },
  {
    id: "enforcement",
    label: "Enforcement",
    icon: "lock",
    group: "investigation",
    phase: 3,
    summary: "",
    planned: [],
  },
  {
    id: "surface",
    label: "Surface Explorer",
    icon: "graph",
    group: "investigation",
    phase: 4,
    summary: "Explore the discovered application surface as a graph.",
    planned: [
      "Bounded, in-scope discovery through the enforcement gateway",
      "Graph of hosts, routes, endpoints, inputs and their relationships",
      "Provenance and authorization status on every node",
    ],
  },
  {
    id: "hunt",
    label: "Hunt Control",
    icon: "target",
    group: "investigation",
    phase: 5,
    summary: "Plan investigations with an explanation for every decision.",
    planned: [
      "Prioritized task plan with dependencies",
      "Why each task was selected, deferred or blocked",
      "Resource and request budgets",
    ],
  },
  {
    id: "live",
    label: "Live Investigation",
    icon: "activity",
    group: "investigation",
    phase: 5,
    summary: "Watch running tasks, workers and enforcement decisions.",
    planned: ["Active tasks and worker status", "Live enforcement decisions (allowed / blocked)", "Cancellation that reaches every worker"],
  },
  {
    id: "findings",
    label: "Findings",
    icon: "bug",
    group: "results",
    phase: 7,
    summary: "Evidence-backed findings with explicit verification states.",
    planned: [
      "States: Verified, Strong Evidence, Suspected, Informational, False Positive, Needs Review, Closed",
      "Evidence trail and verification history for each finding",
      "AI can never mark a finding Verified on its own",
    ],
  },
  {
    id: "reports",
    label: "Reports",
    icon: "file",
    group: "results",
    phase: 7,
    summary: "Professional reports exported as Markdown, HTML, JSON or PDF.",
    planned: ["Finding summaries with evidence", "Remediation guidance", "Secrets scrubbed from every export"],
  },
  {
    id: "ai",
    label: "AI Settings",
    icon: "cpu",
    group: "system",
    phase: 2,
    summary: "Free-first, local-capable, provider-agnostic AI.",
    planned: [
      "Local models through Ollama, with hardware-based recommendations",
      "Gemini free tier and bring-your-own-key providers (opt-in)",
      "Redaction, budgets and a log of every AI request",
    ],
  },
  { id: "settings", label: "Settings", icon: "settings", group: "system", phase: 1, summary: "", planned: [] },
];

export const GROUP_LABELS: Record<RouteDef["group"], string> = {
  workspace: "Workspace",
  investigation: "Investigation",
  results: "Results",
  system: "System",
};

export function routeById(id: RouteId): RouteDef {
  const r = ROUTES.find((x) => x.id === id);
  if (!r) throw new Error(`unknown route ${id}`);
  return r;
}
