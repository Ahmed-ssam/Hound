// The only module that talks to the Rust core. Every call is typed with the
// bindings generated from Rust (src/bindings, via ts-rs).
import { invoke } from "@tauri-apps/api/core";
import type { ActivityEntry } from "../bindings/ActivityEntry";
import type { AppInfo } from "../bindings/AppInfo";
import type { AppSettings } from "../bindings/AppSettings";
import type { DashboardSummary } from "../bindings/DashboardSummary";
import type { HoundError } from "../bindings/HoundError";
import type { NewProject } from "../bindings/NewProject";
import type { Project } from "../bindings/Project";
import type { ProjectPatch } from "../bindings/ProjectPatch";
import type { ProjectStatus } from "../bindings/ProjectStatus";
import type { SettingsPatch } from "../bindings/SettingsPatch";
import type { SystemSnapshot } from "../bindings/SystemSnapshot";
import type { ValidationError } from "../bindings/ValidationError";
import type { IngestReport } from "../bindings/IngestReport";
import type { NewPolicySource } from "../bindings/NewPolicySource";
import type { PolicyActivation } from "../bindings/PolicyActivation";
import type { PolicyConflict } from "../bindings/PolicyConflict";
import type { PolicyRule } from "../bindings/PolicyRule";
import type { PolicySource } from "../bindings/PolicySource";
import type { PolicyVersionInfo } from "../bindings/PolicyVersionInfo";
import type { ReviewAction } from "../bindings/ReviewAction";
import type { RuleBody } from "../bindings/RuleBody";
import type { ScopeCheck } from "../bindings/ScopeCheck";
import type { SnapshotText } from "../bindings/SnapshotText";
import type { AiExtractReport } from "../bindings/AiExtractReport";
import type { AiSettings } from "../bindings/AiSettings";
import type { AiSettingsView } from "../bindings/AiSettingsView";
import type { AiUsageEntry } from "../bindings/AiUsageEntry";
import type { ModelAdvice } from "../bindings/ModelAdvice";
import type { ModelTestResult } from "../bindings/ModelTestResult";
import type { ProviderTest } from "../bindings/ProviderTest";
import type { AuditVerification } from "../bindings/AuditVerification";
import type { AuthorizationGrant } from "../bindings/AuthorizationGrant";
import type { DecisionRecord } from "../bindings/DecisionRecord";
import type { NewAuthorizationDraft } from "../bindings/NewAuthorizationDraft";
import type { OperationRequest } from "../bindings/OperationRequest";
import type { ProjectLimits } from "../bindings/ProjectLimits";
import type { DiscoveryRequest } from "../bindings/DiscoveryRequest";
import type { DiscoverySession } from "../bindings/DiscoverySession";
import type { GraphFilter } from "../bindings/GraphFilter";
import type { NodeDetail } from "../bindings/NodeDetail";
import type { SurfaceGraph } from "../bindings/SurfaceGraph";
import type { HuntRequest } from "../bindings/HuntRequest";
import type { HuntTask } from "../bindings/HuntTask";
import type { PlanReport } from "../bindings/PlanReport";
import type { Observation } from "../bindings/Observation";
import type { ExportedReport } from "../bindings/ExportedReport";
import type { Finding } from "../bindings/Finding";
import type { FindingAction } from "../bindings/FindingAction";
import type { FindingDetail } from "../bindings/FindingDetail";
import type { RenderedReport } from "../bindings/RenderedReport";
import type { ReportOptions } from "../bindings/ReportOptions";
import type { SyncReport } from "../bindings/SyncReport";
import type { DraftReport } from "../bindings/DraftReport";
import type { HypothesisReport } from "../bindings/HypothesisReport";

/** Error thrown by every IPC wrapper; carries field errors for forms. */
export class IpcError extends Error {
  readonly kind: HoundError["kind"] | "unavailable";
  readonly fieldErrors: ValidationError[];

  constructor(kind: IpcError["kind"], message: string, fieldErrors: ValidationError[] = []) {
    super(message);
    this.name = "IpcError";
    this.kind = kind;
    this.fieldErrors = fieldErrors;
  }

  /** First error message for a form field, if any. */
  field(name: string): string | undefined {
    return this.fieldErrors.find((e) => e.field === name)?.message;
  }
}

function isHoundError(v: unknown): v is HoundError {
  return typeof v === "object" && v !== null && "kind" in v;
}

export function toIpcError(raw: unknown): IpcError {
  if (raw instanceof IpcError) return raw;
  if (isHoundError(raw)) {
    switch (raw.kind) {
      case "validation":
        return new IpcError("validation", "Please correct the highlighted fields.", raw.detail);
      case "not_found":
        return new IpcError("not_found", `Not found: ${raw.detail}`);
      case "storage":
        return new IpcError("storage", raw.detail);
      case "internal":
        return new IpcError("internal", raw.detail);
    }
  }
  // Not running inside Tauri (e.g. plain browser) or the core did not answer.
  const msg = raw instanceof Error ? raw.message : String(raw);
  return new IpcError("unavailable", `The HOUND core is not reachable (${msg}).`);
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw toIpcError(e);
  }
}

export const ipc = {
  appInfo: () => call<AppInfo>("app_info"),
  dashboardSummary: () => call<DashboardSummary>("dashboard_summary"),
  activityRecent: (limit: number) => call<ActivityEntry[]>("activity_recent", { limit }),
  projectList: (includeArchived: boolean) => call<Project[]>("project_list", { includeArchived }),
  projectGet: (id: string) => call<Project>("project_get", { id }),
  projectCreate: (input: NewProject) => call<Project>("project_create", { input }),
  projectUpdate: (id: string, patch: ProjectPatch) => call<Project>("project_update", { id, patch }),
  projectSetStatus: (id: string, status: ProjectStatus) => call<Project>("project_set_status", { id, status }),
  settingsGet: () => call<AppSettings>("settings_get"),
  settingsUpdate: (patch: SettingsPatch) => call<AppSettings>("settings_update", { patch }),
  systemSnapshot: () => call<SystemSnapshot>("system_snapshot"),

  // Policy Center (Phase 2)
  policySources: (projectId: string) => call<PolicySource[]>("policy_sources", { projectId }),
  policySourceAdd: (input: NewPolicySource) => call<IngestReport>("policy_source_add", { input }),
  policySourceRefresh: (sourceId: string) => call<IngestReport>("policy_source_refresh", { sourceId }),
  policySnapshotText: (snapshotId: string) => call<SnapshotText>("policy_snapshot_text", { snapshotId }),
  policyRules: (projectId: string) => call<PolicyRule[]>("policy_rules", { projectId }),
  policyRuleReview: (ruleId: string, action: ReviewAction) => call<PolicyRule>("policy_rule_review", { ruleId, action }),
  policyRuleAdd: (projectId: string, body: RuleBody) => call<PolicyRule>("policy_rule_add", { projectId, body }),
  policyConflicts: (projectId: string) => call<PolicyConflict[]>("policy_conflicts", { projectId }),
  policyConflictAcknowledge: (conflictId: string, note: string) =>
    call<null>("policy_conflict_acknowledge", { conflictId, note }),
  policyCompile: (projectId: string) => call<PolicyActivation>("policy_compile", { projectId }),
  policyVersions: (projectId: string) => call<PolicyVersionInfo[]>("policy_versions", { projectId }),
  policyScopeCheck: (projectId: string, input: string) => call<ScopeCheck>("policy_scope_check", { projectId, input }),

  // AI (Phase 2)
  aiSettingsGet: () => call<AiSettingsView>("ai_settings_get"),
  aiSettingsSave: (settings: AiSettings) => call<AiSettingsView>("ai_settings_save", { settings }),
  aiKeySet: (providerId: string, key: string) => call<AiSettingsView>("ai_key_set", { providerId, key }),
  aiKeyClear: (providerId: string) => call<AiSettingsView>("ai_key_clear", { providerId }),
  aiProviderTest: (providerId: string) => call<ProviderTest>("ai_provider_test", { providerId }),
  aiModelTest: (providerId: string) => call<ModelTestResult>("ai_model_test", { providerId }),
  aiModelAdvice: () => call<ModelAdvice>("ai_model_advice"),
  aiUsage: (limit: number) => call<AiUsageEntry[]>("ai_usage", { limit }),
  aiPolicyExtract: (snapshotId: string) => call<AiExtractReport>("ai_policy_extract", { snapshotId }),

  // Authorization & enforcement (Phase 3)
  grantsList: (projectId: string) => call<AuthorizationGrant[]>("grants_list", { projectId }),
  grantCreate: (projectId: string, draft: NewAuthorizationDraft) => call<AuthorizationGrant>("grant_create", { projectId, draft }),
  grantActivate: (grantId: string, confirm: boolean) => call<AuthorizationGrant>("grant_activate", { grantId, confirm }),
  grantRevoke: (grantId: string) => call<AuthorizationGrant>("grant_revoke", { grantId }),
  projectLimitsGet: (projectId: string) => call<ProjectLimits>("project_limits_get", { projectId }),
  projectLimitsSet: (projectId: string, limits: ProjectLimits) => call<ProjectLimits>("project_limits_set", { projectId, limits }),
  gatewaySimulate: (op: OperationRequest) => call<DecisionRecord>("gateway_simulate", { op }),
  auditRecent: (projectId: string, limit: number) => call<DecisionRecord[]>("audit_recent", { projectId, limit }),
  auditVerify: () => call<AuditVerification>("audit_verify"),
  killSwitchGet: () => call<boolean>("kill_switch_get"),
  killSwitchSet: (engaged: boolean) => call<boolean>("kill_switch_set", { engaged }),

  // Surface discovery (Phase 4)
  discoveryStart: (req: DiscoveryRequest) => call<null>("discovery_start", { req }),
  discoveryCancel: (projectId: string) => call<boolean>("discovery_cancel", { projectId }),
  discoveryRunning: (projectId: string) => call<boolean>("discovery_running", { projectId }),
  discoverySessions: (projectId: string) => call<DiscoverySession[]>("discovery_sessions", { projectId }),
  surfaceGraph: (projectId: string, filter: GraphFilter) => call<SurfaceGraph>("surface_graph", { projectId, filter }),
  surfaceNode: (nodeId: string) => call<NodeDetail>("surface_node", { nodeId }),

  // Hunt planning and execution (Phase 5)
  huntPlan: (projectId: string) => call<PlanReport>("hunt_plan", { projectId }),
  tasksList: (projectId: string) => call<HuntTask[]>("tasks_list", { projectId }),
  huntStart: (req: HuntRequest) => call<null>("hunt_start", { req }),
  huntCancel: (projectId: string) => call<boolean>("hunt_cancel", { projectId }),
  huntCancelTask: (projectId: string, taskId: string) => call<boolean>("hunt_cancel_task", { projectId, taskId }),
  huntRunning: (projectId: string) => call<string[] | null>("hunt_running", { projectId }),
  observationsList: (projectId: string) => call<Observation[]>("observations_list", { projectId }),
  taskObservations: (taskId: string) => call<Observation[]>("task_observations", { taskId }),
  tasksRerunAnalysis: (projectId: string) => call<number>("tasks_rerun_analysis", { projectId }),
  huntHypotheses: (projectId: string) => call<HypothesisReport>("hunt_hypotheses", { projectId }),

  // Findings and reports (Phase 7)
  findingsSync: (projectId: string) => call<SyncReport>("findings_sync", { projectId }),
  findingsDraftAi: (projectId: string) => call<DraftReport>("findings_draft_ai", { projectId }),
  findingsList: (projectId: string) => call<Finding[]>("findings_list", { projectId }),
  findingDetail: (findingId: string) => call<FindingDetail>("finding_detail", { findingId }),
  findingAction: (findingId: string, action: FindingAction) => call<Finding>("finding_action", { findingId, action }),
  reportPreview: (projectId: string, options: ReportOptions) => call<RenderedReport>("report_preview", { projectId, options }),
  reportExport: (projectId: string, options: ReportOptions) => call<ExportedReport>("report_export", { projectId, options }),
  reportsOpenFolder: () => call<null>("reports_open_folder"),
};
