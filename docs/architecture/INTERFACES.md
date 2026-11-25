# Internal Interfaces

Status: **Phase 0 — draft contracts.** Signatures are normative intent; exact
generics may change during implementation, and any change is recorded here.

## 1. Rust core traits

### 1.1 Shared identifiers (`hound-types`)

All IDs are ULIDs wrapped in newtypes (`ProjectId`, `SessionId`, `TaskId`,
`DecisionId`, `EvidenceId`, `FindingId`, `RuleId`, `GrantId`, `NodeId`, `EdgeId`).
ULIDs sort by time, which keeps SQLite index locality good.

`PolicyVersion` = hex SHA-256 of the canonical JSON of the compiled rule set.

### 1.2 Policy

```rust
pub trait PolicySourceParser: Send + Sync {
    fn supports(&self, media_type: &str) -> bool;
    fn parse(&self, snapshot: &PolicySnapshot) -> Result<ParsedDocument, ParseError>;
}

pub trait RuleExtractor: Send + Sync {
    fn id(&self) -> &'static str;               // "deterministic.scope-list", "ai.policy-v1"
    fn kind(&self) -> ExtractorKind;            // Deterministic | AiAssisted
    async fn extract(&self, doc: &ParsedDocument, ctx: &ExtractCtx)
        -> Result<PolicyProposal, ExtractError>;
}

pub struct PolicyCompiler;
impl PolicyCompiler {
    /// Pure function. Validates, normalizes, rejects unreviewed widening rules.
    pub fn compile(rules: &[ReviewedRule]) -> Result<CompiledPolicy, CompileError>;
}

pub fn detect_conflicts(rules: &[CandidateRule]) -> Vec<PolicyConflict>;
pub fn diff(old: &CompiledPolicy, new: &CompiledPolicy) -> PolicyDiff;
```

### 1.3 Gateway

```rust
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ResolveError>;
}

pub struct Gateway { /* Arc<CompiledPolicy>, grants, buckets, resolver, audit */ }
impl Gateway {
    pub async fn decide(&self, req: &OperationRequest) -> Decision;
    pub fn activate_policy(&self, p: Arc<CompiledPolicy>) -> PolicyDiff;
    pub fn engage_kill_switch(&self, reason: &str);
    pub fn active_version(&self) -> Option<PolicyVersion>;
}

pub enum Decision {
    Allow(Permit),
    Block(DecisionRecord),
    RequireReview(DecisionRecord),
    Suspend { record: DecisionRecord, retry_after: Option<Duration> },
}
```

### 1.4 Egress

```rust
pub struct Egress { /* reqwest client: no redirects, no cookie store, no proxy env */ }
impl Egress {
    pub async fn send(&self, permit: Permit, req: TargetRequest, cancel: &CancellationToken)
        -> Result<CapturedResponse, EgressError>;
}
```

`CapturedResponse` holds status, headers, a size-capped body, timing, the
`decision_id` and a SHA-256 of the raw body.

### 1.5 Workers

```rust
#[async_trait]
pub trait Worker: Send + Sync {
    fn id(&self) -> &'static str;
    fn categories(&self) -> &[TaskCategory];
    fn max_tier(&self) -> RiskTier;
    async fn run(&self, task: &Task, ctx: WorkerCtx) -> Result<WorkerOutput, WorkerError>;
}

pub struct WorkerCtx {
    pub gateway: GatewayHandle,   // decide() only
    pub egress: EgressHandle,     // send(permit, …) only
    pub cancel: CancellationToken,
    pub budget: BudgetHandle,
}

pub struct WorkerOutput {
    pub observations: Vec<Observation>,     // → evidence engine
    pub surface_delta: SurfaceDelta,        // → surface graph (candidates only)
    pub follow_ups: Vec<TaskProposal>,      // → planner (never executed directly)
}
```

Workers cannot add scope: `SurfaceDelta` nodes are recorded with
`authorization = Unknown` until the gateway classifies them, and
`TaskProposal`s go back through the planner and gateway.

### 1.6 Planner

```rust
pub trait Planner {
    fn propose(&self, graph: &SurfaceView, state: &PlannerState) -> Vec<TaskProposal>;
    fn score(&self, p: &TaskProposal, state: &PlannerState) -> ScoredTask; // with Explanation
    fn should_stop(&self, state: &PlannerState) -> Option<StopReason>;
}

pub struct Explanation { pub factors: Vec<(Factor, f32, String)>, pub summary: String }
```

### 1.7 Evidence & verification

```rust
pub trait EvidenceStore {
    fn record(&self, obs: Observation, prov: Provenance) -> Result<EvidenceId>;
    fn attach(&self, finding: FindingId, ev: EvidenceId) -> Result<()>;
}

pub trait VerificationRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn applies_to(&self, f: &Finding) -> bool;
    fn evaluate(&self, f: &Finding, ev: &[Evidence]) -> VerificationOutcome;
}
```

`VerificationOutcome` carries `proposed_state`, `method`, `limitations`,
`confidence`. A transition to `Verified` is legal only if at least one
`VerificationRule` with `kind = Deterministic` returned it.

### 1.8 AI

See [AI_PROVIDERS.md](AI_PROVIDERS.md) for `AiProvider` and `AiTaskRouter`.

## 2. Tauri IPC

Principles: commands are thin; every argument is a typed struct validated with
`serde` + explicit validation; the UI never passes raw SQL, file paths outside
the app data dir, or URLs that bypass the gateway. TypeScript types are
generated from Rust (`ts-rs`) into `apps/desktop/src/bindings/`.

| Command | Phase | Purpose |
|---|---|---|
| `app_info()` | 1 | version, data dir, schema version |
| `project_list()` / `project_get(id)` | 1 | |
| `project_create(NewProject)` / `project_update` / `project_archive` | 1 | |
| `settings_get()` / `settings_update(SettingsPatch)` | 1 | |
| `system_snapshot()` | 1 | CPU/RAM/GPU, for dashboard |
| `policy_source_add(NewPolicySource)` | 2 | |
| `policy_ingest(source_id)` | 2 | fetch/parse/extract → proposal |
| `policy_review(rule_id, ReviewAction)` | 2 | accept / edit / reject |
| `policy_compile_activate(project_id)` | 2 | |
| `grant_attest(NewGrant)` / `grant_revoke(id)` | 3 | |
| `gateway_simulate(OperationRequest)` | 3 | dry-run a decision from the UI |
| `audit_query(AuditFilter)` | 3 | |
| `surface_query(GraphFilter)` | 4 | |
| `session_start/pause/cancel` | 5 | |
| `findings_query`, `finding_transition` | 7 | |
| `report_generate(ReportSpec)` | 7 | |
| `ai_providers_list`, `ai_provider_configure`, `ai_test` | 2 | |

## 3. Events (core → UI)

All events are `{ type, ts, payload }` with ts in RFC 3339.

| Event | Payload |
|---|---|
| `project.changed` | `{ project_id }` |
| `policy.activated` | `{ project_id, version, diff_summary }` |
| `gateway.decision` | `{ decision_id, outcome, target_redacted, rule_ids }` (sampled when high volume) |
| `task.state` | `{ task_id, from, to, reason }` |
| `surface.delta` | `{ added_nodes, added_edges, updated }` (coalesced) |
| `finding.state` | `{ finding_id, from, to }` |
| `resources.tick` | `{ cpu, mem, workers_busy, queue_len, ai_tokens }` (1 Hz) |
| `ai.status` | `{ provider, state: ok|degraded|offline }` |
