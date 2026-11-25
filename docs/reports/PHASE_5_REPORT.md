# Phase 5 Report — Hunt Planner & Live Investigation

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **complete**

Totals: **224 Rust tests, 42 frontend tests**, clippy clean, dependency rules hold for 13 crates (two new rules: the planner links no gateway, egress or worker; the orchestrator links no AI or policy extraction).

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Task model | Migration 0003 adds a project-scoped `tasks` table with 11 states, dedup keys, and explanation JSON; interrupted tasks are reset at startup | store test |
| `hound-planner` (new, pure) | Proposes tasks from the surface graph: header, auth, API, access-control, redirect and input review, plus discovery from the frontier. Each task gets four explained factors (impact, signal, novelty, cost) and an eligibility check (policy prohibitions → tier limit → T4 review → worker available) | 4 unit tests |
| `hound-orchestrator` (new) | Runs tasks by priority with bounded concurrency (also capped by Settings → max workers), task, time and page budgets, a cancellation tree (whole hunt or one task), and a recorded end state for every task | 4 lab integration tests |
| Discovery | Declares `AutomatedScanning`, so a policy banning it gets no traffic. Records unvisited links as frontier (query values stripped). Supports single-seed crawls. No longer loses the in-flight URL when stopped | 2 new lab tests |
| Desktop | `hunt_plan`, `tasks_list`, `hunt_start`, `hunt_cancel`, `hunt_cancel_task`, `hunt_running` commands and `hunt://event` events. Hunt Control (plan, groups, factor table, "why it can't run") and Live Investigation (running tasks, progress, gateway decisions, resources, event log) | 4 new Vitest tests + E2E |

## Exit criteria — checked in the running app (loopback lab, 400 ms response delay)
* Hunt with 3 concurrent tasks cancelled mid-run: **0 tasks running** 1.1 s after cancel. The lab log stayed at 61 requests afterwards: the 2 requests already in flight finished and nothing new was sent.
* **41 of 41 tasks carry a summary and 4 factors**. Blocked and deferred tasks show the reason they can't run.

## Gaps
| Gap | Plan |
|---|---|
| Only discovery tasks run; the other categories stay deferred | Phase 6 workers |
| T4 "needs review" has no approval UI yet | Phase 6 |
| Hunts are not stored as sessions; their event log lives only while the screen is open | Later |
| Planner weights are hand-set (`planner-v1`) and not evaluated | Phase 9 |
