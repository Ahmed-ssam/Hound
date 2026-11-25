# Phase 1 Report — Desktop Foundation

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` · Result: **complete**

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Cargo workspace | 4 crates, pinned stable toolchain, ts-rs export dir | `cargo clippy --workspace --all-targets -D warnings` clean |
| `hound-types` | IDs (ULID), validation for projects/authorization/settings, TS bindings for 18 types | 17 unit tests |
| `hound-store` | SQLite (bundled, WAL, FK on), checksummed migrations, refuse newer schema, pre-migration backup, projects CRUD + archive, **draft-only** authorization grants, settings, activity log, dashboard counts | 27 unit tests, incl. DB-level "AI-only can't verify" and "one active policy per project" |
| `hound-sysinfo` | CPU %, RAM, HOUND process memory, OS | 1 test |
| Tauri shell | 11 typed IPC commands, id validation, strict CSP, capability = `core:default` only, DB-unavailable reported (not crashed) | Driven end-to-end in the running app |
| React UI | Welcome (owner's key visual), sidebar, Dashboard (real counts + live system), Projects (create/edit/archive/restore, filters), Settings (theme dark/light, reduce motion, log level, limits, About), honest "Not implemented — Phase N" screens for 7 future modules | 17 Vitest tests + manual E2E |
| CI | fmt, dependency boundaries, clippy, tests, binding drift, Vitest, npm audit (Windows runner) | Workflow written; **not yet run on GitHub** (no remote) |
| Brand | App icon set generated from the supplied logo; eye/back-line junction corrected to match the original | Visual check |

## End-to-end check in the real app

Using WebView2's local debugging port, the running app was driven through:
1. Welcome → "Open Project" correctly disabled with 0 projects (count from SQLite).
2. Create project with empty name → Rust validation error shown on the field.
3. Program URL `javascript:alert(1)` → rejected by Rust validation.
4. Valid project + authorization statement → saved; authorization shows **Draft**, "Nothing can run".
5. Dashboard counts update (1 active project); activity log entry shown.
6. Settings → Light theme applied and persisted; `max_workers = 99` rejected, stored value unchanged.
7. `project_get("../../etc/passwd")` over IPC → `Invalid identifier.`

A bug found this way was fixed: authorization end dates displayed one day late in time zones east of UTC.

## Decisions made in this phase

* ADR-0009 amended: no Zustand/TanStack Query — a 40-line `useAsync` hook and one settings context cover Phase 1 with fewer dependencies.
* Logging goes to stderr only in Phase 1; file logging with rotation comes with the audit work in Phase 3.
* Policy sources are not collected in the project form (Phase 2 owns them); the form says so.

## Not done / known limitations

* Installer (NSIS/MSI) not built — bundling downloads WiX/NSIS and belongs to Phase 10. A release executable was built without bundling (`target/release/hound-desktop.exe`, 11.8 MB, 8 min cold build).
* GPU/VRAM detection deferred to Phase 2 (local-model compatibility).
* Upgrade backup path (`.bak-vN`) is implemented but only testable once a second migration exists.
* CI has not run on GitHub yet.
* Settings: an invalid number resets the field to the stored value (the error banner explains why) instead of keeping the typed value.
