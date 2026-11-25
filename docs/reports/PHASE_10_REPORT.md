# Phase 10 Report — Release

Date: 2026-11-25 · Branch: `phase-1/desktop-foundation` (uncommitted) · Result: **release candidate built; exit criterion pending** (clean-machine test needs Windows 10/11 machines this environment does not have)

Totals: **279 Rust tests, 51 frontend tests**, clippy clean, dependency rules hold for 19 crates.

## Delivered

| Area | What works | Verified by |
|---|---|---|
| Installers | `HOUND_0.1.0_x64-setup.exe` (NSIS, per-user, no admin, 8.2 MB) and `HOUND_0.1.0_x64_en-US.msi` (per-machine, 10.8 MB). Embedded WebView2 bootstrapper (installs the runtime on Windows 10 if missing). Publisher, descriptions and copyright set | release build |
| Checksums and provenance | `scripts/release-artifacts.mjs` → `dist-release/` with `SHA256SUMS.txt` and `provenance.json` (artifact hashes, Cargo.lock / package-lock / config hashes, toolchain versions, git state, build time, `signed: false`) | run |
| Install smoke test | `scripts/smoke-install.ps1`: checksum, silent install into a fresh folder, Start menu entry, window opens and stays up, database, WebView2, silent uninstall and cleanup; JSON report | **11/11 PASS** on this machine |
| MSI | Administrative extraction succeeds (exit 0, app binary inside). A per-machine install needs administrator rights and was not run | partial |
| Release workflow | `.github/workflows/release.yml` (on `v*` tags): every CI check, installers, checksums, the smoke test, **GitHub build-provenance attestations**, and a **draft** pre-release that a person publishes | not run (no remote yet) |
| Clean-machine procedure | `docs/release/CLEAN_MACHINE_TEST.md`: Windows Sandbox configuration and VM steps that run the same script and define a pass | ready |
| Docs | `docs/USER_GUIDE.md`, `docs/release/RELEASE_NOTES.md`, `CHANGELOG.md`, `SECURITY.md` (private vulnerability reporting) | — |
| License | **Apache-2.0** (owner decision, ADR-0007 accepted): `LICENSE`, `NOTICE` (third-party components; logo and hero image excluded); the NSIS installer shows a license page; package metadata updated. Installers rebuilt: setup `13714a24…cf474e6`, MSI `ff1238f9…f918d160` (full hashes in `dist-release/SHA256SUMS.txt`) | smoke test 11/11 again |
| Image rights | The logo and hero image are owned by the project owner (confirmed); NOTICE says they ship with HOUND outside the Apache license, all other rights reserved | — |
| Repository | `main` pushed to github.com/Ahmed-ssam/Hound (author "HOUND contributors", GitHub noreply email); placeholder-only folders from Phase 0 removed in a follow-up commit | — |
| Polish | Footer shows `v0.1.0 · pre-alpha` instead of a development phase; the build-phase constants, which had not been bumped since Phase 7, now match the release | 51 frontend tests |

## Exit criterion: clean-machine install on Windows 10 and 11 — **partly met**

**Update (2026-11-26): the release workflow passed on a clean machine.** Release run #4
for tag `v0.1.0` (`30fd7eb`) passed all 11 smoke checks on GitHub's clean
**Windows Server 2025** runner, then produced attestations and a draft release.
Getting there took three fixes, all found only on the clean runner:

| Run | Result on the clean runner | Fix |
|---|---|---|
| #1 | Database not found 3 s after the window opened; shortcut still present right after uninstall | Checks now wait up to 30 s (`e226063`) |
| #2 | Database still missing after 30 s | **App bug:** Tauri created the window (and WebView2) before HOUND's startup opened the database, so startup could stall behind the webview, and the interface could call the core before its state existed. The window is now created at the end of startup (`b0e3cd9`). Failed checks are now public annotations |
| #3 | Database fixed; Start menu shortcut left after uninstall | The test installed into a custom folder (`/D=`), which Tauri's uninstaller did not match. It now installs into the default per-user location, as users do (`30fd7eb`) |
| #4 | **11/11 PASS**, attested, draft release created | — |

Still not covered: a Windows 10 desktop and a Windows 11 desktop (the runner is a server
edition without an interactive user). The original notes follow.

* This machine is Windows 11 **Home**: Windows Sandbox does not exist on Home,
  there is no VM, and HOUND's own data folder already exists here. The smoke
  test therefore passed on a machine that is not clean (the report says
  `clean_data_folder: false`), and Windows 10 was not tested at all.
* What it takes: run `scripts/smoke-install.ps1` in Windows Sandbox or a fresh VM
  on Windows 10 and Windows 11 (`docs/release/CLEAN_MACHINE_TEST.md`), or let the
  release workflow run it on GitHub's clean Windows runner. That runner is close
  to clean, but it is not a Windows 10 desktop.

## Decisions that are yours (release blockers)

| # | Decision | Why it blocks |
|---|---|---|
| O-4 | Code-signing certificate | Unsigned installers trigger SmartScreen warnings |
| — | Publishing the release | Outward-facing; the workflow only drafts it |

## Notes
* The first release build downloaded the bundler's toolsets (NSIS and WiX 3.14
  from their official release locations, with hash validation by the Tauri bundler).
* The smoke-test report is named after the Windows build, not the computer.
