# HOUND user guide (v0.1.0, pre-alpha)

HOUND helps you investigate web applications **you are explicitly authorized
to test**. It reads the program's policy, turns it into enforceable rules, and
sends every request through an independent gateway that refuses anything
outside that policy and your authorization. It looks for issues with
non-destructive checks only, and reports what it can prove.

> Pre-alpha: everything below works, but it has only been evaluated on lab
> applications written for HOUND (see `research/RESULTS.md`). Review results
> before you rely on them.

## Install

1. Download `HOUND_0.1.0_x64-setup.exe` (per-user, no administrator rights) or
   `HOUND_0.1.0_x64_en-US.msi` (per-machine), plus `SHA256SUMS.txt`.
2. Check the download:
   `Get-FileHash -Algorithm SHA256 .\HOUND_0.1.0_x64-setup.exe` must equal the
   line in `SHA256SUMS.txt`.
3. Run the installer. The builds are **not code-signed yet**, so Windows
   SmartScreen may warn about an unknown publisher; choose "More info → Run
   anyway" only if the checksum matched.
4. HOUND needs the Microsoft Edge WebView2 runtime. Windows 11 has it; on
   Windows 10 the installer installs it if it is missing (internet needed for
   that step).

Your data (projects, evidence, reports, settings) lives in
`%APPDATA%\io.github.hound.desktop\`. Uninstalling HOUND never deletes it;
delete that folder yourself if you want it gone. AI provider keys are stored in
Windows Credential Manager, never in that folder.

## Auto mode (one guided run)

**Auto mode** chains the whole workflow for you. On the **Auto mode** screen:

1. Enter a project name and **paste the program's rules** (scope, exclusions, rate limits). A URL also works, but JavaScript-heavy pages (like Bugcrowd) often give little text, so pasting is more reliable.
2. Press **Read the rules**. HOUND extracts the policy and shows the **in-scope targets**. This screen is your one checkpoint: confirm the targets, set the highest risk tier and rate, tick that you are authorized, and press **Start the run**.
3. HOUND then compiles the policy, records your authorization, discovers the surface, plans and runs the hunt, turns observations into findings and — if you asked — drafts a submission for each verified finding with AI. Every request still goes through the same gateway; nothing is sent before your confirmation.

**AI drafts are advisory.** The model receives only each finding's type, target and request summaries (never response bodies), redacted, and writes a submission you must review and edit before sending. A draft that strays off the finding's target, or that just echoes the prompt, is rejected rather than shown. Draft quality depends on the model: a capable cloud model (Gemini, with the cloud opt-in in AI Settings) writes usable drafts; a small local model may not, and its output is simply skipped. AI never changes a finding's state, severity or verification.

Auto mode does the same work as the manual screens below, so use those when you want to review each step yourself.

## The workflow

| Step | Screen | What you do |
|---|---|---|
| 1 | **Projects** | Create a project for one program. |
| 2 | **Policy Center** | Add the program policy (URL, file or paste). HOUND extracts scope, exclusions, prohibited test types, rate limits and required headers, each with the source sentence. Accept, edit or reject every rule that *widens* scope; then compile and activate. |
| 3 | **Projects → Authorization** | Record your basis (bug bounty program, written contract, own asset, lab), attest, set an end date, and choose the highest risk tier you allow (T1 passive … T3 benign probes). Fill in values for headers the policy requires. Nothing is sent before this is active. |
| 4 | **Surface Explorer** | Run discovery with a page and depth budget. It honours robots.txt, never requests out-of-scope links, and maps forms without submitting them. |
| 5 | **Hunt Control** | Press *Re-plan*. Each task shows why it was chosen (impact, signal, novelty, cost) and why it can or cannot run. Start a hunt with task, time and page budgets. |
| 6 | **Live Investigation** | Watch running tasks and every gateway decision; cancel the hunt or one task at any time. |
| 7 | **Findings** | Review findings. *Verified* means a deterministic rule confirmed it on stored evidence or you did; *strong evidence* still needs your check. Verify or dismiss with a note. |
| 8 | **Reports** | Preview and export Markdown, HTML or JSON; print the HTML preview to PDF. Secrets are removed on export; false positives are never listed. |

### Risk tiers

| Tier | What HOUND does | Allowed when |
|---|---|---|
| T1 passive | GET known in-scope pages; read headers, login forms (never submitted), API responses | active authorization |
| T2 discovery | bounded crawl | active authorization (default limit) |
| T3 benign probes | one GET per parameter with an inert marker or an unresolvable `.invalid` URL | you raise the project limit to T3 |
| T4 controlled validation | not available yet (access-control testing needs two test accounts) | — |
| T5 state-changing | never outside lab projects; no worker exists | — |

POST forms are never submitted. A policy that bans automated scanning blocks all of
HOUND's tasks.

### Safety controls you can rely on

* **Kill switch** (Enforcement screen): stops all traffic immediately.
* **Gateway simulator** (Enforcement): ask "would this request be allowed, and why?"
  without sending anything.
* **Audit log**: every decision is recorded in a hash-chained log; *Verify chain*
  detects tampering.
* Changing the policy or revoking the authorization stops running work before
  its next request.

## AI (optional, off by default)

AI Settings offers three modes: disabled (default), local only (Ollama on this
computer) and local plus cloud (per task, with explicit opt-in). AI may
*propose* policy rules (you still review each one) and, **in lab projects
only**, suggest which parameters deserve a closer look. AI never authorizes a
request, never verifies a finding, and every request still goes through the
gateway. Text is redacted before it leaves HOUND, and every AI request is
logged with its token use.

## Troubleshooting

| Symptom | Fix |
|---|---|
| "Compile and activate a policy first" | Policy Center → compile → activate. |
| Discovery sends nothing | Check the authorization is active, the kill switch is off, required header values are filled, and the target is in scope (use the simulator). |
| Probes are "blocked" | Raise the project's maximum tier to T3 in Projects → Authorization. |
| "AI hypotheses are lab-only" | By design until they are better evaluated. |
| The app shows a database error at start | The data folder may be from a newer HOUND; a backup is taken before every upgrade (`hound.db.bak-*`). |
