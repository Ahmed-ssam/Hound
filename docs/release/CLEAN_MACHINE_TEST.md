# Clean-machine install test (Phase 10 exit criterion)

Goal: the installer works on a Windows 10 and a Windows 11 machine that has
never had HOUND (or its build tools) installed.

## Option A — Windows Sandbox (Windows 10/11 Pro, Enterprise or Education)

Windows Sandbox is a fresh, disposable Windows every time it starts. It is
**not available on Windows Home**.

1. Enable it once: *Turn Windows features on or off → Windows Sandbox*.
2. Save this as `hound-test.wsb`, with `HostFolder` set to the absolute path
   of your `dist-release` folder and of the repository's `scripts` folder:

```xml
<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\path\to\HOUND\dist-release</HostFolder>
      <SandboxFolder>C:\release</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>C:\path\to\HOUND\scripts</HostFolder>
      <SandboxFolder>C:\scripts</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell -ExecutionPolicy Bypass -NoExit -File C:\scripts\smoke-install.ps1 -Installer C:\release\HOUND_0.1.0_x64-setup.exe -ReportPath C:\release\smoke-sandbox.json</Command>
  </LogonCommand>
</Configuration>
```

3. Double-click `hound-test.wsb`. The script installs, launches, checks and
   uninstalls HOUND and writes `smoke-sandbox.json` back to `dist-release`.

The sandbox shares the host's Windows version, so run it once on a Windows 10
host and once on a Windows 11 host.

## Option B — a fresh virtual machine

Use any freshly installed Windows 10 22H2 and Windows 11 VM (for example
Hyper-V *Quick Create*). Copy `dist-release` and `scripts\smoke-install.ps1`
into it and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\smoke-install.ps1 -Installer .\HOUND_0.1.0_x64-setup.exe
```

On Windows 10 without WebView2, this also tests that the installer bootstraps
the runtime (the report records `webview2_before: null`).

## What counts as a pass

Every check in the report is `PASS`, and `clean_data_folder` is `true`:

* the installer exits 0 and installs the app, uninstaller and Start menu entry;
* the HOUND window opens, keeps running, and creates its database;
* the WebView2 runtime is running;
* the uninstaller removes the app and its Start menu entry (user data is kept on purpose).

Then, by hand in the same machine: create a project, paste a policy, compile,
activate, and open every screen once.

Record both reports in `docs/reports/PHASE_10_REPORT.md`.
