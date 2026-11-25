<#
.SYNOPSIS
  Install, launch and uninstall a HOUND installer, checking each step.

.DESCRIPTION
  Used for the local smoke test and for the clean-machine test (run it inside
  Windows Sandbox or a fresh Windows 10/11 VM). It never needs administrator
  rights for the NSIS installer (per-user install). Every check prints PASS or
  FAIL; the script exits 1 if any check failed. A JSON report is written next
  to the installer unless -ReportPath is given.

  By default it installs exactly as a user would, into the default per-user
  location (%LOCALAPPDATA%\HOUND), and refuses to run if HOUND is already
  installed there. On a development machine, pass -InstallDir to install into
  a throw-away folder instead.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\smoke-install.ps1 -Installer dist-release\HOUND_0.1.0_x64-setup.exe
#>
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [string]$InstallDir = "",
    [string]$ReportPath = "",
    [int]$LaunchTimeoutSeconds = 45,
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"
$results = [ordered]@{}
$failed = $false
function Check([string]$name, [bool]$ok, [string]$detail = "") {
    $script:results[$name] = [ordered]@{ ok = $ok; detail = $detail }
    if (-not $ok) { $script:failed = $true }
    $tag = if ($ok) { "PASS" } else { "FAIL" }
    Write-Output ("{0}  {1}{2}" -f $tag, $name, $(if ($detail) { " - $detail" } else { "" }))
    # On GitHub Actions, failures also become annotations, which are visible
    # on the run page without signing in (logs are not).
    if (-not $ok -and $env:GITHUB_ACTIONS -eq "true") {
        Write-Output ("::error title=Smoke test: {0}::{1}" -f $name, $(if ($detail) { $detail } else { "failed" }))
    }
}

$Installer = (Resolve-Path $Installer).Path
$os = Get-CimInstance Win32_OperatingSystem
Write-Output "HOUND install smoke test on $($os.Caption) $($os.Version) ($env:PROCESSOR_ARCHITECTURE)"
Write-Output "Installer: $Installer"
$hash = (Get-FileHash -Algorithm SHA256 $Installer).Hash.ToLower()
Write-Output "SHA256:    $hash"

$sums = Join-Path (Split-Path $Installer) "SHA256SUMS.txt"
if (Test-Path $sums) {
    $listed = (Get-Content $sums | Where-Object { $_ -match [regex]::Escape((Split-Path $Installer -Leaf)) }) -replace "\s+.*$", ""
    Check "checksum matches SHA256SUMS.txt" ($listed -eq $hash) $listed
}

$webview = Get-ItemProperty -ErrorAction SilentlyContinue "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", "HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" | Select-Object -First 1
Write-Output ("WebView2 before install: {0}" -f $(if ($webview) { $webview.pv } else { "not installed (the installer must bootstrap it)" }))

# 1. Silent per-user install: the default location (as a user would), or the
#    folder given with -InstallDir.
$uninstallEntry = { Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq "HOUND" } | Select-Object -First 1 }
if (& $uninstallEntry) {
    Write-Output "HOUND is already installed for this user; not touching it. Uninstall it first, or test on a clean machine."
    exit 2
}
$installArgs = @("/S")
if ($InstallDir) { $installArgs += "/D=$InstallDir" }
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $Installer -ArgumentList $installArgs -PassThru -Wait
# Where it really went: Windows' uninstall entry is authoritative (the
# installer may reuse a previous install's folder).
$entry = & $uninstallEntry
if ($entry -and $entry.InstallLocation) { $InstallDir = $entry.InstallLocation.Trim('"') }
Write-Output ("Install location: {0}" -f $(if ($InstallDir) { $InstallDir } else { "unknown (no uninstall entry)" }))
Check "installer exit code 0" ($p.ExitCode -eq 0) "exit $($p.ExitCode), $([int]$sw.Elapsed.TotalSeconds)s"
$exe = Get-ChildItem -Path $InstallDir -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch "uninstall" } | Select-Object -First 1
Check "application installed" ($null -ne $exe) $(if ($exe) { $exe.FullName } else { $InstallDir })
Check "uninstaller present" (Test-Path (Join-Path $InstallDir "uninstall.exe"))
$shortcut = Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter "HOUND*.lnk" -ErrorAction SilentlyContinue | Select-Object -First 1
Check "Start menu shortcut" ($null -ne $shortcut) $(if ($shortcut) { $shortcut.FullName } else { "" })

# 2. Launch and wait for the main window.
$dataDir = Join-Path $env:APPDATA "io.github.hound.desktop"
$dbExisted = Test-Path (Join-Path $dataDir "hound.db")
if ($exe) {
    $app = Start-Process -FilePath $exe.FullName -PassThru
    $title = ""
    $deadline = (Get-Date).AddSeconds($LaunchTimeoutSeconds)
    while ((Get-Date) -lt $deadline -and -not $app.HasExited) {
        Start-Sleep -Milliseconds 500
        $app.Refresh()
        if ($app.MainWindowTitle) { $title = $app.MainWindowTitle; break }
    }
    Check "main window opened" ($title -eq "HOUND") $(if ($title) { "title '$title'" } else { "no window within $LaunchTimeoutSeconds s" })
    Start-Sleep -Seconds 3
    $app.Refresh()
    Check "still running after 3 s" (-not $app.HasExited)
    # On a fresh machine the first launch also sets up WebView2's profile, and
    # the window can appear before startup has created the database: wait for it.
    $db = Join-Path $dataDir "hound.db"
    $dbWait = [Diagnostics.Stopwatch]::StartNew()
    while ($dbWait.Elapsed.TotalSeconds -lt 30 -and -not (Test-Path $db) -and -not $app.HasExited) { Start-Sleep -Milliseconds 500 }
    $dbOk = Test-Path $db
    $dbDetail = "{0}, after {1:N1} s" -f $(if ($dbExisted) { "existing data folder (not a clean machine)" } else { "new data folder" }), $dbWait.Elapsed.TotalSeconds
    if (-not $dbOk) {
        # Evidence for diagnosis: where did HOUND-related folders end up?
        $found = Get-ChildItem $env:APPDATA, $env:LOCALAPPDATA -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "hound" } | ForEach-Object { $_.FullName }
        $dbDetail += "; expected $db; HOUND folders: " + $(if ($found) { $found -join ", " } else { "none" })
    }
    Check "database created or opened" $dbOk $dbDetail
    $wv = Get-Process msedgewebview2 -ErrorAction SilentlyContinue | Where-Object { $_.Parent.Id -eq $app.Id -or $_.Path -like "*EdgeWebView*" } | Select-Object -First 1
    Check "WebView2 runtime running" ($null -ne $wv)
    if (-not $app.HasExited) { $app.CloseMainWindow() | Out-Null; Start-Sleep -Seconds 2; if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force } }
}

# 3. Silent uninstall.
$un = Join-Path $InstallDir "uninstall.exe"
if (Test-Path $un) {
    Start-Process -FilePath $un -ArgumentList "/S" -Wait | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline -and (Get-ChildItem $InstallDir -Filter *.exe -ErrorAction SilentlyContinue)) { Start-Sleep -Milliseconds 500 }
    Check "application removed" (-not (Get-ChildItem $InstallDir -Filter *.exe -ErrorAction SilentlyContinue))
    # The uninstaller removes shortcuts after the files: wait for that too.
    $findShortcut = { Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter "HOUND*.lnk" -ErrorAction SilentlyContinue | Select-Object -First 1 }
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline -and (& $findShortcut)) { Start-Sleep -Milliseconds 500 }
    $shortcut = & $findShortcut
    $scDetail = ""
    if ($shortcut) {
        # The uninstaller removes the shortcut only if its target matches the
        # install folder exactly; record both so a mismatch can be diagnosed.
        $target = try { (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut.FullName).TargetPath } catch { "unreadable" }
        $scDetail = "{0}; target {1}; install folder {2}" -f $shortcut.FullName, $target, $InstallDir
    }
    Check "Start menu shortcut removed" ($null -eq $shortcut) $scDetail
}
$dataLeft = Test-Path $dataDir
Write-Output ("User data after uninstall: {0}" -f $(if ($dataLeft) { "kept at $dataDir (projects, evidence and settings are never deleted by the uninstaller)" } else { "none" }))
if ($RemoveData -and $dataLeft -and -not $dbExisted) { Remove-Item -Recurse -Force $dataDir; Write-Output "Removed test data folder." }

$report = [ordered]@{
    os = "$($os.Caption) $($os.Version)"; arch = $env:PROCESSOR_ARCHITECTURE; installer = (Split-Path $Installer -Leaf)
    sha256 = $hash; webview2_before = $(if ($webview) { $webview.pv } else { $null }); clean_data_folder = (-not $dbExisted)
    checks = $results; passed = (-not $failed); at = (Get-Date).ToUniversalTime().ToString("o")
}
if (-not $ReportPath) { $ReportPath = Join-Path (Split-Path $Installer) ("smoke-windows-" + $os.BuildNumber + ".json") }
$report | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 $ReportPath
Write-Output "Report: $ReportPath"
if ($env:GITHUB_ACTIONS -eq "true") {
    $summary = ($results.GetEnumerator() | ForEach-Object { "{0} {1}" -f $(if ($_.Value.ok) { "PASS" } else { "FAIL" }), $_.Key }) -join "; "
    Write-Output ("::notice title=Smoke test on {0}::{1}" -f $os.Caption, $summary)
}
if ($failed) { Write-Output "RESULT: FAIL"; exit 1 } else { Write-Output "RESULT: PASS" }
