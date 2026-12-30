#Requires -Version 5.1
#Requires -RunAsAdministrator
# Run from the extracted release on an interactive, 64-bit Windows desktop.
param([ValidateRange(1,5)][int]$LaunchCount=1)
$ErrorActionPreference = 'Stop'
if ([Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or ![Environment]::Is64BitProcess -or ![Environment]::UserInteractive) {
    throw 'Use interactive 64-bit PowerShell'
}
$root = Join-Path $env:ProgramFiles 'WinLock'
$setup = Join-Path $PSScriptRoot 'WinLock-Setup.exe'
$control = Join-Path $root 'control.exe'
$inventory = Get-Content (Join-Path $PSScriptRoot 'inventory-windows.json') -Raw | ConvertFrom-Json
foreach ($name in 'WinLock-Setup.exe','agent.exe','control.exe','dashboard.exe') {
    $path = if ($name -eq 'WinLock-Setup.exe') { $setup } else { Join-Path $root $name }
    if ((Get-FileHash -LiteralPath $path).Hash -ne $inventory.binaries.$name.sha256) {
        throw "Wrong build or damaged file $name"
    }
}
& $setup verify
if ($LASTEXITCODE) { throw 'Installed package verification failed' }
$version = & $control version
if ($LASTEXITCODE -or $version -ne $inventory.version) { throw 'Version mismatch' }
$service = Get-CimInstance Win32_Service -Filter "Name='WinLock'"
if ($service.State -ne 'Running' -or $service.StartName -ne 'NT AUTHORITY\LocalService') {
    throw 'Expected WinLock running as LocalService'
}
function Read-WinLockSample {
    $report = & $control export | ConvertFrom-Json
    if ($LASTEXITCODE -or !$report.Latest.Host -or $report.Latest.Sequence -lt 1) {
        throw 'No valid observation'
    }
    return $report.Latest
}
$first = Read-WinLockSample
$deadline = [datetime]::UtcNow.AddSeconds(150)
do {
    Start-Sleep -Seconds 2
    $next = Read-WinLockSample
    if ([datetime]::UtcNow -gt $deadline) { throw 'No new observation within 150 seconds' }
} until ($next.Sequence -gt $first.Sequence -and [datetime]$next.At -gt [datetime]$first.At)
if (!$next.Processes.Count -or @($next.Drivers.PSObject.Properties).Count -lt 1 -or !$next.Cursor -or
    $null -eq $next.Network -or $next.Files.PSObject.Properties.Name.Count -lt 3) {
    throw 'Incomplete process, driver, event, network or file inventory'
}
$audit = & $control audit | ConvertFrom-Json
if ($LASTEXITCODE -or $audit.Count -lt 2) { throw 'Evidence audit failed' }
Write-Output "PASS WinLock $version package, service and evidence sequences $($first.Sequence) to $($next.Sequence)"
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
function Find-DesktopControl([string]$name,[int]$seconds=10) {
    $limit = [datetime]::UtcNow.AddSeconds($seconds)
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::NameProperty, $name)
    do {
        $item = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
        if ($item) { return $item }
        Start-Sleep -Milliseconds 300
    } while ([datetime]::UtcNow -lt $limit)
    throw "Desktop control unavailable: $name"
}
function Invoke-DesktopButton([string]$name) {
    $readyBy = [datetime]::UtcNow.AddSeconds(75)
    do {
        $button = Find-DesktopControl $name
        if ($button.Current.IsEnabled) { break }
        Start-Sleep -Milliseconds 300
    } while ([datetime]::UtcNow -lt $readyBy)
    if (!$button.Current.IsEnabled) { throw "Desktop button stayed disabled: $name" }
    Write-Host "Testing $name"
    # WebView2 exposes aria-pressed navigation as Toggle, ordinary buttons as Invoke.
    $pattern = $null
    if ($button.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) {
        $pattern.Toggle()
    } elseif ($button.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
        $pattern.Invoke()
    } else {
        throw "No supported Windows automation action for $name"
    }
    Start-Sleep -Milliseconds 350
}
function Test-DesktopLaunch([int]$index) {
$start = [Diagnostics.ProcessStartInfo]::new((Join-Path $root 'dashboard.exe'))
$start.UseShellExecute = $false
if ($LaunchCount -gt 1) {
    $testRoot = Join-Path $env:TEMP "WinLockLaunch-$([guid]::NewGuid())"
    $profilePath = Join-Path $testRoot 'dashboard.exe'
    if (Test-Path -LiteralPath $testRoot) { throw 'Profile already exists' }
    $start.EnvironmentVariables['APPDATA'] = $testRoot
    $start.EnvironmentVariables['WEBVIEW2_USER_DATA_FOLDER'] = $profilePath
}
$windowMs = $null
$watch = [Diagnostics.Stopwatch]::StartNew()
$app = [Diagnostics.Process]::Start($start)
try {
    $deadline = [datetime]::UtcNow.AddSeconds(150)
    do {
        Start-Sleep -Milliseconds 750
        $app.Refresh()
        if ($app.HasExited) { throw 'Dashboard exited during startup' }
        if (!$app.MainWindowHandle.ToInt64()) { continue }
        if ($null -eq $windowMs) { $windowMs = $watch.ElapsedMilliseconds }
        try {
            $window = [Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
            $names = foreach ($element in $window.FindAll(
                [Windows.Automation.TreeScope]::Descendants,
                [Windows.Automation.Condition]::TrueCondition)) {
                $element.Current.Name
            }
        } catch [Windows.Automation.ElementNotAvailableException] { continue }
        if ($names -contains 'Partial data' -and $next.Issues.Count -gt 0) {
            $status = 'Partial data'
        } else {
            $status = 'Connected'
        }
        if ($names -contains 'LOCAL PC' -and $names -contains 'Admin' -and $names -contains 'Export report' -and $names -contains $next.Host -and
            $names -contains 'Refresh' -and $names -contains $status) {
            $readyMs = $watch.ElapsedMilliseconds
            $timing = $names | Where-Object { $_ -like 'Startup ms*' } | Select-Object -First 1
            $fresh = $LaunchCount -gt 1 -and (Test-Path -LiteralPath (Join-Path $profilePath 'EBWebView'))
            Write-Output "Launch $index window=$windowMs ms ready=$readyMs ms fresh=$fresh $timing"
            if ($readyMs -gt 60000) { Write-Warning "Launch $index missed 60 second target" }
            if ($LaunchCount -gt 1 -and !$fresh) { throw 'No fresh WebView2 profile detected' }
            Write-Output "PASS dashboard rendered local view for this endpoint ($status)"
            if ($status -eq 'Partial data') { Write-Warning "Collector issues detected ($($next.Issues.Count)). Review locally before rollout." }
            if ($index -lt $LaunchCount) { return }
            foreach ($tab in 'Activity','Processes','Network','Integrity','Findings') {
                Invoke-DesktopButton $tab
                [void](Find-DesktopControl ("Search " + $tab.ToLowerInvariant()))
            }
            Write-Output 'PASS all five inventory tabs changed the search field'
            Invoke-DesktopButton 'Help'
            [void](Find-DesktopControl 'Save redacted summary')
            Invoke-DesktopButton 'Close help'
            Write-Output 'PASS help and redacted export entry point'
            $condition = [Windows.Automation.PropertyCondition]::new(
                [Windows.Automation.AutomationElement]::NameProperty, 'Admin')
            $admin = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
            if (!$admin) { throw 'Missing Admin button' }
            $invoke = $admin.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
            $invoke.Invoke()
            $panelDeadline = [datetime]::UtcNow.AddSeconds(15)
            do {
                Start-Sleep -Milliseconds 500
                $panel = foreach ($item in $window.FindAll(
                    [Windows.Automation.TreeScope]::Descendants,
                    [Windows.Automation.Condition]::TrueCondition)) {
                    $item.Current.Name
                }
                if ($panel -contains 'Audit history' -and $panel -contains 'Restart' -and
                    $panel -contains 'Running' -and ($panel -match 'All three executables match')) {
                    Write-Output 'PASS Admin panel service status and installed baseline'
                    Invoke-DesktopButton 'Shadow Defense'
                    [void](Find-DesktopControl 'Start shadow')
                    Invoke-DesktopButton 'Arm once'
                    [void](Find-DesktopControl 'Review one-shot policy')
                    Write-Output 'PASS observation and one-shot navigation without authorization'
                    Invoke-DesktopButton 'Protect'
                    [void](Find-DesktopControl 'Reload proposals' 20)
                    [void](Find-DesktopControl 'Proposal status' 20)
                    [void](Find-DesktopControl 'Pause simulations' 20)
                    Write-Output 'PASS Protect simulation queue and status filter'
                    Invoke-DesktopButton 'Decisions'
                    [void](Find-DesktopControl 'Replay recent history' 20)
                    [void](Find-DesktopControl 'Record review decisions')
                    Write-Output 'PASS decision settings and replay controls'
                    Invoke-DesktopButton 'Incidents'
                    [void](Find-DesktopControl 'Search incidents' 20)
                    [void](Find-DesktopControl 'Incident status')
                    Write-Output 'PASS incident inbox and status filter'
                    Invoke-DesktopButton 'Services'
                    [void](Find-DesktopControl 'Search inventory' 40)
                    [void](Find-DesktopControl 'Open Windows Services')
                    Invoke-DesktopButton 'Files'
                    [void](Find-DesktopControl 'Choose file' 15)
                    Invoke-DesktopButton 'Alerts'
                    [void](Find-DesktopControl 'Record alerts' 15)
                    [void](Find-DesktopControl 'Review settings')
                    Write-Output 'PASS service inventory view and automatic alert settings'

                    $close = [Windows.Automation.PropertyCondition]::new(
                        [Windows.Automation.AutomationElement]::NameProperty, 'Close control center')
                    $window.FindFirst([Windows.Automation.TreeScope]::Descendants,$close).GetCurrentPattern(
                        [Windows.Automation.InvokePattern]::Pattern).Invoke()
                    Start-Sleep -Milliseconds 600
                    $investigate = $window.FindAll(
                        [Windows.Automation.TreeScope]::Descendants,
                        [Windows.Automation.Condition]::TrueCondition) | Where-Object {
                            $_.Current.Name -like 'Investigate*' -and
                            $_.Current.ControlType -eq [Windows.Automation.ControlType]::Button
                        } | Select-Object -First 1
                    if (!$investigate) { throw 'Missing Investigate button' }
                    $investigate.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
                    $ready = [Windows.Automation.PropertyCondition]::new(
                        [Windows.Automation.AutomationElement]::NameProperty, 'Run review')
                    $end = [datetime]::UtcNow.AddSeconds(15)
                    do {
                        Start-Sleep -Milliseconds 500
                        if ($window.FindFirst([Windows.Automation.TreeScope]::Descendants,$ready)) {
                            Invoke-DesktopButton 'Run review'
                            [void](Find-DesktopControl 'Search records' 70)
                            foreach ($section in 'Cases','Recovery','Monitoring','Review') {
                                Invoke-DesktopButton $section
                                $expected = @{Cases='Select case';Recovery='Recovery guide';Monitoring='Save monitoring settings';Review='Run review'}
                                [void](Find-DesktopControl $expected[$section])
                            }
                            Write-Output 'PASS Investigations collected inventory and opened cases, recovery and monitoring' 
                            return
                        }
                    } while ([datetime]::UtcNow -lt $end)
                    throw 'Investigations workspace did not load' 
                }
            } while ([datetime]::UtcNow -lt $panelDeadline)
            throw 'Could not confirm Admin controls and installation integrity'
        }
    } while ([datetime]::UtcNow -lt $deadline)
    throw "Launch $index failed, window=$windowMs ms. Check WebView2, accessibility and collector warnings."
} finally {
    if (!$app.HasExited) {
        [void]$app.CloseMainWindow()
        if (!$app.WaitForExit(5000)) { $app.Kill() }
    }
}

}
for ($i=1; $i -le $LaunchCount; $i++) { Test-DesktopLaunch $i }
