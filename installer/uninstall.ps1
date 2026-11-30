#Requires -Version 5.1
<#
.SYNOPSIS
  Removes a Burrow install made by install.ps1.
.DESCRIPTION
  Removes only what the install recorded, plus a Burrow service whose program
  is inside the install folder.
  For an -Owned install: stops burrow-service, then BurrowVpnd; runs the fork's
  `reset-firewall` (removes only Burrow's own WFP objects, patch 0012); runs
  the fork's `remove-device` (network, best effort) only when no device-share
  record exists in %ProgramData%\Burrow VPN Daemon; deletes the two services.
  Never runs `driver remove ...`, and never touches the MullvadVPN or Tailscale
  services, their folders or the split-tunnel driver. %ProgramData%\Burrow and
  the daemon's state are left in place.
.PARAMETER Purge
  Also delete your Burrow app settings (%APPDATA%\Burrow) for the current user.
.PARAMETER DryRun
  Print what would happen and change nothing.
#>
[CmdletBinding()]
param(
    [string]$InstallDir,
    [switch]$Purge,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

if (-not $InstallDir) {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'install-manifest.json')) { $InstallDir = $PSScriptRoot }
    else { $InstallDir = Join-Path $env:ProgramFiles 'Burrow' }
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$manifestPath = Join-Path $InstallDir 'install-manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "No install record in $InstallDir. (MSI installs are removed from Windows Settings > Apps.)"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

$envKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BurrowScript'
$startMenu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Burrow.lnk'

if ($manifest.systemChanges -and -not $DryRun) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated (Administrator) PowerShell.'
    }
}

function Invoke-Step([string]$What, [scriptblock]$Action) {
    if ($DryRun) { Write-Host "would $What" }
    else { & $Action }
}

$prefix = $InstallDir + '\'

# Close the app (and its tray icon) only if it runs from this folder.
Get-Process -Name 'burrow-ui', 'burrow' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object {
        $p = $_
        Invoke-Step "stop $($p.ProcessName) (pid $($p.Id))" { Stop-Process -Id $p.Id -Force; $p.WaitForExit(5000) | Out-Null }
    }

# Only Burrow's own service names, and only if the program is in this folder.
# The official VPN and mesh services are never matched. burrow-service stops
# first (it supervises tailscaled and releases BurrowVpnd), then BurrowVpnd.
if ($manifest.systemChanges) {
    $ours = @()
    foreach ($name in 'burrow-service', 'BurrowService', 'BurrowVpnd') {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
        if ($svc -and $svc.PathName.TrimStart('"').StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            $ours += $name
            Invoke-Step "stop the service $name" {
                if ($svc.State -ne 'Stopped') { Stop-Service -Name $name -Force }
            }
        }
    }

    $setup = Join-Path $InstallDir 'resources\burrow-mullvad-setup.exe'
    if ($ours -contains 'BurrowVpnd' -and (Test-Path -LiteralPath $setup -PathType Leaf)) {
        # Fork's reset-firewall: only Burrow's own WFP GUIDs (patch 0012).
        Invoke-Step 'remove Burrow VPN Daemon firewall objects (reset-firewall)' {
            & $setup reset-firewall
            if ($LASTEXITCODE -ne 0) { throw "reset-firewall failed ($LASTEXITCODE); BurrowVpnd was left registered so it can be retried" }
        }
        # A share/lease record means the device is also used by another
        # install: never log it out or delete it then.
        $shareRecord = Join-Path $env:ProgramData 'Burrow VPN Daemon\device-share.json'
        if (Test-Path -LiteralPath $shareRecord) {
            Write-Host "device-share record present ($shareRecord): the device is kept."
        }
        else {
            Invoke-Step 'remove the VPN device (remove-device, best effort)' {
                & $setup remove-device
                if ($LASTEXITCODE -ne 0) { Write-Warning "remove-device failed ($LASTEXITCODE); remove the device from your account page if needed." }
            }
        }
    }

    foreach ($name in $ours) {
        Invoke-Step "delete the service $name" {
            & sc.exe delete $name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "could not delete service $name" }
        }
    }
}

if ($manifest.pathAdded) {
    Invoke-Step "remove $InstallDir from the system PATH" {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envKey, $true)
        try {
            $current = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            $new = (($current -split ';') | Where-Object { $_ -and $_ -ne $InstallDir }) -join ';'
            $key.SetValue('Path', $new, 'ExpandString')
        }
        finally { $key.Close() }
    }
}
# Fixed locations, not whatever the record says.
if ($manifest.shortcut -and (Test-Path -LiteralPath $startMenu)) {
    Invoke-Step "remove shortcut $startMenu" { Remove-Item -LiteralPath $startMenu -Force }
}
if ($manifest.appsEntry -and (Test-Path -LiteralPath $uninstallKey)) {
    Invoke-Step 'remove the Apps list entry' { Remove-Item -LiteralPath $uninstallKey -Recurse -Force }
}

foreach ($name in $manifest.files) {
    # Plain file names only, so a tampered record cannot reach outside the folder.
    if ($name -ne [IO.Path]::GetFileName($name) -or $name -eq '..') {
        Write-Warning "skipping unexpected entry in install record: $name"
        continue
    }
    $file = Join-Path $InstallDir $name
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        Invoke-Step "delete $file" { Remove-Item -LiteralPath $file -Force }
    }
}
$resDir = Join-Path $InstallDir 'resources'
if ($manifest.PSObject.Properties['resourceFiles']) {
    foreach ($name in $manifest.resourceFiles) {
        if ($name -ne [IO.Path]::GetFileName($name) -or $name -eq '..') {
            Write-Warning "skipping unexpected entry in install record: $name"
            continue
        }
        $file = Join-Path $resDir $name
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            Invoke-Step "delete $file" { Remove-Item -LiteralPath $file -Force }
        }
    }
    if (Test-Path -LiteralPath $resDir) {
        Invoke-Step "delete $resDir if empty" {
            if (-not @(Get-ChildItem -LiteralPath $resDir -Force).Count) { Remove-Item -LiteralPath $resDir -Force }
        }
    }
}
Invoke-Step "delete $manifestPath" { Remove-Item -LiteralPath $manifestPath -Force }
Invoke-Step "delete $InstallDir if empty" {
    if (-not @(Get-ChildItem -LiteralPath $InstallDir -Force).Count) {
        Remove-Item -LiteralPath $InstallDir -Force
    }
    else { Write-Warning "$InstallDir still has files that Burrow did not install; left in place." }
}

if ($Purge -and $env:APPDATA) {
    $prefs = Join-Path $env:APPDATA 'Burrow'
    if (Test-Path -LiteralPath $prefs) {
        Invoke-Step "delete $prefs" { Remove-Item -LiteralPath $prefs -Recurse -Force }
    }
}

if ($DryRun) { Write-Host 'Dry run: nothing was changed.' }
else { Write-Host 'Burrow was removed.' }
