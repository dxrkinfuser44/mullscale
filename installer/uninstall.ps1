#Requires -Version 5.1
<#
.SYNOPSIS
  Removes a Burrow install made by install.ps1.
.DESCRIPTION
  Removes only what the install recorded, plus a Burrow service whose program
  is inside the install folder. Needs no network.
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
# The official VPN and mesh services are never matched.
if ($manifest.systemChanges) {
    foreach ($name in 'burrow-service', 'BurrowService') {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
        if ($svc -and $svc.PathName.TrimStart('"').StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            Invoke-Step "stop and delete the service $name" {
                if ($svc.State -ne 'Stopped') { Stop-Service -Name $name -Force }
                & sc.exe delete $name | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "could not delete service $name" }
            }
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
