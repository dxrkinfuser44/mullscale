#Requires -Version 5.1
<#
.SYNOPSIS
  Installs the Burrow app and command-line tool on Windows from built binaries.
.DESCRIPTION
  By default no Windows service is registered. To control your installed apps,
  run burrow-service.exe harness from a normal (not elevated) prompt.
  With -Owned, also installs Burrow's own backend side by side with any
  installed VPN or mesh app: the patched daemon as the BurrowVpnd service
  (InstallDir\resources), tailscaled.exe next to burrow-service.exe, the
  burrow-service service (owned backend, manual start) and %ProgramData%\Burrow
  (SYSTEM and Administrators only).
  The official VPN and mesh apps, their services, folders and drivers are never
  touched. See installer\README.md and docs\release\packaging-notes.md.
.PARAMETER BinDir
  Folder holding burrow.exe, burrow-ui.exe and burrow-service.exe.
.PARAMETER Owned
  Also install the owned backend from -BundleDir (default dist\windows, staged by
  scripts\build-mullvad-daemon.ps1 and scripts\ci\fetch-tailscaled.ps1).
.PARAMETER BundleDir
  Folder holding tailscaled.exe, burrow-mullvad-daemon.exe, burrow-mullvad-setup.exe,
  winfw.dll, wireguard.dll and wintun.dll (with -Owned).
.PARAMETER NoSystemChanges
  Only copy files: no PATH, Start menu or Apps list changes (no admin needed).
.PARAMETER DryRun
  Print what would happen and change nothing.
#>
[CmdletBinding()]
param(
    [string]$BinDir,
    [string]$InstallDir,
    [switch]$NoPath,
    [switch]$NoSystemChanges,
    [switch]$Owned,
    [string]$BundleDir,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
if (-not $BinDir) { $BinDir = Join-Path $repo 'target\release' }
if (-not $InstallDir) { $InstallDir = Join-Path $env:ProgramFiles 'Burrow' }
$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')

$envKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BurrowScript'
$manifestPath = Join-Path $InstallDir 'install-manifest.json'

# Check everything before changing anything.
$sources = [ordered]@{
    'burrow.exe'         = Join-Path $BinDir 'burrow.exe'
    'burrow-ui.exe'      = Join-Path $BinDir 'burrow-ui.exe'
    'burrow-service.exe' = Join-Path $BinDir 'burrow-service.exe'
    'LICENSE.txt'        = Join-Path $repo 'LICENSE'
    'uninstall.ps1'      = Join-Path $PSScriptRoot 'uninstall.ps1'
}
if (-not $BundleDir) { $BundleDir = Join-Path $repo 'dist\windows' }
# Owned backend: tailscaled.exe beside burrow-service.exe (its default
# --tailscaled path); the patched daemon in resources\ (its resource dir).
$resourceSources = [ordered]@{}
if ($Owned) {
    if ($NoSystemChanges) { throw '-Owned registers services and cannot be combined with -NoSystemChanges.' }
    $sources['tailscaled.exe'] = Join-Path $BundleDir 'tailscaled.exe'
    foreach ($n in 'burrow-mullvad-daemon.exe', 'burrow-mullvad-setup.exe', 'winfw.dll', 'wireguard.dll', 'wintun.dll') {
        $resourceSources[$n] = Join-Path $BundleDir $n
    }
    foreach ($svcName in 'burrow-service', 'BurrowVpnd') {
        if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
            throw "A service named $svcName already exists (another Burrow install?). Remove it first."
        }
    }
}
$missing = @(@($sources.Values) + @($resourceSources.Values) | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
if ($missing.Count) {
    $missing | ForEach-Object { Write-Host "missing: $_" }
    throw 'Required files are missing. Build first: cargo build --release --locked -p burrow-cli -p burrow-ui -p burrow-service'
}
if (Test-Path -LiteralPath $manifestPath) {
    throw "Burrow is already installed in $InstallDir. Run uninstall.ps1 there first."
}
if ((Test-Path -LiteralPath $InstallDir) -and @(Get-ChildItem -LiteralPath $InstallDir -Force).Count) {
    throw "$InstallDir exists and is not empty, and was not installed by this script."
}

# The system PATH and the elevated uninstall entry must never point at a
# folder that unprivileged users can write to.
$protectedRoot = $env:ProgramFiles.TrimEnd('\') + '\'
if (-not $NoSystemChanges -and -not $InstallDir.StartsWith($protectedRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw "With system changes, -InstallDir must be inside $env:ProgramFiles. Use -NoSystemChanges for any other folder."
}

if (-not $NoSystemChanges -and -not $DryRun) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated (Administrator) PowerShell, or use -NoSystemChanges with your own -InstallDir.'
    }
}

$startMenu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Burrow.lnk'
$addPath = -not $NoSystemChanges -and -not $NoPath

if ($DryRun) {
    $sources.Keys | ForEach-Object { Write-Host "would copy: $_ -> $InstallDir" }
    $resourceSources.Keys | ForEach-Object { Write-Host "would copy: $_ -> $InstallDir\resources" }
    if ($Owned) {
        Write-Host 'would register services BurrowVpnd and burrow-service (manual start, not started)'
        Write-Host "would create $env:ProgramData\Burrow (SYSTEM and Administrators only)"
    }
    if (-not $NoSystemChanges) {
        if ($addPath) { Write-Host "would add to the system PATH: $InstallDir" }
        Write-Host "would create shortcut: $startMenu"
        Write-Host "would add an Apps list entry: $uninstallKey"
    }
    Write-Host 'Dry run: nothing was changed.'
    return
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Written first and updated after each step, so a failed install can be removed.
$manifest = [ordered]@{
    files         = @($sources.Keys)
    resourceFiles = @($resourceSources.Keys)
    services      = @()
    systemChanges = -not $NoSystemChanges
    pathAdded     = $false
    shortcut      = $null
    appsEntry     = $false
}
function Save-Manifest {
    $manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
}
Save-Manifest

try {
    foreach ($name in $sources.Keys) {
        Copy-Item -LiteralPath $sources[$name] -Destination (Join-Path $InstallDir $name)
    }

    if ($Owned) {
        $resDir = Join-Path $InstallDir 'resources'
        New-Item -ItemType Directory -Force -Path $resDir | Out-Null
        foreach ($name in $resourceSources.Keys) {
            Copy-Item -LiteralPath $resourceSources[$name] -Destination (Join-Path $resDir $name)
        }

        # SYSTEM and Administrators only; inheritance from ProgramData cut.
        $dataDir = Join-Path $env:ProgramData 'Burrow'
        New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        Set-Acl -LiteralPath $dataDir -AclObject $acl

        # Burrow's own service names only (BurrowVpnd per patches/mullvad/0001).
        $vpndBin = '"{0}" --run-as-service' -f (Join-Path $resDir 'burrow-mullvad-daemon.exe')
        $svcBin = '"{0}" service-run --backend owned' -f (Join-Path $InstallDir 'burrow-service.exe')
        $services = [ordered]@{
            BurrowVpnd       = @($vpndBin, 'Burrow VPN Daemon')
            'burrow-service' = @($svcBin, 'Burrow Service')
        }
        foreach ($svcName in $services.Keys) {
            & sc.exe create $svcName binPath= $services[$svcName][0] start= demand obj= LocalSystem DisplayName= $services[$svcName][1] | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "could not register service $svcName" }
            $manifest.services = @($manifest.services) + $svcName
            Save-Manifest
        }
    }

    if ($addPath) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($envKey, $true)
        try {
            # Read unexpanded so %SystemRoot% style entries are preserved.
            $current = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            if (($current -split ';') -notcontains $InstallDir) {
                $new = ($current.TrimEnd(';') + ';' + $InstallDir).TrimStart(';')
                $key.SetValue('Path', $new, 'ExpandString')
                $manifest.pathAdded = $true
                Save-Manifest
            }
        }
        finally { $key.Close() }
    }

    if (-not $NoSystemChanges) {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($startMenu)
        $link.TargetPath = Join-Path $InstallDir 'burrow-ui.exe'
        $link.WorkingDirectory = $InstallDir
        $link.Description = 'Burrow'
        $link.Save()
        $manifest.shortcut = $startMenu
        Save-Manifest

        New-Item -Path $uninstallKey -Force | Out-Null
        $command = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $InstallDir 'uninstall.ps1')
        $values = @{
            DisplayName     = 'Burrow (script install)'
            InstallLocation = $InstallDir
            UninstallString = $command
            DisplayIcon     = Join-Path $InstallDir 'burrow-ui.exe'
        }
        foreach ($v in $values.Keys) { Set-ItemProperty -LiteralPath $uninstallKey -Name $v -Value $values[$v] }
        $manifest.appsEntry = $true
        Save-Manifest
    }
}
catch {
    Write-Warning "Install did not finish. Remove the partial install with: $(Join-Path $PSScriptRoot 'uninstall.ps1') -InstallDir `"$InstallDir`""
    throw
}

Write-Host "Installed to $InstallDir."
if ($Owned) {
    Write-Host 'Registered BurrowVpnd and burrow-service (manual start; not started). Other VPN and mesh software was not touched.'
    Write-Host 'Start the owned backend from an elevated prompt: Start-Service burrow-service'
}
else { Write-Host 'No Windows service was registered, and other VPN software was not touched.' }
Write-Host "To control your installed VPN and mesh apps, run as a normal user: `"$InstallDir\burrow-service.exe`" harness"
if ($manifest.pathAdded) { Write-Host 'Open a new terminal to use the burrow command.' }
