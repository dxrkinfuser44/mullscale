<#
.SYNOPSIS
  CI ONLY. End-to-end checks of the installed Burrow MSI on a disposable
  GitHub Actions windows runner (.github/workflows/windows-e2e.yml).
.DESCRIPTION
  Never run this on a workstation: it installs and removes services, turns on
  firewall blocking, and installs the stock Mullvad VPN and Tailscale apps.
  It refuses to run unless GITHUB_ACTIONS is "true" and RUNNER_ENVIRONMENT is
  "github-hosted".

  Phases (one per workflow step):
    Install     install the MSI, check files/services/ACLs, start the service,
                read-only CLI commands, WFP provider separation
    Block       no-account connect fails closed; lockdown blocks and unblocks
    SideBySide  stock Tailscale + Mullvad VPN next to Burrow: separation,
                tailnetd flavour, ExternalVpnActive arbiter, do-not-disturb
    Uninstall   remove the MSI; stock apps untouched; Burrow's leftovers gone
    Diagnose    on failure: run the service body in a console to capture logs
    Collect     copy logs into the output directory

  Every check prints "PASS <id>: ..." or "FAIL <id>: ..." (also appended to
  results.txt). A phase exits 1 if any of its checks failed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Install', 'Block', 'SideBySide', 'Uninstall', 'Diagnose', 'Collect')][string]$Phase,
    [string]$MsiPath,
    [string]$OutDir = 'C:\e2e-out',
    [string]$StockDir = 'C:\e2e-stock'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Refusing: this script only runs on a disposable GitHub-hosted runner.'
}

$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$InstallDir = Join-Path $env:ProgramFiles 'Burrow'
$BurrowExe = Join-Path $InstallDir 'burrow.exe'
$ServiceExe = Join-Path $InstallDir 'burrow-service.exe'
$SetupExe = Join-Path $InstallDir 'resources\burrow-mullvad-setup.exe'
$MullvadCliExe = Join-Path $env:ProgramFiles 'Mullvad VPN\resources\mullvad.exe'
$TailscaleExe = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
# WFP provider keys: Burrow's fork (patch 0012) and stock Mullvad VPN.
$BurrowProviders = @('{4d51a57c-0461-4bd7-90bb-2581312725a9}', '{897a8343-3e2a-49b2-a1f2-2067994b00a3}')
$StockProviders = @('{21e1dab8-b9db-43c0-b343-eb9365c7bdd2}', '{2bc5bc63-80b0-4119-86d3-6afe0dff2a26}')
# burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT (prefix).
$ExternalVpnText = 'The installed Mullvad VPN app is connected or blocking'
$VmName = 'gha-e2e'
$Marker = 'C:\burrow-test-vm.marker'
$Guest = Join-Path $Repo 'tests\windows\guest'

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Results = Join-Path $OutDir 'results.txt'
$script:Failed = 0

function Check([string]$Id, [bool]$Ok, [string]$Detail) {
    $line = '{0} {1}: {2}' -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Id, $Detail
    Add-Content -LiteralPath $Results -Value $line
    if ($Ok) { Write-Host $line } else { Write-Host "::error::$line"; $script:Failed++ }
}

function Note([string]$Text) {
    Add-Content -LiteralPath $Results -Value "INFO $Text"
    Write-Host "INFO $Text"
}

function Invoke-Exe {
    param([string]$Exe, [string[]]$CliArgs, [string]$Log = 'commands.log')
    $ErrorActionPreference = 'Continue'
    $out = (& $Exe @CliArgs 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $code = $LASTEXITCODE
    $text = "> $(Split-Path -Leaf $Exe) $($CliArgs -join ' ')  (exit $code)`n$out`n"
    Add-Content -LiteralPath (Join-Path $OutDir $Log) -Value $text
    Write-Host $text
    [pscustomobject]@{ Code = $code; Out = $out }
}

function Burrow { Invoke-Exe -Exe $BurrowExe -CliArgs $args -Log 'burrow-cli.log' }

function Get-Status {
    $r = Invoke-Exe -Exe $BurrowExe -CliArgs @('--json', 'status') -Log 'burrow-status.log'
    if ($r.Code -ne 0) { return $null }
    try { return ($r.Out | ConvertFrom-Json) } catch { return $null }
}

function Wait-Until([scriptblock]$Cond, [int]$Seconds) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if (& $Cond) { return $true }
        Start-Sleep -Seconds 2
    }
    return [bool](& $Cond)
}

function Test-Tcp([string]$HostName = '1.1.1.1', [int]$Port = 443, [int]$TimeoutMs = 4000) {
    $c = [System.Net.Sockets.TcpClient]::new()
    try {
        $t = $c.ConnectAsync($HostName, $Port)
        if (-not $t.Wait($TimeoutMs)) { return $false }
        return $c.Connected
    } catch { return $false } finally { $c.Dispose() }
}

function Test-Online { (Test-Tcp '1.1.1.1') -and (Test-Tcp 'github.com') }

# A UDP probe next to the TCP one: a DNS query straight to 1.1.1.1:53.
function Test-Dns {
    try {
        $null = Resolve-DnsName -Name 'example.com' -Server '1.1.1.1' -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop
        return $true
    } catch { return $false }
}

function Get-Svc([string]$Name) {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
}

function Get-Driver([string]$Name) {
    Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$Name'" -ErrorAction SilentlyContinue
}

function Node([System.Xml.XmlNode]$N, [string]$Path) {
    $x = $N.SelectSingleNode($Path)
    if ($x) { return $x.InnerText.Trim() } else { return '' }
}

# netsh can write more than one XML document into one file (seen on
# windows-latest: a second root after </wfpstate>); [xml] then fails with
# "This document already has a 'DocumentElement' node". Keep the first root.
function Read-NetshXml([string]$Path) {
    $raw = Get-Content -LiteralPath $Path -Raw
    $m = [regex]::Match($raw, '<(?![?!])([A-Za-z_][\w.-]*)')
    if (-not $m.Success) { throw "no XML root element in $Path" }
    $close = "</$($m.Groups[1].Value)>"
    $end = $raw.IndexOf($close, $m.Index)
    if ($end -lt 0) { throw "no $close in $Path" }
    return [xml]$raw.Substring(0, $end + $close.Length)
}

# WFP filters, providers and sublayers (read-only netsh dumps, kept as artifacts).
function Get-Wfp([string]$Name) {
    $ff = Join-Path $OutDir "wfp-filters-$Name.xml"
    $sf = Join-Path $OutDir "wfp-state-$Name.xml"
    & netsh.exe wfp show filters file="$ff" verbose=on | Out-Null
    & netsh.exe wfp show state file="$sf" | Out-Null
    $fx = Read-NetshXml $ff
    $sx = Read-NetshXml $sf
    $filters = @($fx.SelectNodes('//filters/item') | ForEach-Object {
            [pscustomobject]@{
                Key      = (Node $_ 'filterKey').ToLowerInvariant()
                Provider = (Node $_ 'providerKey').ToLowerInvariant()
                SubLayer = (Node $_ 'subLayerKey').ToLowerInvariant()
                Name     = Node $_ 'displayData/name'
                Action   = Node $_ 'action/type'
            }
        })
    $providers = @($sx.SelectNodes('//providers/item') | ForEach-Object {
            [pscustomobject]@{ Key = (Node $_ 'providerKey').ToLowerInvariant(); Name = Node $_ 'displayData/name' }
        })
    $sublayers = @($sx.SelectNodes('//subLayers/item') | ForEach-Object {
            [pscustomobject]@{ Key = (Node $_ 'subLayerKey').ToLowerInvariant(); Provider = (Node $_ 'providerKey').ToLowerInvariant(); Name = Node $_ 'displayData/name' }
        })
    $o = [pscustomobject]@{
        Filters         = $filters
        Providers       = $providers
        SubLayers       = $sublayers
        BurrowFilters   = @($filters | Where-Object { $BurrowProviders -contains $_.Provider })
        StockFilters    = @($filters | Where-Object { $StockProviders -contains $_.Provider })
        BurrowProviders = @($providers | Where-Object { $BurrowProviders -contains $_.Key })
        StockProviders  = @($providers | Where-Object { $StockProviders -contains $_.Key })
    }
    Note ("wfp[{0}]: {1} filters, {2} providers, {3} sublayers; burrow filters {4}, stock-mullvad filters {5}; providers: {6}" -f $Name,
        $filters.Count, $providers.Count, $sublayers.Count, $o.BurrowFilters.Count, $o.StockFilters.Count,
        (($providers | ForEach-Object { "$($_.Key)=$($_.Name)" }) -join '; '))
    return $o
}

function Get-BurrowTailscaled {
    @(Get-Process -Name tailscaled -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -like "$InstallDir\*" })
}

# Safety net while traffic may be blocked: a SYSTEM task that undoes every
# block Burrow (or the stock app) could hold, so the runner never stays offline.
# GitHub cancels a step whose runner cannot reach it for ~90 s, so every
# block must be short. A detached watchdog force-unblocks after $Seconds
# unless Unregister-Unblock ran first.
function Register-Unblock([int]$Seconds = 45) {
    $script = Join-Path $OutDir 'unblock.ps1'
    $done = Join-Path $OutDir 'unblock-cancel.txt'
    Remove-Item -LiteralPath $done -ErrorAction SilentlyContinue
    @"
`$ErrorActionPreference = 'Continue'
Start-Sleep -Seconds $Seconds
if (Test-Path -LiteralPath '$done') { exit 0 }
Add-Content -LiteralPath '$OutDir\unblock-ran.txt' -Value (Get-Date -Format o)
& '$BurrowExe' disconnect 2>&1 | Out-Null
& '$BurrowExe' mode set C --confirm-weaker 2>&1 | Out-Null
& '$BurrowExe' lockdown off --confirm-weaker 2>&1 | Out-Null
Start-Sleep -Seconds 5
if (-not (Test-NetConnection 1.1.1.1 -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    if (Test-Path -LiteralPath '$MullvadCliExe') { & '$MullvadCliExe' lockdown-mode set off 2>&1 | Out-Null }
    Stop-Service burrow-service -Force -ErrorAction SilentlyContinue
    Stop-Service BurrowVpnd -Force -ErrorAction SilentlyContinue
    & '$SetupExe' reset-firewall 2>&1 | Out-Null
}
"@ | Set-Content -LiteralPath $script -Encoding UTF8
    Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script) | Out-Null
    Note "safety unblock armed for $Seconds s"
}

function Unregister-Unblock {
    Set-Content -LiteralPath (Join-Path $OutDir 'unblock-cancel.txt') -Value 'done'
    if (Test-Path -LiteralPath (Join-Path $OutDir 'unblock-ran.txt')) {
        Check 'safety-unblock-not-needed' $false 'the safety unblock had to run (a block outlived its step)'
    }
}

function Write-Marker {
    if (-not (Test-Path -LiteralPath $Marker)) {
        @{ vmName = $VmName; note = 'GitHub Actions disposable runner (windows-e2e.yml)' } | ConvertTo-Json | Set-Content -LiteralPath $Marker -Encoding UTF8
    }
}

function Snap([string]$Name) {
    Write-Marker
    & (Join-Path $Guest 'snapshot-state.ps1') -VMName $VmName -OutFile (Join-Path $OutDir "snap-$Name.json") `
        -StockServices @('MullvadVPN', 'Tailscale', 'mullvad-split-tunnel', 'wintun', 'WireGuard', 'wireguard', 'mullvad-wireguard') | Out-Null
}

function Compare-Snap([string]$Id, [string]$Before, [string]$After) {
    $ErrorActionPreference = 'Continue'
    $r = & (Join-Path $Guest 'compare-state.ps1') -VMName $VmName -Before (Join-Path $OutDir "snap-$Before.json") `
        -After (Join-Path $OutDir "snap-$After.json") -ReportFile (Join-Path $OutDir "diff-$Before-$After.txt")
    $code = $LASTEXITCODE
    $lines = @($r | ForEach-Object { "$_" })
    $lines | Select-Object -First 40 | ForEach-Object { Write-Host "  $_" }
    Check $Id ($code -eq 0) ("compare-state {0}->{1}: {2}" -f $Before, $After, ($lines | Select-Object -First 1))
}

function Stock-Running {
    ((Get-Service MullvadVPN -ErrorAction SilentlyContinue).Status -eq 'Running') -and
    ((Get-Service Tailscale -ErrorAction SilentlyContinue).Status -eq 'Running')
}

# ---------------------------------------------------------------------------
switch ($Phase) {
    'Install' {
        if (-not $MsiPath -or -not (Test-Path -LiteralPath $MsiPath)) { throw "MSI not found: $MsiPath" }
        Check 'runner-online' (Test-Online) 'TCP 443 to 1.1.1.1 and github.com before install'
        $wfp0 = Get-Wfp 'pre-install'
        Check 'no-stock-mullvad-wfp-before' ($wfp0.StockProviders.Count -eq 0 -and $wfp0.StockFilters.Count -eq 0) 'clean runner has no stock Mullvad WFP objects'

        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$MsiPath`"", '/qn', '/norestart', '/l*v', "`"$OutDir\msi-install.log`"")
        Check 'msi-install' ($p.ExitCode -in 0, 3010) "msiexec /i exit code $($p.ExitCode)"
        if ($p.ExitCode -notin 0, 3010) { exit 1 }

        foreach ($f in 'burrow.exe', 'burrow-service.exe', 'burrow-ui.exe', 'tailscaled.exe', 'LICENSE.txt',
            'resources\burrow-mullvad-daemon.exe', 'resources\burrow-mullvad-setup.exe', 'resources\winfw.dll', 'resources\wireguard.dll', 'resources\wintun.dll') {
            Check "file-$f" (Test-Path -LiteralPath (Join-Path $InstallDir $f) -PathType Leaf) (Join-Path $InstallDir $f)
        }
        Check 'no-split-tunnel-driver-shipped' (-not (Test-Path -LiteralPath (Join-Path $InstallDir 'resources\mullvad-split-tunnel.sys'))) 'mullvad-split-tunnel.sys is not installed'

        $svc = Get-Svc 'burrow-service'
        Check 'svc-burrow-service' ($null -ne $svc -and $svc.PathName -like "*Burrow\burrow-service.exe*service-run --backend owned*" -and $svc.StartName -eq 'LocalSystem' -and $svc.StartMode -eq 'Manual') `
            $(if ($svc) { "$($svc.PathName) | $($svc.StartName) | $($svc.StartMode) | $($svc.State)" } else { 'missing' })
        $vpnd = Get-Svc 'BurrowVpnd'
        Check 'svc-BurrowVpnd' ($null -ne $vpnd -and $vpnd.PathName -like '*Burrow\resources\burrow-mullvad-daemon.exe*--run-as-service*' -and $vpnd.StartName -eq 'LocalSystem') `
            $(if ($vpnd) { "$($vpnd.PathName) | $($vpnd.StartName) | $($vpnd.StartMode) | $($vpnd.State)" } else { 'missing' })
        Check 'svc-not-started-by-installer' ($svc -and $vpnd -and $svc.State -eq 'Stopped' -and $vpnd.State -eq 'Stopped') 'installer leaves both services stopped'
        Check 'no-stock-service-names' (-not (Get-Svc 'MullvadVPN') -and -not (Get-Svc 'Tailscale')) 'MSI registered no MullvadVPN/Tailscale service'

        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        Check 'path-env' ($machinePath -split ';' -contains $InstallDir -or $machinePath -split ';' -contains "$InstallDir\") "machine PATH has $InstallDir"

        $dataDir = Join-Path $env:ProgramData 'Burrow'
        if (Test-Path -LiteralPath $dataDir) {
            $acl = Get-Acl -LiteralPath $dataDir
            $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
            $ok = $acl.AreAccessRulesProtected -and -not ($sids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' })
            Check 'programdata-acl' $ok ("protected={0} sids={1} sddl={2}" -f $acl.AreAccessRulesProtected, ($sids -join ','), $acl.Sddl)
        } else {
            Check 'programdata-acl' $false "$dataDir was not created by the MSI"
        }

        # Burrow boots fail-closed (Mode A, lockdown on): once the daemon's
        # firewall is up the runner is offline, so check the block at once
        # and relax it through the CLI before the slower checks.
        Check 'dns-probe-positive-control-boot' (Test-Dns) 'the UDP DNS probe answers before Burrow starts'
        Register-Unblock 45
        Start-Service burrow-service
        Check 'cli-status' (Wait-Until { (Burrow status).Code -eq 0 } 40) 'burrow status exit 0 against the installed service'
        Check 'boot-fail-closed-blocks-traffic' (Wait-Until { -not (Test-Tcp '1.1.1.1') } 15) 'fresh install boots blocking: TCP 1.1.1.1:443 refused'
        Check 'boot-fail-closed-blocks-dns' (-not (Test-Dns)) 'fresh install boots blocking: UDP DNS to 1.1.1.1:53 gets no answer'
        $bootStatus = (Burrow status).Out
        $r = Burrow mode set C '--confirm-weaker'
        $r2 = Burrow lockdown off '--confirm-weaker'
        Check 'boot-lockdown-off' ($r2.Code -eq 0) "mode set C exit $($r.Code); lockdown off exit $($r2.Code): $(($r2.Out -split "`n")[0])"
        Check 'runner-online-after-unblock' (Wait-Until { Test-Online } 20) 'online after lockdown off (disconnected)'
        Unregister-Unblock
        Note "boot status: $($bootStatus -replace "`n", ' / ')"
        Check 'burrow-service-running' ((Get-Service burrow-service).Status -eq 'Running') "state $((Get-Service burrow-service).Status)"
        Check 'BurrowVpnd-started-by-service' ((Get-Service BurrowVpnd).Status -eq 'Running') "state $((Get-Service BurrowVpnd).Status)"
        $st = $null
        [void](Wait-Until { $script:st = Get-Status; $script:st -and $script:st.backend } 90)
        $st = $script:st
        if ($st) {
            $st | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $OutDir 'status-installed.json')
            Check 'status-json-owned' ($st.backend.kind -eq 'owned') "backend.kind=$($st.backend.kind)"
            Check 'status-json-not-connected' ($st.state -ne 'connected') "state=$($st.state) fail_closed=$($st.fail_closed) lockdown=$($st.lockdown) mode=$($st.mode)"
            Check 'tailnet-flavour-kernel' ($st.backend.tailnet_flavor -eq 'kernel') "no stock Tailscale installed: tailnet_flavor=$($st.backend.tailnet_flavor)"
        } else {
            Check 'status-json' $false 'burrow --json status did not return JSON with a backend'
        }
        foreach ($c in @(@('mode', 'get'), @('lockdown', 'status'), @('tailnet', 'status'), @('account', 'status'), @('--json', 'tailnet', 'status'), @('device', 'share', 'status'), @('settings', 'get'))) {
            $r = Invoke-Exe -Exe $BurrowExe -CliArgs $c -Log 'burrow-cli.log'
            Check "cli-$($c -join '-')" ($r.Code -eq 0) "exit $($r.Code): $(($r.Out -split "`n")[0])"
        }
        $diag = Join-Path $OutDir 'diagnostics-export.txt'
        $r = Burrow diagnostics export '--output' $diag
        Check 'cli-diagnostics-export' ($r.Code -eq 0 -and (Test-Path -LiteralPath $diag) -and (Get-Item -LiteralPath $diag).Length -gt 0) "exit $($r.Code)"
        $r = Burrow leak-check
        Note "burrow leak-check exit $($r.Code): $(($r.Out -split "`n")[0])"
        $r = Burrow relay list
        Note "burrow relay list exit $($r.Code), $(($r.Out -split "`n").Count) lines"

        $wfp = Get-Wfp 'service-started'
        Check 'wfp-no-stock-provider' ($wfp.StockProviders.Count -eq 0 -and $wfp.StockFilters.Count -eq 0) 'Burrow created nothing under the stock Mullvad provider keys'
        Note "burrow providers registered: $(($wfp.BurrowProviders | ForEach-Object { "$($_.Key)=$($_.Name)" }) -join '; ')"
        Check 'tailnetd-not-running-unprotected' (@(Get-BurrowTailscaled).Count -eq 0) 'Burrow tailscaled is not running while the tunnel is not verified (fail-closed)'
        $r = Burrow mode set A
        Note "mode set A exit $($r.Code): $(($r.Out -split "`n")[0])"
        Check 'runner-online-in-mode-a-unlocked' (Wait-Until { Test-Online } 30) 'online in Mode A, disconnected, lockdown off'
    }

    'Block' {
        Check 'online-before' (Test-Online) 'online before the block tests'
        Check 'dns-probe-positive-control' (Test-Dns) 'the UDP DNS probe answers while nothing blocks'
        # Each block window stays well under GitHub's ~90 s offline limit.
        # 1. Connect without an account: must fail closed.
        Register-Unblock 45
        try {
            $r = Burrow connect
            # Without an account the daemon keeps trying: Burrow reports
            # "connecting" (its tunnel state blocks) or "blocked"; never
            # anything that claims the tunnel is up or the guard is off.
            $blocked = Wait-Until { $s = Get-Status; $s -and $s.state -in 'blocked', 'connecting' } 20
            $offline = Wait-Until { -not (Test-Tcp '1.1.1.1') } 10
            $dnsBlocked = -not (Test-Dns)
            $s = Get-Status
            $human = (Burrow status).Out
            $wfp = Get-Wfp 'no-account-connect'
            $r2 = Burrow disconnect
            $back = Wait-Until { Test-Online } 20
        } finally { Unregister-Unblock }
        Note "burrow connect (no account) exit $($r.Code): $($r.Out)"
        $s | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $OutDir 'status-no-account-connect.json')
        Check 'no-account-connect-not-connected' $blocked "state=$($s.state) fail_closed=$($s.fail_closed) | $($human -replace "`n", ' / ')"
        Check 'no-account-connect-traffic-blocked' $offline 'TCP 1.1.1.1:443 blocked while fail-closed'
        Check 'no-account-connect-dns-blocked' $dnsBlocked 'UDP DNS to 1.1.1.1:53 blocked while fail-closed'
        Check 'no-account-connect-burrow-filters' ($wfp.BurrowFilters.Count -gt 0) "$($wfp.BurrowFilters.Count) filters under Burrow's provider; block filters: $(@($wfp.BurrowFilters | Where-Object { $_.Action -match 'BLOCK' }).Count)"
        Check 'no-account-connect-no-stock-filters' ($wfp.StockFilters.Count -eq 0) "$($wfp.StockFilters.Count) filters under stock Mullvad provider"
        Check 'no-account-tailnetd-not-running' (@(Get-BurrowTailscaled).Count -eq 0) 'Burrow tailscaled not started while blocked'
        Check 'disconnect-after-block' ($r2.Code -eq 0) "exit $($r2.Code): $(($r2.Out -split "`n")[0])"
        Check 'disconnect-restores-traffic' $back 'TCP 443 reachable after burrow disconnect (lockdown off)'
        $s = Get-Status
        Check 'disconnect-state' ($s -and $s.state -eq 'disconnected') "state=$($s.state) fail_closed=$($s.fail_closed)"

        # 2. Lockdown on: blocks while disconnected; refused off in Mode A.
        Register-Unblock 45
        try {
            $r = Burrow lockdown on
            $st = (Burrow lockdown status).Out
            $offline = Wait-Until { -not (Test-Tcp '1.1.1.1') } 10
            $dnsBlocked = -not (Test-Dns)
            $wfp = Get-Wfp 'lockdown-on'
            $refused = Burrow lockdown off '--confirm-weaker'
            $rc = Burrow mode set C '--confirm-weaker'
            $off = Burrow lockdown off '--confirm-weaker'
            $back = Wait-Until { Test-Online } 20
        } finally { Unregister-Unblock }
        Check 'lockdown-on' ($r.Code -eq 0) "exit $($r.Code): $(($r.Out -split "`n")[0])"
        Check 'lockdown-status-on' ($st -match 'lockdown on') 'burrow lockdown status reports on'
        Check 'lockdown-blocks-traffic' $offline 'TCP 1.1.1.1:443 blocked with lockdown on'
        Check 'lockdown-blocks-dns' $dnsBlocked 'UDP DNS to 1.1.1.1:53 blocked with lockdown on'
        Check 'lockdown-burrow-filters' ($wfp.BurrowFilters.Count -gt 0) "$($wfp.BurrowFilters.Count) filters under Burrow's provider; block filters: $(@($wfp.BurrowFilters | Where-Object { $_.Action -match 'BLOCK' }).Count)"
        Check 'lockdown-no-stock-filters' ($wfp.StockFilters.Count -eq 0) 'nothing under the stock provider'
        # Contract (docs/testing/cli-contract.md): lockdown off is refused in Mode A.
        Check 'lockdown-off-refused-in-mode-a' ($refused.Code -in 2, 4) "exit $($refused.Code): $(($refused.Out -split "`n")[0])"
        Note "mode set C exit $($rc.Code): $(($rc.Out -split "`n")[0])"
        Check 'lockdown-off' ($off.Code -eq 0) "exit $($off.Code): $(($off.Out -split "`n")[0])"
        Check 'lockdown-off-restores-traffic' $back 'TCP 443 reachable after lockdown off'
        $wfp = Get-Wfp 'lockdown-off'
        Note "burrow filters after lockdown off: $($wfp.BurrowFilters.Count)"
        $r = Burrow mode set A
        Note "mode set A exit $($r.Code): $($r.Out)"
        Check 'online-after-block-phase' (Wait-Until { Test-Online } 20) 'runner online after Block'
    }

    'SideBySide' {
        Write-Marker
        New-Item -ItemType Directory -Force -Path $StockDir | Out-Null
        Snap 'pre-stock'
        $wfpPre = Get-Wfp 'pre-stock'

        # Stock Tailscale: the version Burrow supports, digest pinned in packaging/checksums.toml.
        $tsMsi = Join-Path $StockDir 'tailscale-setup-1.104.5-amd64.msi'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://pkgs.tailscale.com/stable/tailscale-setup-1.104.5-amd64.msi' -OutFile $tsMsi
        $pinned = (Select-String -LiteralPath (Join-Path $Repo 'packaging\checksums.toml') -Pattern '^msi_sha256\s*=\s*"([0-9a-f]{64})"').Matches[0].Groups[1].Value
        $digest = (Get-FileHash -LiteralPath $tsMsi -Algorithm SHA256).Hash.ToLowerInvariant()
        Check 'stock-tailscale-digest' ($digest -eq $pinned) "sha256 $digest"
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$tsMsi`"", '/qn', '/norestart', '/l*v', "`"$OutDir\stock-tailscale-install.log`"")
        Check 'stock-tailscale-install' ($p.ExitCode -in 0, 3010) "msiexec exit $($p.ExitCode)"
        Check 'stock-tailscale-running' (Wait-Until { (Get-Service Tailscale -ErrorAction SilentlyContinue).Status -eq 'Running' } 120) 'Tailscale service Running'

        # Stock Mullvad VPN: a version the arbiter supports (2026.6), signature checked.
        $mvExe = Join-Path $StockDir 'MullvadVPN-2026.6.exe'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/mullvad/mullvadvpn-app/releases/download/2026.6/MullvadVPN-2026.6.exe' -OutFile $mvExe
        $sig = Get-AuthenticodeSignature -LiteralPath $mvExe
        Check 'stock-mullvad-signature' ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'Mullvad') "$($sig.Status) $($sig.SignerCertificate.Subject)"
        $p = Start-Process -FilePath $mvExe -ArgumentList '/S' -Wait -PassThru
        Check 'stock-mullvad-install' ($p.ExitCode -eq 0) "installer exit $($p.ExitCode)"
        Check 'stock-mullvad-running' (Wait-Until { (Get-Service MullvadVPN -ErrorAction SilentlyContinue).Status -eq 'Running' } 180) 'MullvadVPN service Running'
        Check 'stock-mullvad-cli' (Wait-Until { (Invoke-Exe -Exe $MullvadCliExe -CliArgs @('status') -Log 'stock-cli.log').Code -eq 0 } 60) 'mullvad status answers'
        Get-Process | Where-Object { $_.ProcessName -match '^(Mullvad VPN|tailscale-ipn)$' } | Stop-Process -Force -ErrorAction SilentlyContinue
        Check 'online-with-stock-apps' (Wait-Until { Test-Online } 60) 'online with both stock apps installed (disconnected, lockdown off)'

        # All four services side by side.
        foreach ($n in 'MullvadVPN', 'Tailscale', 'burrow-service', 'BurrowVpnd') {
            Check "running-$n" ((Get-Service $n -ErrorAction SilentlyContinue).Status -eq 'Running') "$n $((Get-Service $n -ErrorAction SilentlyContinue).Status)"
        }
        $st = Get-Driver 'mullvad-split-tunnel'
        Check 'split-tunnel-driver-is-stock' ($null -ne $st -and $st.PathName -notmatch '\\Burrow\\') $(if ($st) { "$($st.PathName) $($st.State)" } else { 'mullvad-split-tunnel not installed by the stock app' })
        $wfp = Get-Wfp 'stock-installed'
        Note "stock mullvad providers: $(($wfp.StockProviders | ForEach-Object { "$($_.Key)=$($_.Name)" }) -join '; ')"
        $bSub = @($wfp.SubLayers | Where-Object { $BurrowProviders -contains $_.Provider } | ForEach-Object Key)
        $sSub = @($wfp.SubLayers | Where-Object { $StockProviders -contains $_.Provider } | ForEach-Object Key)
        Note "sublayers burrow=[$($bSub -join ',')] stock=[$($sSub -join ',')]"
        Check 'wfp-sublayers-disjoint' (@($bSub | Where-Object { $sSub -contains $_ }).Count -eq 0) 'no sublayer key shared between Burrow and stock Mullvad'
        Check 'wfp-providers-distinct' (@($wfp.Providers | Where-Object { $BurrowProviders -contains $_.Key -and $StockProviders -contains $_.Key }).Count -eq 0 -and @($BurrowProviders | Where-Object { $StockProviders -contains $_ }).Count -eq 0) 'Burrow and stock provider keys differ'
        $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Sort-Object Name)
        $adapters | Format-Table -AutoSize Name, InterfaceDescription, Status, InterfaceGuid | Out-String -Width 250 | Set-Content -LiteralPath (Join-Path $OutDir 'adapters-stock-installed.txt')
        Note "adapters: $(($adapters | ForEach-Object { "$($_.Name) [$($_.InterfaceDescription)]" }) -join '; ')"
        Check 'stock-tailscale-adapter' (@($adapters | Where-Object { $_.Name -eq 'Tailscale' -or $_.InterfaceDescription -match 'Tailscale' }).Count -ge 1) 'stock Tailscale adapter present'

        # S1-style: Burrow restarts its services next to the stock apps; nothing stock changes.
        Snap 'stock-before-burrow-restart'
        Restart-Service burrow-service -Force
        Check 'burrow-service-restarted' (Wait-Until { (Get-Service burrow-service).Status -eq 'Running' -and (Burrow status).Code -eq 0 } 90) 'burrow-service back and answering'
        $s = $null
        [void](Wait-Until { $script:s2 = Get-Status; $script:s2 -and $script:s2.backend -and $script:s2.backend.tailnet_flavor } 60)
        $s = $script:s2
        $s | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $OutDir 'status-side-by-side.json')
        Check 'tailnet-flavour-userspace' ($s -and $s.backend.tailnet_flavor -eq 'userspace') "stock Tailscale installed: tailnet_flavor=$(if ($s) { $s.backend.tailnet_flavor })"
        Start-Sleep -Seconds 20
        Snap 'stock-after-burrow-restart'
        Compare-Snap 'do-not-disturb-burrow-restart' 'stock-before-burrow-restart' 'stock-after-burrow-restart'

        Register-Unblock 45
        try {
            # Arbiter, stock disconnected + lockdown off: Burrow is not refused for it.
            $r = Burrow connect
            Start-Sleep -Seconds 10
            $h = (Burrow status).Out
            Check 'arbiter-clear-when-stock-idle' ($h -notmatch [regex]::Escape($ExternalVpnText)) "stock idle; burrow status: $($h -replace "`n", ' / ')"
            Burrow disconnect | Out-Null
            Check 'online-after-arbiter-clear' (Wait-Until { Test-Online } 20) 'online after burrow disconnect'
            Unregister-Unblock

            # Arbiter, stock blocking (lockdown on): ExternalVpnActive.
            Register-Unblock 45
            $r = Invoke-Exe -Exe $MullvadCliExe -CliArgs @('lockdown-mode', 'set', 'on') -Log 'stock-cli.log'
            Check 'stock-lockdown-on' ($r.Code -eq 0) "mullvad lockdown-mode set on: exit $($r.Code)"
            $r = Burrow connect
            Note "burrow connect with stock blocking: exit $($r.Code): $($r.Out)"
            $ext = Wait-Until { (Burrow status).Out -match [regex]::Escape($ExternalVpnText) } 15
            $h = (Burrow status).Out
            $sj = Get-Status
            Check 'arbiter-external-vpn-active' $ext "burrow status: $($h -replace "`n", ' / ')"
            Check 'arbiter-blocked-fail-closed' ($sj -and $sj.state -eq 'blocked') "state=$(if ($sj) { $sj.state }) fail_closed=$(if ($sj) { $sj.fail_closed })"
            $wfp = Get-Wfp 'stock-lockdown-burrow-blocked'
            Check 'stock-lockdown-stock-filters' ($wfp.StockFilters.Count -gt 0) "$($wfp.StockFilters.Count) filters under the stock provider (stock lockdown)"
            Check 'arbiter-tailnetd-not-running' (@(Get-BurrowTailscaled).Count -eq 0) 'Burrow tailscaled not running while ExternalVpnActive'
            Burrow disconnect | Out-Null
            $r = Invoke-Exe -Exe $MullvadCliExe -CliArgs @('lockdown-mode', 'set', 'off') -Log 'stock-cli.log'
            Check 'stock-lockdown-off' ($r.Code -eq 0) "mullvad lockdown-mode set off: exit $($r.Code)"
            Check 'online-after-arbiter' (Wait-Until { Test-Online } 20) 'online after stock lockdown off and burrow disconnect'
            $ms = Invoke-Exe -Exe $MullvadCliExe -CliArgs @('status') -Log 'stock-cli.log'
            Check 'stock-mullvad-untouched-state' ($ms.Out -match 'Disconnected') "mullvad status: $($ms.Out)"
        } finally {
            if (-not (Test-Online)) {
                Invoke-Exe -Exe $MullvadCliExe -CliArgs @('lockdown-mode', 'set', 'off') -Log 'stock-cli.log' | Out-Null
                Burrow disconnect | Out-Null
                Check 'online-after-side-by-side' (Wait-Until { Test-Online } 30) 'runner back online after SideBySide'
            }
            Unregister-Unblock
        }
    }

    'Uninstall' {
        if (-not $MsiPath -or -not (Test-Path -LiteralPath $MsiPath)) { throw "MSI not found: $MsiPath" }
        $stockPresent = [bool](Get-Svc 'MullvadVPN')
        Snap 'pre-uninstall'
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/x', "`"$MsiPath`"", '/qn', '/norestart', '/l*v', "`"$OutDir\msi-uninstall.log`"")
        Check 'msi-uninstall' ($p.ExitCode -in 0, 3010) "msiexec /x exit code $($p.ExitCode)"
        Start-Sleep -Seconds 5
        Snap 'post-uninstall'
        if ($stockPresent) {
            Compare-Snap 'do-not-disturb-uninstall' 'pre-uninstall' 'post-uninstall'
            Check 'stock-services-running-after-uninstall' (Stock-Running) "MullvadVPN=$((Get-Service MullvadVPN).Status) Tailscale=$((Get-Service Tailscale).Status)"
            $ms = Invoke-Exe -Exe $MullvadCliExe -CliArgs @('status') -Log 'stock-cli.log'
            Check 'stock-mullvad-cli-after-uninstall' ($ms.Code -eq 0) "mullvad status: $($ms.Out)"
            $ts = Invoke-Exe -Exe $TailscaleExe -CliArgs @('version') -Log 'stock-cli.log'
            Check 'stock-tailscale-cli-after-uninstall' ($ts.Code -eq 0) "tailscale version: $(($ts.Out -split "`n")[0])"
            Check 'stock-tailscale-adapter-after-uninstall' (@(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Tailscale' -or $_.InterfaceDescription -match 'Tailscale' }).Count -ge 1) 'stock Tailscale adapter still present'
            $sd = Get-Driver 'mullvad-split-tunnel'
            Check 'stock-split-tunnel-driver-after-uninstall' ($null -ne $sd) $(if ($sd) { "$($sd.PathName) $($sd.State)" } else { 'missing' })
        } else {
            Note 'stock apps were not installed in this run; do-not-disturb comparison skipped'
        }
        Check 'burrow-services-removed' (-not (Get-Svc 'burrow-service') -and -not (Get-Svc 'BurrowVpnd')) 'burrow-service and BurrowVpnd are gone'
        Check 'burrow-files-removed' (-not (Test-Path -LiteralPath $InstallDir)) "$InstallDir removed"
        Check 'burrow-processes-gone' (@(Get-Process | Where-Object { $_.Path -and $_.Path -like "$InstallDir\*" }).Count -eq 0) 'no process runs from the install dir'
        $wfp = Get-Wfp 'post-uninstall'
        Check 'burrow-wfp-removed' ($wfp.BurrowFilters.Count -eq 0) "$($wfp.BurrowFilters.Count) filters left under Burrow's providers"
        Note "burrow providers left: $(($wfp.BurrowProviders | ForEach-Object { "$($_.Key)=$($_.Name)" }) -join '; ')"
        Check 'burrow-adapter-gone' (@(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Burrow' -or $_.Name -eq 'BurrowTailnet' }).Count -eq 0) 'no Burrow/BurrowTailnet adapter'
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        Check 'path-env-removed' (-not ($machinePath -split ';' | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) 'install dir removed from machine PATH'
        Check 'online-after-uninstall' (Wait-Until { Test-Online } 30) 'online after uninstall'
        foreach ($d in (Join-Path $env:ProgramData 'Burrow'), (Join-Path $env:ProgramData 'Burrow VPN Daemon')) {
            if (Test-Path -LiteralPath $d) { Note "left in place (state, by design): ${d}: $((Get-ChildItem -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($d.Length) }) -join ', ')" }
            else { Note "removed: $d" }
        }
    }

    'Diagnose' {
        # The SCM service's stdout goes nowhere: run the same body in a console
        # for a minute to capture its log.
        if (-not (Test-Path -LiteralPath $ServiceExe)) { Note 'burrow-service.exe not installed; nothing to diagnose'; exit 0 }
        Stop-Service burrow-service -Force -ErrorAction SilentlyContinue
        $log = Join-Path $OutDir 'burrow-service-console.log'
        $err = Join-Path $OutDir 'burrow-service-console.err.log'
        $env:BURROW_LOG = 'debug'
        $p = Start-Process -FilePath $ServiceExe -ArgumentList 'run', '--backend', 'owned' -PassThru -NoNewWindow -RedirectStandardOutput $log -RedirectStandardError $err
        Start-Sleep -Seconds 20
        Burrow status | Out-Null
        Burrow '--json' 'status' | Out-Null
        Start-Sleep -Seconds 30
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } else { Note "console service exited with $($p.ExitCode)" }
        Get-Content -LiteralPath $log, $err -ErrorAction SilentlyContinue | Select-Object -Last 200 | ForEach-Object { Write-Host $_ }
        exit 0
    }

    'Collect' {
        $dst = Join-Path $OutDir 'logs'
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        foreach ($d in (Join-Path $env:ProgramData 'Burrow VPN Daemon'), (Join-Path $env:ProgramData 'Burrow'), (Join-Path $env:ProgramData 'Mullvad VPN')) {
            if (Test-Path -LiteralPath $d) {
                $name = (Split-Path -Leaf $d) -replace ' ', '_'
                Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in '.log', '.txt', '.json' -and $_.Name -notmatch 'account|device|settings' } |
                    ForEach-Object { $t = Join-Path $dst ($name + '_' + ($_.FullName.Substring($d.Length + 1) -replace '[\\/]', '_')); Copy-Item -LiteralPath $_.FullName -Destination $t -Force -ErrorAction SilentlyContinue }
            }
        }
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 200 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match 'Burrow|Mullvad|Tailscale|burrow' } |
            Format-List TimeCreated, Id, LevelDisplayName, Message | Out-String -Width 300 | Set-Content -LiteralPath (Join-Path $dst 'scm-events.txt')
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller' } -MaxEvents 50 -ErrorAction SilentlyContinue |
            Format-List TimeCreated, Id, Message | Out-String -Width 300 | Set-Content -LiteralPath (Join-Path $dst 'msi-events.txt')
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 2 } -MaxEvents 50 -ErrorAction SilentlyContinue |
            Format-List TimeCreated, ProviderName, Id, Message | Out-String -Width 300 | Set-Content -LiteralPath (Join-Path $dst 'app-errors.txt')
        Get-Service | Where-Object { $_.Name -match 'burrow|mullvad|tailscale|wireguard|wintun' } | Format-Table -AutoSize Name, Status, StartType | Out-String | Set-Content -LiteralPath (Join-Path $dst 'services.txt')
        exit 0
    }
}

if ($script:Failed -gt 0) {
    Write-Host "::error::$Phase phase: $($script:Failed) check(s) failed"
    exit 1
}
Write-Host "$Phase phase: all checks passed"
