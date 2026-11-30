<#
.SYNOPSIS
  HYPER-V HOST. Run the side-by-side test matrix in the test VM and write a JUnit report.
.DESCRIPTION
  For every scenario: Restore-VMCheckpoint, wait for PowerShell Direct, copy the harness
  into the guest, run the scenario through Invoke-Command -Session (guest scripts check
  the marker themselves), pull results back, record PASS/FAIL/SKIP.
  Nothing runs on the host except Hyper-V cmdlets on -VMName and file writes under -OutDir.
  Scenario IDs and pass criteria: docs/testing/windows-vm-harness.md section 3.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][System.Management.Automation.PSCredential]$Credential,
    [string]$Checkpoint = 'apps-installed',
    [ValidateSet('S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7', 'L1', 'L2', 'L3')][string[]]$Scenario = @('S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7', 'L1', 'L2', 'L3'),
    [string]$MullvadAccountFile,
    [string]$RelayEndpoint,   # e.g. 185.65.135.1:51820, the relay Burrow is pinned to for S3/S7
    [string]$TailnetProbeUrl, # e.g. http://100.101.102.103:8080/ served by a peer in the test tailnet
    [string]$OutDir = (Join-Path $PSScriptRoot 'results')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\BurrowVmGuard.psm1') -Force
[void](Assert-HostSide -VMName $VMName)

$needsAccount = @('S2', 'S3', 'S6', 'S7', 'L1', 'L2', 'L3')
$runDir = Join-Path $OutDir (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$G = 'C:\burrow-test\harness\guest'

function Wait-Guest {
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline) {
        try {
            $s = New-PSSession -VMName $VMName -Credential $Credential -ErrorAction Stop
            return $s
        } catch { Start-Sleep -Seconds 5 }
    }
    throw "Guest '$VMName' not reachable over PowerShell Direct."
}

function Reset-Guest {
    $cp = Get-VMCheckpoint -VMName $VMName -Name $Checkpoint
    Restore-VMCheckpoint -VMSnapshot $cp -Confirm:$false
    if ((Get-VM -Name $VMName).State -ne 'Running') { Start-VM -Name $VMName }
    $s = Wait-Guest
    Invoke-Command -Session $s -ScriptBlock { Remove-Item 'C:\burrow-test\harness' -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory 'C:\burrow-test\harness', 'C:\burrow-test\out' -Force | Out-Null }
    Copy-Item -ToSession $s -Path (Join-Path $PSScriptRoot '*') -Destination 'C:\burrow-test\harness' -Recurse -Force -Exclude 'results'
    return $s
}

# Guest-side scenario bodies. Each receives a hashtable and returns @{ ok = bool; detail = string }.
# Every body starts by dot-sourcing nothing from the host; it calls guest scripts that re-check the marker.
$common = {
    param($A)
    $ErrorActionPreference = 'Stop'
    Import-Module 'C:\burrow-test\harness\lib\BurrowVmGuard.psm1' -Force
    [void](Assert-GuestSide -VMName $A.VMName)
    $out = 'C:\burrow-test\out'
    $G = 'C:\burrow-test\harness\guest'
    function Snap($n) { & "$G\snapshot-state.ps1" -VMName $A.VMName -OutFile "$out\$n.json" | Out-Null }
    function Cmp($b, $a) {
        $r = & "$G\compare-state.ps1" -VMName $A.VMName -Before "$out\$b.json" -After "$out\$a.json" -ReportFile "$out\diff-$b-$a.txt"
        return @{ ok = ($LASTEXITCODE -eq 0); detail = ($r -join "`n") }
    }
    function BurrowCli { & 'C:\Program Files\Burrow\burrow.exe' @args 2>&1 | Out-String }
    function MullvadCli { & 'C:\Program Files\Mullvad VPN\resources\mullvad.exe' @args 2>&1 | Out-String }
    function Wait-Until([scriptblock]$Cond, [int]$Seconds) {
        $end = (Get-Date).AddSeconds($Seconds)
        while ((Get-Date) -lt $end) { if (& $Cond) { return $true }; Start-Sleep -Seconds 1 }
        return $false
    }
    function Login {
        if ($A.Account) { MullvadCli account login $A.Account | Out-Null }
    }
}

$bodies = @{
    S1 = {
        param($A)
        Snap 'before'
        Start-Service BurrowVpnd; Start-Service burrow-service -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 60
        Stop-Service burrow-service -ErrorAction SilentlyContinue; Stop-Service BurrowVpnd
        Snap 'after'
        $r = Cmp 'before' 'after'
        $running = ((Get-Service MullvadVPN).Status -eq 'Running') -and ((Get-Service Tailscale).Status -eq 'Running')
        if (-not $running) { $r.ok = $false; $r.detail += "`nstock services not running" }
        $r
    }
    S2 = {
        param($A)
        Login; MullvadCli connect | Out-Null
        if (-not (Wait-Until { (MullvadCli status) -match 'Connected' } 60)) { return @{ ok = $false; detail = 'stock never connected' } }
        Snap 'before'
        $o = BurrowCli connect
        Start-Sleep -Seconds 10
        $st = BurrowCli status
        Snap 'after'
        $r = Cmp 'before' 'after'
        $ok = $r.ok -and ($st -match 'ExternalVpnActive') -and ((MullvadCli status) -match 'Connected')
        @{ ok = $ok; detail = "burrow connect: $o`nburrow status: $st`n$($r.detail)" }
    }
    S3 = {
        param($A)
        BurrowCli connect | Out-Null
        if (-not (Wait-Until { (BurrowCli status) -match 'Connected|Protected' } 90)) { return @{ ok = $false; detail = 'burrow never connected' } }
        & "$G\capture.ps1" -VMName $A.VMName -Action Start -Name S3 | Out-Null
        Login; MullvadCli connect | Out-Null
        $blocked = Wait-Until { (BurrowCli status) -match 'Blocked' -and (BurrowCli status) -match 'installed Mullvad VPN app is connected or blocking' } 10
        $tailnetdGone = Wait-Until { -not (Get-Process -Name 'burrow-tailnetd', 'tailscaled' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '*Burrow*' }) } 10
        Start-Sleep -Seconds 20
        & "$G\capture.ps1" -VMName $A.VMName -Action Stop -Name S3 | Out-Null
        $allowed = @($A.Relay) + @((MullvadCli status -v) -split "`n" | Select-String -Pattern '(\d+\.\d+\.\d+\.\d+:\d+)' -AllMatches | ForEach-Object { $_.Matches.Value })
        $cap = & "$G\capture.ps1" -VMName $A.VMName -Action Summarize -Name S3 -AllowedUdp $allowed
        $capOk = ($LASTEXITCODE -eq 0)
        @{ ok = ($blocked -and $tailnetdGone -and $capOk); detail = "blocked=$blocked tailnetdGone=$tailnetdGone`n$($cap -join "`n")" }
    }
    S4 = {
        param($A)
        & 'C:\Program Files\Tailscale\tailscale.exe' set --accept-dns=true | Out-Null
        Snap 'before'
        BurrowCli tailnet up | Out-Null
        $up = Wait-Until { (BurrowCli tailnet status) -match 'Running' } 60
        BurrowCli tailnet down | Out-Null
        Start-Sleep -Seconds 5
        Snap 'after'
        $r = Cmp 'before' 'after'
        $ts = & 'C:\Program Files\Tailscale\tailscale.exe' status --json | ConvertFrom-Json
        $ok = $r.ok -and $up -and ($ts.BackendState -eq 'Running')
        @{ ok = $ok; detail = "tailnetd up=$up stock=$($ts.BackendState)`n$($r.detail)" }
    }
    S5 = {
        param($A)
        Snap 'before'
        Start-Service BurrowVpnd; Start-Sleep -Seconds 20; Stop-Service BurrowVpnd
        $msi = Get-ChildItem 'C:\burrow-test\dist' -Filter '*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($msi) {
            Start-Process msiexec.exe -ArgumentList '/x', "`"$($msi.FullName)`"", '/qn' -Wait
            Start-Process msiexec.exe -ArgumentList '/i', "`"$($msi.FullName)`"", '/qn' -Wait
        }
        Snap 'after'
        $r = Cmp 'before' 'after'
        $log = Get-ChildItem "$env:ProgramData\Burrow VPN Daemon" -Filter '*.log' -Recurse -ErrorAction SilentlyContinue | Select-String -Pattern 'split tunnel' -SimpleMatch | Select-Object -First 3
        @{ ok = $r.ok; detail = "msi cycle=$([bool]$msi) log: $($log -join ' | ')`n$($r.detail)" }
    }
    S6 = {
        param($A)
        Login
        Snap 'before'
        BurrowCli connect | Out-Null
        $c = Wait-Until { (BurrowCli status) -match 'Connected|Protected' } 90
        Snap 'during'
        BurrowCli disconnect | Out-Null
        Start-Sleep -Seconds 5
        Snap 'after'
        $r1 = Cmp 'before' 'during'
        $r2 = Cmp 'before' 'after'
        MullvadCli lockdown-mode set on | Out-Null
        Snap 'lock-before'
        $refused = BurrowCli connect
        Start-Sleep -Seconds 10
        Snap 'lock-after'
        $r3 = Cmp 'lock-before' 'lock-after'
        MullvadCli lockdown-mode set off | Out-Null
        @{ ok = ($c -and $r1.ok -and $r2.ok -and $r3.ok); detail = "connected=$c`n$($r1.detail)`n$($r2.detail)`nlockdown: $refused`n$($r3.detail)" }
    }
    S7 = {
        param($A)
        BurrowCli connect | Out-Null
        if (-not (Wait-Until { (BurrowCli status) -match 'Connected|Protected' } 90)) { return @{ ok = $false; detail = 'burrow never connected' } }
        if (-not (Wait-Until { (BurrowCli tailnet status) -match 'Running' } 60)) { return @{ ok = $false; detail = 'tailnetd not running' } }
        & "$G\capture.ps1" -VMName $A.VMName -Action Start -Name S7 | Out-Null
        $probe = ''
        for ($i = 0; $i -lt 6; $i++) {
            $probe += (& curl.exe -s -m 10 --socks5-hostname 127.0.0.1:1055 $A.Probe 2>&1 | Out-String)
            Start-Sleep -Seconds 10
        }
        & "$G\capture.ps1" -VMName $A.VMName -Action Stop -Name S7 | Out-Null
        $cap = & "$G\capture.ps1" -VMName $A.VMName -Action Summarize -Name S7 -AllowedUdp @($A.Relay)
        $capOk = ($LASTEXITCODE -eq 0)
        @{ ok = ($capOk -and $probe.Length -gt 0); detail = "probe bytes=$($probe.Length)`n$($cap -join "`n")" }
    }
}
# Device lease scenarios need the stock GUI and a real account: operator-assisted.
foreach ($l in 'L1', 'L2', 'L3') {
    $bodies[$l] = [scriptblock]::Create(@'
param($A)
@{ ok = $false; manual = $true; detail = 'Operator-assisted: follow docs/testing/windows-vm-harness.md section 3 (' + $A.Id + ') in the VM console and record the result.' }
'@)
}

$account = $null
if ($MullvadAccountFile) { $account = (Get-Content -LiteralPath $MullvadAccountFile -Raw).Trim() }

$results = New-Object System.Collections.Generic.List[object]
foreach ($id in $Scenario) {
    $t0 = Get-Date
    if ($needsAccount -contains $id -and -not $account) {
        $results.Add([pscustomobject]@{ Id = $id; Status = 'SKIP'; Seconds = 0; Detail = 'needs a real Mullvad account (-MullvadAccountFile)' })
        continue
    }
    if (($id -eq 'S3' -or $id -eq 'S7') -and -not $RelayEndpoint) {
        $results.Add([pscustomobject]@{ Id = $id; Status = 'SKIP'; Seconds = 0; Detail = 'needs -RelayEndpoint' }); continue
    }
    if ($id -eq 'S7' -and -not $TailnetProbeUrl) {
        $results.Add([pscustomobject]@{ Id = $id; Status = 'SKIP'; Seconds = 0; Detail = 'needs -TailnetProbeUrl' }); continue
    }
    $status = 'FAIL'; $detail = ''
    $s = $null
    try {
        $s = Reset-Guest
        $args1 = @{ VMName = $VMName; Account = $account; Relay = $RelayEndpoint; Probe = $TailnetProbeUrl; Id = $id }
        $body = [scriptblock]::Create($common.ToString() + "`n" + '. {' + $bodies[$id].ToString() + '} $A')
        $r = Invoke-Command -Session $s -ScriptBlock $body -ArgumentList $args1
        $r = @($r | Where-Object { $_ -is [hashtable] -or $_ -is [System.Collections.IDictionary] -or ($_ -and $_.PSObject.Properties.Name -contains 'ok') })[-1]
        $detail = [string]$r.detail
        if ($r.PSObject.Properties.Name -contains 'manual' -or ($r -is [System.Collections.IDictionary] -and $r.Contains('manual'))) { $status = 'MANUAL' }
        elseif ($r.ok) { $status = 'PASS' }
        $dest = Join-Path $runDir $id
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Copy-Item -FromSession $s -Path 'C:\burrow-test\out\*', 'C:\burrow-test\cap\*' -Destination $dest -Recurse -Force -ErrorAction SilentlyContinue
    } catch {
        $detail = "harness error: $($_.Exception.Message)"
    } finally {
        if ($s) {
            # Never leave the account in the guest.
            Invoke-Command -Session $s -ErrorAction SilentlyContinue -ScriptBlock { & 'C:\Program Files\Mullvad VPN\resources\mullvad.exe' account logout 2>$null | Out-Null }
            Remove-PSSession $s
        }
    }
    $results.Add([pscustomobject]@{ Id = $id; Status = $status; Seconds = [int]((Get-Date) - $t0).TotalSeconds; Detail = $detail })
    Write-Output ('{0,-4} {1}' -f $id, $status)
}

# --- report ---
function ConvertTo-XmlText([string]$s) { [System.Security.SecurityElement]::Escape($s) }
$fails = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
$skips = @($results | Where-Object { $_.Status -in @('SKIP', 'MANUAL') }).Count
$xml = New-Object System.Text.StringBuilder
[void]$xml.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
[void]$xml.AppendLine(('<testsuite name="burrow-windows-vm" tests="{0}" failures="{1}" skipped="{2}">' -f $results.Count, $fails, $skips))
foreach ($r in $results) {
    [void]$xml.Append(('  <testcase classname="side-by-side" name="{0}" time="{1}">' -f $r.Id, $r.Seconds))
    switch ($r.Status) {
        'FAIL' { [void]$xml.Append(('<failure message="failed">{0}</failure>' -f (ConvertTo-XmlText $r.Detail))) }
        'SKIP' { [void]$xml.Append(('<skipped message="{0}"/>' -f (ConvertTo-XmlText $r.Detail))) }
        'MANUAL' { [void]$xml.Append(('<skipped message="manual: {0}"/>' -f (ConvertTo-XmlText $r.Detail))) }
    }
    [void]$xml.AppendLine('</testcase>')
}
[void]$xml.AppendLine('</testsuite>')
Set-Content -LiteralPath (Join-Path $runDir 'junit.xml') -Value $xml.ToString() -Encoding UTF8
$results | ForEach-Object { '{0,-4} {1,-6} {2}s  {3}' -f $_.Id, $_.Status, $_.Seconds, (($_.Detail -split "`n")[0]) } | Set-Content -LiteralPath (Join-Path $runDir 'summary.txt') -Encoding UTF8
Write-Output "report: $runDir"
if ($fails -gt 0) { exit 1 }
