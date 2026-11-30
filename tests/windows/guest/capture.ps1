<#
.SYNOPSIS
  GUEST ONLY. pktmon capture on the VM's physical (synthetic Hyper-V) NIC.
.EXAMPLE
  capture.ps1 -VMName BurrowLab -Action Start -Name S7
  capture.ps1 -VMName BurrowLab -Action Stop -Name S7
  capture.ps1 -VMName BurrowLab -Action Summarize -Name S7 -AllowedUdp 185.65.135.1:51820
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][ValidateSet('Start', 'Stop', 'Summarize')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Name,
    [string]$OutDir = 'C:\burrow-test\cap',
    [string[]]$AllowedUdp = @()
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\BurrowVmGuard.psm1') -Force
[void](Assert-GuestSide -VMName $VMName)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$etl = Join-Path $OutDir "$Name.etl"
$pcap = Join-Path $OutDir "$Name.pcapng"
$txt = Join-Path $OutDir "$Name.txt"

function Get-PhysicalComponentId {
    $nic = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    if ($nic.Count -ne 1) { throw "Expected exactly one physical NIC up, found $($nic.Count)." }
    $lines = & pktmon.exe list
    foreach ($l in $lines) {
        # pktmon list rows: "<id> <mac> <name>"; match on adapter description.
        if ($l -like "*$($nic[0].InterfaceDescription)*" -and $l -match '^\s*(\d+)\s') { return $Matches[1] }
    }
    throw "pktmon list has no component for '$($nic[0].InterfaceDescription)'."
}

switch ($Action) {
    'Start' {
        & pktmon.exe filter remove | Out-Null
        # No filter = all packets; add explicit IPv4/IPv6 filters so ARP noise is excluded.
        & pktmon.exe filter add BurrowIPv4 -d IPv4 | Out-Null
        & pktmon.exe filter add BurrowIPv6 -d IPv6 | Out-Null
        $id = Get-PhysicalComponentId
        & pktmon.exe start --capture --comp $id --pkt-size 0 --file-name $etl
        if ($LASTEXITCODE -ne 0) { throw "pktmon start failed ($LASTEXITCODE)" }
        Write-Output "capturing on component $id -> $etl"
    }
    'Stop' {
        & pktmon.exe stop
        & pktmon.exe etl2pcap $etl --out $pcap
        & pktmon.exe etl2txt $etl --out $txt
        & pktmon.exe filter remove | Out-Null
        Write-Output "pcapng: $pcap"
    }
    'Summarize' {
        if (-not (Test-Path -LiteralPath $txt)) { throw "No $txt; run -Action Stop first." }
        $allowed = @{}
        foreach ($a in $AllowedUdp) { $allowed[$a] = $true }
        $bad = New-Object System.Collections.Generic.List[string]
        $ok = 0
        foreach ($l in (Get-Content -LiteralPath $txt)) {
            # Typical etl2txt payload line: "... IP: 10.0.0.5.53000 > 185.65.135.1.51820: UDP, length 148"
            if ($l -notmatch '(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\.(\d+) > (\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\.(\d+): (\w+)') { continue }
            $src = "$($Matches[1]):$($Matches[2])"; $dst = "$($Matches[3]):$($Matches[4])"; $proto = $Matches[5]
            $linkLocal = ($Matches[3] -like '169.254.*' -or $Matches[3] -like 'fe80*' -or $Matches[3] -like 'ff0*' -or $Matches[3] -eq '255.255.255.255' -or $Matches[3] -like '224.*')
            $dhcp = ($Matches[4] -in @('67', '68', '546', '547'))
            if ($linkLocal -or $dhcp) { $ok++; continue }
            if ($proto -eq 'UDP' -and ($allowed.ContainsKey($dst) -or $allowed.ContainsKey($src))) { $ok++; continue }
            $bad.Add("$proto $src > $dst")
        }
        $uniq = @($bad | Sort-Object -Unique)
        if ($uniq.Count -eq 0) { Write-Output "PASS: $ok packets, all to allowed relay/link-local"; exit 0 }
        Write-Output "FAIL: $($bad.Count) packets to non-relay destinations"
        $uniq | Select-Object -First 50 | ForEach-Object { Write-Output "  $_" }
        exit 1
    }
}
