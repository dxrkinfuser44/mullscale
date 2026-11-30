<#
.SYNOPSIS
  GUEST ONLY. Read-only dump of stock-owned state to JSON.
.DESCRIPTION
  Refuses to run unless C:\burrow-test-vm.marker names -VMName and the machine is a
  Hyper-V guest. Reads only: services, registry, firewall rules, WFP (netsh, read-only),
  adapters, routes. Writes only the output JSON and temporary netsh XML under OutDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][string]$OutFile,
    [string]$StockProviderPattern = '^(Mullvad VPN|Tailscale)',
    # The fork keeps upstream's provider display names ("Mullvad VPN", ...);
    # only its keys differ (patch 0012). Providers with these keys are
    # Burrow's, never stock, whatever their name.
    [string[]]$BurrowProviderKeys = @('{4d51a57c-0461-4bd7-90bb-2581312725a9}', '{897a8343-3e2a-49b2-a1f2-2067994b00a3}'),
    [string[]]$StockServices = @('MullvadVPN', 'Tailscale', 'mullvad-split-tunnel', 'wintun', 'WireGuard', 'wireguard', 'BurrowVpnd')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\BurrowVmGuard.psm1') -Force
[void](Assert-GuestSide -VMName $VMName)

function Get-ServiceConfig {
    param([string]$Name)
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        $svc = Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    }
    if ($null -eq $svc) { return $null }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $reg = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
    $o = [ordered]@{
        pathName     = [string]$svc.PathName
        startMode    = [string]$svc.StartMode
        serviceType  = [string]$svc.ServiceType
        startName    = [string]$svc.StartName
        displayName  = [string]$svc.DisplayName
        errorControl = [string]$svc.ErrorControl
    }
    if ($null -ne $reg) {
        foreach ($v in 'ImagePath', 'Start', 'Type', 'ErrorControl', 'Group', 'DependOnService') {
            if ($reg.PSObject.Properties.Name -contains $v) { $o["reg_$v"] = $reg.$v }
        }
    }
    return $o
}

function Get-RegistryValues {
    param([string]$Path)
    $o = [ordered]@{}
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    foreach ($n in ($item.GetValueNames() | Sort-Object)) {
        $v = $item.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
        if ($v -is [byte[]]) { $v = [System.BitConverter]::ToString($v) }
        $o[$n] = $v
    }
    return $o
}

# --- services ---
$services = [ordered]@{}
foreach ($n in $StockServices) {
    $c = Get-ServiceConfig -Name $n
    if ($null -ne $c) { $services[$n] = $c }
}

# --- NRPT (Tailscale MagicDNS) ---
$tsKey = 'HKLM:\SOFTWARE\Tailscale IPN'
$ruleIds = @()
$ts = Get-ItemProperty -LiteralPath $tsKey -ErrorAction SilentlyContinue
if ($null -ne $ts -and ($ts.PSObject.Properties.Name -contains 'NRPTRuleIDs')) { $ruleIds = @($ts.NRPTRuleIDs) }
$policyRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$rules = [ordered]@{}
if (Test-Path -LiteralPath $policyRoot) {
    foreach ($k in (Get-ChildItem -LiteralPath $policyRoot | Sort-Object PSChildName)) {
        $rules[$k.PSChildName] = Get-RegistryValues -Path $k.PSPath
    }
}
$nrpt = [ordered]@{ ruleIds = $ruleIds; rules = $rules }

# --- firewall rules by name ---
$firewall = [ordered]@{}
$fw = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like 'Tailscale*' -or $_.DisplayName -like 'Tailscale*' -or $_.Name -like 'Mullvad*' -or $_.DisplayName -like 'Mullvad*'
} | Sort-Object Name
foreach ($r in @($fw)) {
    $addr = $r | Get-NetFirewallAddressFilter
    $port = $r | Get-NetFirewallPortFilter
    $app = $r | Get-NetFirewallApplicationFilter
    $iface = $r | Get-NetFirewallInterfaceTypeFilter
    $firewall[$r.Name] = [ordered]@{
        displayName   = $r.DisplayName
        enabled       = [string]$r.Enabled
        direction     = [string]$r.Direction
        action        = [string]$r.Action
        profile       = [string]$r.Profile
        localAddress  = @($addr.LocalAddress)
        remoteAddress = @($addr.RemoteAddress)
        protocol      = [string]$port.Protocol
        localPort     = @($port.LocalPort)
        remotePort    = @($port.RemotePort)
        program       = [string]$app.Program
        interfaceType = [string]$iface.InterfaceType
    }
}

# --- WFP, grouped by provider ---
$tmp = Join-Path ([System.IO.Path]::GetDirectoryName($OutFile)) ('wfp-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$stateXml = Join-Path $tmp 'state.xml'
$filtersXml = Join-Path $tmp 'filters.xml'
& netsh.exe wfp show state file="$stateXml" | Out-Null
& netsh.exe wfp show filters file="$filtersXml" verbose=on | Out-Null

# netsh can write more than one XML document into one file (seen on
# windows-latest: a second root after </wfpstate>); keep the first root.
function Read-NetshXml([string]$Path) {
    $raw = Get-Content -LiteralPath $Path -Raw
    $m = [regex]::Match($raw, '<(?![?!])([A-Za-z_][\w.-]*)')
    if (-not $m.Success) { throw "no XML root element in $Path" }
    $close = "</$($m.Groups[1].Value)>"
    $end = $raw.IndexOf($close, $m.Index)
    if ($end -lt 0) { throw "no $close in $Path" }
    return [xml]$raw.Substring(0, $end + $close.Length)
}

# Null-safe child text/XML (strict mode throws on absent elements, and
# netsh omits empty ones such as weight/uint64).
function XText($Node, [string]$Path) {
    $n = $Node.SelectSingleNode($Path)
    if ($n) { return [string]$n.InnerText } else { return '' }
}
function XInner($Node, [string]$Path) {
    $n = $Node.SelectSingleNode($Path)
    if ($n) { return [string]$n.InnerXml } else { return '' }
}

$providerNames = @{}
if (Test-Path -LiteralPath $stateXml) {
    $sx = Read-NetshXml $stateXml
    foreach ($p in @($sx.SelectNodes('//providers/item'))) {
        $key = XText $p 'providerKey'
        if ($key) { $providerNames[$key] = XText $p 'displayData/name' }
    }
}
$wfpStock = [ordered]@{}
$wfpOther = [ordered]@{}
if (Test-Path -LiteralPath $filtersXml) {
    $fx = Read-NetshXml $filtersXml
    $byProvider = @{}
    foreach ($f in @($fx.SelectNodes('//filters/item'))) {
        $pk = XText $f 'providerKey'
        if (-not $pk) { $pk = '(none)' }
        if (-not $byProvider.ContainsKey($pk)) { $byProvider[$pk] = [ordered]@{} }
        $byProvider[$pk][(XText $f 'filterKey')] = [ordered]@{
            name        = XText $f 'displayData/name'
            layerKey    = XText $f 'layerKey'
            subLayerKey = XText $f 'subLayerKey'
            action      = XText $f 'action/type'
            weight      = (XText $f 'weight/uint64') + (XText $f 'weight/uint8') + (XText $f 'weight/type')
            flags       = XText $f 'flags'
            conditions  = XInner $f 'filterCondition'
        }
    }
    foreach ($pk in ($byProvider.Keys | Sort-Object)) {
        $name = if ($providerNames.ContainsKey($pk)) { $providerNames[$pk] } else { '' }
        $entry = [ordered]@{ name = $name; filterCount = $byProvider[$pk].Count; filters = $byProvider[$pk] }
        $burrowKey = $BurrowProviderKeys -contains $pk.ToLowerInvariant()
        if ($name -match $StockProviderPattern -and $name -notmatch 'Burrow' -and -not $burrowKey) { $wfpStock[$pk] = $entry }
        else { $wfpOther[$pk] = [ordered]@{ name = $name; filterCount = $byProvider[$pk].Count } }
    }
    # Stock providers with zero filters still count as stock objects.
    foreach ($pk in $providerNames.Keys) {
        $n = $providerNames[$pk]
        if ($n -match $StockProviderPattern -and $n -notmatch 'Burrow' -and -not ($BurrowProviderKeys -contains $pk.ToLowerInvariant()) -and -not $wfpStock.Contains($pk)) {
            $wfpStock[$pk] = [ordered]@{ name = $n; filterCount = 0; filters = [ordered]@{} }
        }
    }
}
Remove-Item -LiteralPath $tmp -Recurse -Force

# --- adapters and routes (info only) ---
$adapters = [ordered]@{}
foreach ($a in (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $adapters[$a.Name] = [ordered]@{ description = $a.InterfaceDescription; status = [string]$a.Status; guid = [string]$a.InterfaceGuid; ifIndex = $a.ifIndex }
}
$routes = @(Get-NetRoute -ErrorAction SilentlyContinue | Sort-Object DestinationPrefix, ifIndex | ForEach-Object {
    '{0} via {1} if {2} metric {3}' -f $_.DestinationPrefix, $_.NextHop, $_.InterfaceAlias, $_.RouteMetric
})

$snapshot = [ordered]@{
    meta     = [ordered]@{ vmName = $VMName; taken = (Get-Date).ToString('o'); build = [string][System.Environment]::OSVersion.Version }
    services = $services
    nrpt     = $nrpt
    firewall = $firewall
    wfp      = [ordered]@{ stock = $wfpStock; other = $wfpOther }
    adapters = $adapters
    routes   = $routes
}
$snapshot | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutFile -Encoding UTF8
Write-Output "snapshot written: $OutFile"
