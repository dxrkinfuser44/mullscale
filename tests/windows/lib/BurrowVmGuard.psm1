# Safety guards for the Burrow Windows VM harness.
# Windows PowerShell 5.1 compatible (the guest runs 5.1).
Set-StrictMode -Version 2.0

$script:MarkerPath = 'C:\burrow-test-vm.marker'

function Get-BurrowMarkerPath { $script:MarkerPath }

function Test-VMNameSyntax {
    param([Parameter(Mandatory)][string]$VMName)
    if ([string]::IsNullOrWhiteSpace($VMName)) { return $false }
    if ($VMName -match '[\*\?\[\]]') { return $false }
    return $true
}

# Host side: only ever act on one exactly-named Hyper-V VM, never on this machine.
function Assert-HostSide {
    param(
        [Parameter(Mandatory)][string]$VMName,
        [switch]$AllowMissingVM
    )
    if (-not (Test-VMNameSyntax -VMName $VMName)) {
        throw "Refusing: -VMName '$VMName' is empty or contains wildcard characters."
    }
    if ($VMName -ieq $env:COMPUTERNAME) {
        throw "Refusing: -VMName equals this computer's name ($env:COMPUTERNAME)."
    }
    if (Test-Path -LiteralPath $script:MarkerPath) {
        throw "Refusing: $($script:MarkerPath) exists here, so this is a test guest, not the Hyper-V host. Run host scripts on the host."
    }
    if (-not (Get-Command -Name Get-VM -ErrorAction SilentlyContinue)) {
        throw 'Refusing: the Hyper-V PowerShell module is not available.'
    }
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    if ($AllowMissingVM) { return $vm }
    if ($null -eq $vm) { throw "Refusing: no Hyper-V VM named exactly '$VMName'." }
    if (@($vm).Count -ne 1) { throw "Refusing: '$VMName' matches more than one VM." }
    return $vm
}

# Guest side: refuse unless the setup marker names this VM and WMI says we are a VM.
function Assert-GuestSide {
    param([Parameter(Mandatory)][string]$VMName)
    if (-not (Test-VMNameSyntax -VMName $VMName)) {
        throw "Refusing: -VMName '$VMName' is empty or contains wildcard characters."
    }
    if (-not (Test-Path -LiteralPath $script:MarkerPath -PathType Leaf)) {
        throw "Refusing: $($script:MarkerPath) not found. This does not look like a Burrow test VM."
    }
    $marker = $null
    try {
        $marker = Get-Content -LiteralPath $script:MarkerPath -Raw | ConvertFrom-Json
    } catch {
        throw "Refusing: $($script:MarkerPath) is not valid JSON."
    }
    if ($null -eq $marker -or -not ($marker.PSObject.Properties.Name -contains 'vmName')) {
        throw "Refusing: marker has no vmName."
    }
    if ($marker.vmName -cne $VMName) {
        throw "Refusing: marker names VM '$($marker.vmName)', not '$VMName'."
    }
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($cs.Model -ne 'Virtual Machine' -or $cs.Manufacturer -notmatch 'Microsoft') {
        throw "Refusing: WMI reports '$($cs.Manufacturer) $($cs.Model)', not a Hyper-V guest."
    }
    return $marker
}

Export-ModuleMember -Function Get-BurrowMarkerPath, Test-VMNameSyntax, Assert-HostSide, Assert-GuestSide
