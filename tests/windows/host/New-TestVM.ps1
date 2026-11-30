<#
.SYNOPSIS
  HYPER-V HOST. Create, prepare and checkpoint the disposable Burrow test VM.
.DESCRIPTION
  Acts only on the VM named by -VMName. Never changes virtual switches, the host network
  or host firewall: -SwitchName must name an external switch the operator already created.
  -Phase Prepare writes C:\burrow-test-vm.marker INSIDE THE GUEST via PowerShell Direct.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][ValidateSet('Create', 'Prepare', 'Checkpoint', 'Restore')][string]$Phase,
    [string]$IsoPath,
    [string]$SwitchName,
    [string]$VhdPath,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$CheckpointName
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\BurrowVmGuard.psm1') -Force

switch ($Phase) {
    'Create' {
        $existing = Assert-HostSide -VMName $VMName -AllowMissingVM
        if ($null -ne $existing) { throw "Refusing: VM '$VMName' already exists." }
        if (-not $IsoPath -or -not (Test-Path -LiteralPath $IsoPath)) { throw '-IsoPath to a Windows 11 ISO is required.' }
        if (-not $SwitchName) { throw '-SwitchName (an existing external switch) is required.' }
        $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
        if ($null -eq $sw) { throw "No switch '$SwitchName'. Create it by hand in Hyper-V Manager; this script never creates switches." }
        if ($sw.SwitchType -ne 'External') { throw "Switch '$SwitchName' is $($sw.SwitchType), expected External." }
        if (-not $VhdPath) { $VhdPath = Join-Path (Get-VMHost).VirtualHardDiskPath "$VMName.vhdx" }
        if (Test-Path -LiteralPath $VhdPath) { throw "Refusing: $VhdPath already exists." }
        if ($PSCmdlet.ShouldProcess($VMName, 'New-VM')) {
            New-VM -Name $VMName -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath $VhdPath -NewVHDSizeBytes 64GB -SwitchName $SwitchName | Out-Null
            Set-VM -Name $VMName -DynamicMemory -AutomaticCheckpointsEnabled $false -CheckpointType Standard
            Set-VMProcessor -VMName $VMName -Count 2
            Set-VMFirmware -VMName $VMName -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
            Set-VMKeyProtector -VMName $VMName -NewLocalKeyProtector
            Enable-VMTPM -VMName $VMName
            Enable-VMIntegrationService -VMName $VMName -Name 'Guest Service Interface'
            $dvd = Add-VMDvdDrive -VMName $VMName -Path $IsoPath -Passthru
            Set-VMFirmware -VMName $VMName -FirstBootDevice $dvd
            Write-Output "Created '$VMName'. Start it, install Windows from the console, then run -Phase Prepare."
        }
    }
    'Prepare' {
        [void](Assert-HostSide -VMName $VMName)
        if ($null -eq $Credential) { throw '-Credential (guest local admin) is required.' }
        $harness = Split-Path -Parent $PSScriptRoot
        $s = New-PSSession -VMName $VMName -Credential $Credential
        try {
            Invoke-Command -Session $s -ArgumentList $VMName -ScriptBlock {
                param($Name)
                $cs = Get-CimInstance Win32_ComputerSystem
                if ($cs.Model -ne 'Virtual Machine') { throw "Not a VM: $($cs.Model)" }
                $m = [ordered]@{ vmName = $Name; created = (Get-Date).ToString('o'); purpose = 'Burrow side-by-side test VM. Disposable.' }
                $m | ConvertTo-Json | Set-Content -LiteralPath 'C:\burrow-test-vm.marker' -Encoding UTF8
                New-Item -ItemType Directory -Path 'C:\burrow-test\harness', 'C:\burrow-test\cap', 'C:\burrow-test\out' -Force | Out-Null
                powercfg.exe /change standby-timeout-ac 0
                powercfg.exe /change hibernate-timeout-ac 0
            }
            Copy-Item -ToSession $s -Path (Join-Path $harness '*') -Destination 'C:\burrow-test\harness' -Recurse -Force
            Write-Output "Prepared '$VMName'. Install Mullvad VPN, Tailscale 1.104.5, Burrow (dist\windows), then checkpoint."
        } finally { Remove-PSSession $s }
    }
    'Checkpoint' {
        [void](Assert-HostSide -VMName $VMName)
        if (-not $CheckpointName) { throw '-CheckpointName is required.' }
        Checkpoint-VM -Name $VMName -SnapshotName $CheckpointName
        Write-Output "Checkpoint '$CheckpointName' taken."
    }
    'Restore' {
        [void](Assert-HostSide -VMName $VMName)
        if (-not $CheckpointName) { throw '-CheckpointName is required.' }
        $cp = Get-VMCheckpoint -VMName $VMName -Name $CheckpointName
        Restore-VMCheckpoint -VMSnapshot $cp -Confirm:$false
        Start-VM -Name $VMName
        Write-Output "Restored '$CheckpointName' and started '$VMName'."
    }
}
