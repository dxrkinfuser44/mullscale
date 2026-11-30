# Dot-source: compiles BurrowMonitor.cs once per session and defines Get-BurrowTscHz.
if (-not ('BurrowMonitor.Sampler' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'BurrowMonitor.cs')
}

function Get-BurrowTscHz {
    $hz = [BurrowMonitor.Sampler]::CalibrateTscHz(1000)
    $nominal = 0
    try {
        $v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0', '~MHz', 0)
        $nominal = [double]$v * 1e6
    } catch { }
    # The invariant TSC ticks at the nominal clock ('~MHz'); the cycle sum
    # under-counts slightly (idle C-state accounting), so prefer nominal.
    Write-Host ("TSC: nominal {0:N0} MHz, cycle-sum calibration {1:N0} MHz" -f ($nominal / 1e6), ($hz / 1e6))
    if ($nominal -gt 0) { $nominal } else { $hz }
}
