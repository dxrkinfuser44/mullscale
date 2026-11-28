# Time to first presented frame, burrow-lite vs burrow-ui, interleaved
# (lite, ui, lite, ui, ...) so machine load drifts affect both equally.
# Back-to-back launches of the same exe were bimodal (~350 / ~800 ms) on
# the test machine; interleaving removed that.
#   pwsh tools/ui-lite/startup.ps1 -Runs 12
param([int] $Runs = 12)
$ErrorActionPreference = 'Stop'
function Measure-FirstFrame($exe, $var, $envs) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = (Resolve-Path $exe).Path
    $psi.UseShellExecute = $false
    $psi.RedirectStandardError = $true
    $psi.Environment[$var] = 'exit'   # print time to first frame, then quit
    foreach ($k in $envs.Keys) { $psi.Environment[$k] = $envs[$k] }
    $p = [System.Diagnostics.Process]::Start($psi)
    $err = $p.StandardError.ReadToEnd()
    if (-not $p.WaitForExit(20000)) { $p.Kill() }
    if ($err -match 'first frame\s+([\d.]+)') { [double]$Matches[1] }
}
$lite = @(); $ui = @()
for ($i = 0; $i -lt $Runs; $i++) {
    $lite += Measure-FirstFrame 'target/release/burrow-lite.exe' 'BURROW_LITE_STARTUP' @{}
    Start-Sleep -Milliseconds 700
    $ui += Measure-FirstFrame 'target/release/burrow-ui.exe' 'BURROW_UI_STARTUP' @{ BURROW_UI_SCREEN = 'home' }
    Start-Sleep -Milliseconds 700
}
$med = { param($xs) $s = $xs | Sort-Object; $s[[int][Math]::Floor($s.Count / 2)] }
"burrow-lite: $($lite -join ', ') ms"
"burrow-ui:   $($ui -join ', ') ms"
"median: burrow-lite $(& $med $lite) ms, burrow-ui $(& $med $ui) ms"
