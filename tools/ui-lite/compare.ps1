# Run the idle measurements for burrow-ui and burrow-lite (3 runs each).
# Build first (both need debug assertions for the screen/mock switches):
#   $env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS='true'
#   $env:CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='false'
#   cargo build --release -p burrow-ui -p burrow-ui-lite
param([int] $Runs = 3, [string] $Mock = '')
$ErrorActionPreference = 'Stop'
$m = if ($Mock) { ";BURROW_LITE_MOCK=$Mock;BURROW_UI_MOCK=1" } else { '' }
$cases = @(
    @{ l = 'burrow-ui Home';       e = 'target/release/burrow-ui.exe';   s = 'visible';   v = "BURROW_UI_SCREEN=home$m" },
    @{ l = 'burrow-ui Locations';  e = 'target/release/burrow-ui.exe';   s = 'visible';   v = "BURROW_UI_SCREEN=locations$m" },
    @{ l = 'burrow-ui Home, minimised'; e = 'target/release/burrow-ui.exe'; s = 'minimized'; v = "BURROW_UI_SCREEN=home$m" },
    @{ l = 'lite Status';          e = 'target/release/burrow-lite.exe'; s = 'visible';   v = "BURROW_LITE_TAB=status$m" },
    @{ l = 'lite Locations';       e = 'target/release/burrow-lite.exe'; s = 'visible';   v = "BURROW_LITE_TAB=locations$m" },
    @{ l = 'lite Status, minimised'; e = 'target/release/burrow-lite.exe'; s = 'minimized'; v = "BURROW_LITE_TAB=status$m" },
    @{ l = 'lite closed to tray';  e = 'target/release/burrow-lite.exe'; s = 'closed';    v = "BURROW_LITE_TAB=status$m" }
)
foreach ($c in $cases) {
    for ($i = 0; $i -lt $Runs; $i++) {
        & "$PSScriptRoot/measure.ps1" -Exe $c.e -State $c.s -Env $c.v -Label $c.l
    }
} 
