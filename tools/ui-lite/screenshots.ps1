# Regenerate docs/design/ui-lite/screenshots (debug build, mock state).
#   cargo build -p burrow-ui-lite
#   pwsh tools/ui-lite/screenshots.ps1
param([string] $Exe = "target/debug/burrow-lite.exe")
$ErrorActionPreference = 'Stop'
$out = "docs/design/ui-lite/screenshots"
$shots = @(
    @{ name = "status";        tab = "status";    mock = "protected" },
    @{ name = "status-blocked"; tab = "status";   mock = "blocked" },
    @{ name = "locations";     tab = "locations"; mock = "protected" },
    @{ name = "mesh";          tab = "mesh";      mock = "protected" },
    @{ name = "settings";      tab = "settings";  mock = "protected" }
)
foreach ($theme in "light", "dark") {
    foreach ($s in $shots) {
        & "$PSScriptRoot/capture.ps1" -Exe $Exe -OneX `
            -Out "$out/$($s.name)-$theme.png" `
            -Env "BURROW_LITE_MOCK=$($s.mock);BURROW_LITE_TAB=$($s.tab);BURROW_LITE_THEME=$theme"
    }
}
