<#
.SYNOPSIS
  Parse every .ps1/.psm1 under tests/windows with the PowerShell parser. Executes nothing.
#>
$ErrorActionPreference = 'Stop'
$bad = 0
$files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File | Where-Object { $_.Extension -in @('.ps1', '.psm1') } | Sort-Object FullName)
foreach ($f in $files) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        $bad++
        Write-Output "FAIL $($f.FullName)"
        $errors | ForEach-Object { Write-Output "  line $($_.Extent.StartLineNumber): $($_.Message)" }
    } else {
        Write-Output "ok   $($f.FullName.Substring($PSScriptRoot.Length + 1))"
    }
}
if ($bad -gt 0) { exit 1 }
Write-Output "parse: $($files.Count) files, 0 errors"
