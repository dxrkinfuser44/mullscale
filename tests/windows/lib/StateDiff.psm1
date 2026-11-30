# Pure snapshot diff logic. No system access: safe to load anywhere.
# Windows PowerShell 5.1 compatible.
Set-StrictMode -Version 2.0

# Paths under these prefixes are owned by the stock apps; any change fails.
$script:StockPrefixes = @('services.', 'nrpt.', 'firewall.', 'wfp.stock.')
# Paths never compared (volatile).
$script:IgnorePrefixes = @('meta.')

function ConvertTo-FlatMap {
    param(
        [AllowNull()]$Node,
        [string]$Prefix = '',
        [System.Collections.IDictionary]$Into
    )
    if ($null -eq $Into) { $Into = [ordered]@{} }
    if ($null -eq $Node) {
        $Into[$Prefix] = '<null>'
    } elseif ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in @($Node.Keys)) {
            $p = if ($Prefix) { "$Prefix.$k" } else { [string]$k }
            [void](ConvertTo-FlatMap -Node $Node[$k] -Prefix $p -Into $Into)
        }
        if (@($Node.Keys).Count -eq 0) { $Into[$Prefix] = '{}' }
    } elseif ($Node -is [System.Management.Automation.PSCustomObject]) {
        $props = @($Node.PSObject.Properties)
        foreach ($prop in $props) {
            $p = if ($Prefix) { "$Prefix.$($prop.Name)" } else { $prop.Name }
            [void](ConvertTo-FlatMap -Node $prop.Value -Prefix $p -Into $Into)
        }
        if ($props.Count -eq 0) { $Into[$Prefix] = '{}' }
    } elseif ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) {
        # Arrays compare as a sorted set of scalar strings, so ordering noise is ignored.
        $items = @($Node | ForEach-Object {
            if ($_ -is [string] -or $_ -is [ValueType] -or $null -eq $_) { [string]$_ }
            else { ($_ | ConvertTo-Json -Compress -Depth 20) }
        } | Sort-Object)
        $Into[$Prefix] = '[' + ($items -join '|') + ']'
    } else {
        $Into[$Prefix] = [string]$Node
    }
    return $Into
}

function Get-PathClass {
    param([Parameter(Mandatory)][string]$Path)
    foreach ($p in $script:IgnorePrefixes) { if ($Path.StartsWith($p)) { return 'ignore' } }
    foreach ($p in $script:StockPrefixes) { if ($Path.StartsWith($p)) { return 'stock' } }
    return 'info'
}

# Returns objects: Path, Class (stock|info), Kind (added|removed|changed), Before, After.
function Compare-Snapshot {
    param(
        [Parameter(Mandatory)]$Before,
        [Parameter(Mandatory)]$After
    )
    $a = ConvertTo-FlatMap -Node $Before
    $b = ConvertTo-FlatMap -Node $After
    $paths = @(@($a.Keys) + @($b.Keys) | Sort-Object -Unique)
    foreach ($path in $paths) {
        $class = Get-PathClass -Path $path
        if ($class -eq 'ignore') { continue }
        $inA = $a.Contains($path)
        $inB = $b.Contains($path)
        if ($inA -and -not $inB) {
            [pscustomobject]@{ Path = $path; Class = $class; Kind = 'removed'; Before = $a[$path]; After = $null }
        } elseif ($inB -and -not $inA) {
            [pscustomobject]@{ Path = $path; Class = $class; Kind = 'added'; Before = $null; After = $b[$path] }
        } elseif ($a[$path] -cne $b[$path]) {
            [pscustomobject]@{ Path = $path; Class = $class; Kind = 'changed'; Before = $a[$path]; After = $b[$path] }
        }
    }
}

function Read-SnapshotFile {
    param([Parameter(Mandatory)][string]$Path)
    Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}

function Format-DiffReport {
    param([AllowEmptyCollection()][object[]]$Diff)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($d in @($Diff)) {
        if ($null -eq $d) { continue }
        $tag = if ($d.Class -eq 'stock') { 'FAIL' } else { 'info' }
        $lines.Add(('{0} {1,-7} {2}: {3} -> {4}' -f $tag, $d.Kind, $d.Path, $d.Before, $d.After))
    }
    return $lines
}

Export-ModuleMember -Function ConvertTo-FlatMap, Get-PathClass, Compare-Snapshot, Read-SnapshotFile, Format-DiffReport
