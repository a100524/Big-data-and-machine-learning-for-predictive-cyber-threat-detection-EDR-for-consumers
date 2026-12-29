[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')][string]$RunId,
      [Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'EDRLab.Common.psm1') -Force
$root=Assert-EDRPath $EvidenceRoot
if ($root -notin @("C:\EDR_LAB\Evidence\Runs\$RunId","C:\EDR_LAB\Evidence\Live\$RunId")) { throw 'Evidence path mismatch.' }
$work=Assert-EDRPath "C:\EDR_LAB\Work\$RunId"
$report=[ordered]@{run_id=$RunId;success=$false;removed=0}
try {
    # Delete only fixture files with matching names and exact run-specific contents.
    foreach ($item in (Get-ChildItem -LiteralPath $work -Force)) {
        if ($item.PSIsContainer -or $item.Name -notmatch '^fixture-([1-4])-([0-9]{3})\.dat$') { throw 'Unexpected work item.' }
        $expected="local-fixture-v1|$RunId|$($Matches[1])|$([int]$Matches[2])"
        $path=Assert-EDRPath $item.FullName
        if ($item.Length -gt 1024 -or [IO.File]::ReadAllText($path) -cne $expected) { throw 'Modified fixture retained.' }
        [IO.File]::Delete($path)
        $report.removed++
    }
    $report.success=$true
} finally {
    Write-EDRJson $report (Join-Path $root 'rollback.json')
}
