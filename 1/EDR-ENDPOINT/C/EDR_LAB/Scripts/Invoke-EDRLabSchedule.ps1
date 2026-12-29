[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScheduleCsv,[Parameter(Mandatory)][ValidateSet('Pilot','Formal','Validation')][string]$Mode,
      [int]$StartAtSequence=1,[int]$StopAfter=0,[string]$ManagementHost='10.50.0.10')
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'EDRLab.Common.psm1') -Force
$path=Assert-EDRPath $ScheduleCsv
$rows=@(Import-Csv -LiteralPath $path | Sort-Object {[int]$_.sequence_number})
if (-not $rows.Count -or ($rows | Group-Object sequence_number | Where-Object Count -gt 1) -or
    ($rows | Group-Object planned_run_id | Where-Object Count -gt 1)) { throw 'Empty or duplicate schedule.' }
$done=0
foreach ($row in $rows) {
    if ([int]$row.sequence_number -lt $StartAtSequence) { continue }
    $id=$row.planned_run_id
    if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $id.EndsWith('.')) { throw 'Invalid run identifier.' }
    if ($row.status -eq 'completed') { continue }
    if ($row.status -ne 'planned') { throw "Inspect interrupted run $id before continuing." }
    if ($row.family_id -notmatch '^[BS][123]$' -or $row.variant_id -notmatch '^V[12]$' -or
        [int]$row.label -ne [int]($row.family_id -like 'S*')) { throw 'Inconsistent schedule row.' }
    $row.status='running'
    $row.actual_start_utc=[datetime]::UtcNow.ToString('o')
    $row.evidence_root=Join-Path 'C:\EDR_LAB\Evidence\Runs' $id
    Write-EDRAtomicCsv $rows $path
    try {
        & (Join-Path $PSScriptRoot 'Invoke-EDRLabRun.ps1') -Family $row.family_id -Variant $row.variant_id -SessionId $row.session_id -RunId $id -Mode $Mode -ManagementHost $ManagementHost
        $row.status='completed'
        $row.exit_code=0
        $row.error_message=''
    } catch {
        $row.status='failed'
        $row.error_message=$_.Exception.Message
        $row.exit_code=1
        throw
    } finally {
        $row.actual_end_utc=[datetime]::UtcNow.ToString('o')
        Write-EDRAtomicCsv $rows $path
    }
    $done++
    if ($StopAfter -gt 0 -and $done -ge $StopAfter) { break }
}
