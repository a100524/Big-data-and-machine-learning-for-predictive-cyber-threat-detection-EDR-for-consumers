[CmdletBinding()]
param([Parameter(Mandatory)][datetime]$StartUtc,[Parameter(Mandatory)][datetime]$EndUtc,
      [Parameter(Mandatory)][string]$RunId,[Parameter(Mandatory)][string]$EvidenceRoot)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'EDRLab.Common.psm1') -Force
$root=Assert-EDRPath $EvidenceRoot
if ($root -ne "C:\EDR_LAB\Evidence\Runs\$RunId" -or $StartUtc -ge $EndUtc) { throw 'Invalid run or interval.' }
$summary=[ordered]@{run_id=$RunId;complete=$false;sysmon_count=0;snapshot_count=0}
$encoding=[Text.UTF8Encoding]::new($false)
$log='C:\ProgramData\osquery\log\osqueryd.snapshots.log'
try {
    $out=[IO.StreamWriter]::new([IO.File]::Open((Join-Path $root 'sysmon-events.jsonl'),[IO.FileMode]::CreateNew),$encoding)
    try {
        $filter=@{LogName='Microsoft-Windows-Sysmon/Operational';StartTime=$StartUtc;EndTime=$EndUtc}
        Get-WinEvent -FilterHashtable $filter -Oldest -ErrorAction Stop | ForEach-Object {
            $stamp=$_.TimeCreated.ToUniversalTime()
            if ($stamp -ge $StartUtc -and $stamp -lt $EndUtc) {
                $xml=[xml]$_.ToXml()
                $fields=@{}
                foreach ($entry in $xml.Event.EventData.Data) {
                    if ($entry.Name) { $fields[$entry.Name]=$entry.InnerText }
                }
                $row=[ordered]@{timestamp_utc=$stamp.ToString('o');computer=$_.MachineName;record_id=$_.RecordId;event_id=$_.Id;event_data=$fields}
                $out.WriteLine((ConvertTo-Json $row -Compress -Depth 6))
                $summary.sysmon_count++
            }
        }
    } finally { $out.Dispose() }
    $out=[IO.StreamWriter]::new([IO.File]::Open((Join-Path $root 'osqueryd.snapshots.log'),[IO.FileMode]::CreateNew),$encoding)
    try {
        Get-Content -LiteralPath $log -Encoding UTF8 | ForEach-Object {
            if ($_.Trim()) {
                $row=ConvertFrom-Json -InputObject $_
                if ($row.name -eq 'edr_processes') {
                    $stamp=[datetimeoffset]::FromUnixTimeSeconds([long]$row.unixTime).UtcDateTime
                    if ($stamp -ge $StartUtc -and $stamp -lt $EndUtc) {
                        $out.WriteLine([string]$_)
                        $summary.snapshot_count++
                    }
                }
            }
        }
    } finally { $out.Dispose() }
    if (-not $summary.snapshot_count -or -not $summary.sysmon_count) { throw 'Missing endpoint telemetry.' }
    $summary.complete=$true
} finally {
    Write-EDRJson $summary (Join-Path $root 'endpoint-export-summary.json')
}
