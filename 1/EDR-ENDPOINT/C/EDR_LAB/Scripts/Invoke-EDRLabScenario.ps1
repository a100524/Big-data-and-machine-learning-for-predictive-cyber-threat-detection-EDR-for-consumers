[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('B1','B2','B3','S1','S2','S3')][string]$Family,
      [Parameter(Mandatory)][ValidateSet('V1','V2')][string]$Variant,
      [Parameter(Mandatory)][ValidateRange(1,4)][int]$Phase,
      [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')][string]$RunId,
      [Parameter(Mandatory)][string]$WorkRoot,[Parameter(Mandatory)][string]$ActionLogPath,[string]$CalderaUri)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'EDRLab.Common.psm1') -Force
$work=Assert-EDRPath $WorkRoot
$log=Assert-EDRPath $ActionLogPath
if ($work -ne "C:\EDR_LAB\Work\$RunId" -or $log -notin @("C:\EDR_LAB\Evidence\Runs\$RunId\action-log.jsonl","C:\EDR_LAB\Evidence\Live\$RunId\action-log.jsonl")) { throw 'Run paths disagree.' }
# Exercise the evidence pipeline with bounded local files and no external actions.
$count=@{B1=2;B2=3;B3=4;S1=36;S2=8;S3=12}[$Family]
if ($Variant -eq 'V2') { $count+=1 }
$row=[ordered]@{run_id=$RunId;phase=$Phase;family_id=$Family;variant_id=$Variant;workload='local-fixture-v1';status='failed';started_utc=[datetime]::UtcNow.ToString('o');files_created=0}
try {
    for ($i=0; $i -lt $count; $i++) {
        $path=Join-Path $work ('fixture-{0}-{1:D3}.dat' -f $Phase,$i)
        $data=[Text.Encoding]::UTF8.GetBytes("local-fixture-v1|$RunId|$Phase|$i")
        $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try { $stream.Write($data,0,$data.Length) } finally { $stream.Dispose() }
        $row.files_created++
    }
    $row.status='completed'
} finally {
    $row['ended_utc']=[datetime]::UtcNow.ToString('o')
    [IO.File]::AppendAllText($log,((ConvertTo-Json $row -Compress)+"`n"),[Text.UTF8Encoding]::new($false))
}
