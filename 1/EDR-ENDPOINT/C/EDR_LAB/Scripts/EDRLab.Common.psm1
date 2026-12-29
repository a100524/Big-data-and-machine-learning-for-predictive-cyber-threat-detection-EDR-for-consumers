Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Assert-EDRPath {
    param([Parameter(Mandatory)][string]$Path)
    if ($Path -notmatch '^C:\\EDR_LAB\\' -or $Path.Substring(2) -match '[:*?"<>|/]|[ .](\\|$)') { throw "Invalid lab path: $Path" }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith('C:\EDR_LAB\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Outside the lab directory.' }
    # Reject redirected parents before accessing any run data.
    for ($p=$full; $p -and $p.Length -gt 3; $p=[IO.Path]::GetDirectoryName($p)) {
        if (Test-Path -LiteralPath $p) {
            if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirected path: $p" }
        }
    }
    return $full
}
function Write-EDRText {
    param([string]$Path,[string]$Text)
    $target = Assert-EDRPath $Path
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
    $temp = $target + '.' + [guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllText($temp,$Text,[Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($temp,$target,$null) }
        else { [IO.File]::Move($temp,$target) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function Write-EDRJson {
    param($InputObject,[string]$Path,[int]$Depth=12)
    Write-EDRText $Path (ConvertTo-Json -InputObject $InputObject -Depth $Depth)
}
function Write-EDRAtomicCsv {
    param($Rows,[string]$Path)
    if (-not $Rows) { throw 'Empty schedule.' }
    Write-EDRText $Path ((($Rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n") + "`r`n")
}
function Wait-EDRUtc {
    param([datetime]$TargetUtc)
    while (($left=($TargetUtc.ToUniversalTime()-[datetime]::UtcNow).TotalMilliseconds) -gt 0) {
        Start-Sleep -Milliseconds ([int][math]::Min(500,[math]::Ceiling($left)))
    }
}
Export-ModuleMember -Function Assert-EDRPath,Write-EDRJson,Write-EDRAtomicCsv,Wait-EDRUtc
