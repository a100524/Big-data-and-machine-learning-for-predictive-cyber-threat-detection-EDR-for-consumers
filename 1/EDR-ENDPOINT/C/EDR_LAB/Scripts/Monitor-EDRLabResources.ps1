[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputCsv,[Parameter(Mandatory)][string]$StopFile,
      [ValidateRange(1,300)][int]$IntervalSeconds=5)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'EDRLab.Common.psm1') -Force
$csv=Assert-EDRPath $OutputCsv
$stop=Assert-EDRPath $StopFile
if (Test-Path -LiteralPath $csv) { throw 'Resource sample file exists.' }
$cores=[Environment]::ProcessorCount
while (-not (Test-Path -LiteralPath $stop)) {
    $os=Get-CimInstance Win32_OperatingSystem
    $cpu=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
    $disk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
    $net=Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface
    $proc=@(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object Name -Match '^(Sysmon64|Sysmon|osqueryd|wazuh-agent|ossec-agent|velociraptor)(#\d+)?$')
    $drive=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    [pscustomobject]@{
        timestamp_utc=[datetime]::UtcNow.ToString('o')
        cpu_load_percent=$cpu.PercentProcessorTime
        memory_used_mb=($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/1024
        disk_bytes_per_sec=$disk.DiskBytesPersec
        network_bytes_per_sec=($net | Measure-Object BytesTotalPersec -Sum).Sum
        free_system_disk_mb=$drive.FreeSpace/1MB
        monitored_process_cpu_percent=if ($proc.Count) { ($proc | Measure-Object PercentProcessorTime -Sum).Sum/$cores }
        monitored_process_working_set_mb=if ($proc.Count) { ($proc | Measure-Object WorkingSet -Sum).Sum/1MB }
    } | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -Append
    Start-Sleep -Seconds $IntervalSeconds
}
