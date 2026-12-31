# sysmon-ensure-rollback.ps1
# Uninstalls Sysmon only on hosts where sysmon-ensure.ps1 installed it (marker present). Hosts that ran
# Sysmon before are left alone. Runs as SYSTEM from a Wazuh "command" wodle.

$ErrorActionPreference = 'Continue'
$StateDir = Join-Path $env:ProgramData 'wazuh-sysmon-ensure'
$Marker = Join-Path $StateDir 'installed.json'
$out = [ordered]@{}
if (Test-Path $Marker) {
    $exe = @("$env:windir\Sysmon64.exe", "$env:windir\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($exe) { & $exe -u force | Out-Null; $out.uninstall = $LASTEXITCODE } else { $out.uninstall = 'no binary' }
    Rename-Item -Path $Marker -NewName ('installed-rolledback-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.json')
} else {
    $out.uninstall = 'not installed by sysmon-ensure'
}
Write-Output (@{ sysmon_ensure = @{ host = $env:COMPUTERNAME; section = 'rollback'; data = $out } } | ConvertTo-Json -Compress)
