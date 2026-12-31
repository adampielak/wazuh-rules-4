# iis-host-audit-rollback.ps1
# Reverts iis-host-audit.ps1 from the state captured on its first run. Runs as SYSTEM from a Wazuh
# "command" wodle (swap the wodle command in the IIS group to this file).

$ErrorActionPreference = 'Continue'
$StateDir = Join-Path $env:ProgramData 'wazuh-iis-remediation'
$StateFile = Join-Path $StateDir 'state.json'
$AuditBackup = Join-Path $StateDir 'auditpol-before.csv'
$Run = [guid]::NewGuid().ToString()
$out = [ordered]@{}

function Emit($data) {
    Write-Output (@{ iis_remediation = @{ host = $env:COMPUTERNAME; run = $Run; section = 'rollback'; data = $data } } | ConvertTo-Json -Compress -Depth 6)
}

if (-not (Test-Path $StateFile)) { Emit 'no state'; return }
$state = Get-Content $StateFile -Raw | ConvertFrom-Json

if (Test-Path $AuditBackup) {
    & auditpol.exe /restore /file:$AuditBackup | Out-Null
    $out.auditpol = $LASTEXITCODE
}

$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if ($null -eq $state.cmdLine) { Remove-ItemProperty -Path $cmdKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -ErrorAction SilentlyContinue }
else { New-ItemProperty -Path $cmdKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -PropertyType DWord -Value ([int]$state.cmdLine) -Force | Out-Null }
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
if ($null -eq $state.sceNoLegacy) { Remove-ItemProperty -Path $lsa -Name 'SCENoApplyLegacyAuditPolicy' -ErrorAction SilentlyContinue }
else { New-ItemProperty -Path $lsa -Name 'SCENoApplyLegacyAuditPolicy' -PropertyType DWord -Value ([int]$state.sceNoLegacy) -Force | Out-Null }
$out.registry = 'restored'

foreach ($p in @('HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys')) {
    if (-not (Test-Path $p)) { continue }
    $acl = Get-Acl -Path $p -Audit
    $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $rule = New-Object System.Security.AccessControl.RegistryAuditRule($sid, 'QueryValues', 'ContainerInherit', 'None', 'Success')
    [void]$acl.RemoveAuditRule($rule)
    Set-Acl -Path $p -AclObject $acl
    $out[$p] = 'audit rule removed'
}

$appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
if (Test-Path $appcmd) {
    if ($state.rollover -eq 'true') { $out.rollover = 'unchanged (was true)' }
    else {
        & $appcmd set config -section:system.applicationHost/sites /siteDefaults.logFile.localTimeRollover:false /commit:apphost | Out-Null
        $out.rollover = 'false'
    }
}

Rename-Item -Path $StateFile -NewName ('state-rolledback-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.json')
Emit $out
