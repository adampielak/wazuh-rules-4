# iis-host-audit.ps1
# Applies the host-side audit settings needed by the IIS telemetry rules (633000-633099).
# Runs as SYSTEM from a Wazuh "command" wodle (group IIS). Idempotent: safe to run daily.
#  - Advanced audit: Process Creation, Registry, File System, Handle Manipulation (Success)
#  - ProcessCreationIncludeCmdLine_Enabled = 1, SCENoApplyLegacyAuditPolicy = 1
#  - SACL (audit Success, QueryValues, Everyone) on ASP.NET AutoGenKeys; values are never read
#  - IIS siteDefaults logFile localTimeRollover = true (daily file follows local time)
# The first run stores the previous state in $StateDir for iis-host-audit-rollback.ps1.
# Output: one compressed JSON line per section, {"iis_remediation":{host,run,section,data}}.

$ErrorActionPreference = 'Continue'
$StateDir = Join-Path $env:ProgramData 'wazuh-iis-remediation'
$Run = [guid]::NewGuid().ToString()
$HostName = $env:COMPUTERNAME
$AuditGuids = [ordered]@{
    ProcessCreation    = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    Registry           = '{0CCE921E-69AE-11D9-BED3-505054503030}'
    FileSystem         = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    HandleManipulation = '{0CCE9223-69AE-11D9-BED3-505054503030}'
}
$AutoGenKeyPaths = @(
    'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
)

function Emit($section, $data) {
    $o = @{ iis_remediation = @{ host = $HostName; run = $Run; section = $section; data = $data } }
    $line = $o | ConvertTo-Json -Compress -Depth 6
    if ($line.Length -gt 60000) {
        $line = (@{ iis_remediation = @{ host = $HostName; run = $Run; section = $section; data = 'truncated' } } | ConvertTo-Json -Compress)
    }
    Write-Output $line
}

# auditpol /backup writes a language-neutral CSV: column 3 = GUID, column 6 = setting value (0 none, 1 success, 2 failure, 3 both)
function Get-AuditValues {
    $tmp = Join-Path $env:TEMP ("ap-" + $Run + ".csv")
    & auditpol.exe /backup /file:$tmp | Out-Null
    $vals = @{}
    if (Test-Path $tmp) {
        foreach ($l in (Get-Content $tmp | Select-Object -Skip 1)) {
            $c = $l.Split(',')
            if ($c.Count -ge 7 -and $c[3] -match '^\{') { $vals[$c[3].ToUpper()] = $c[6] }
        }
        Remove-Item $tmp -Force
    }
    $out = [ordered]@{}
    foreach ($k in $AuditGuids.Keys) { $out[$k] = $vals[$AuditGuids[$k]] }
    return $out
}

function Get-RegValue($path, $name) {
    try { return (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}

function Get-AppCmd {
    $p = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    if (Test-Path $p) { return $p } else { return $null }
}

function Get-RolloverDefault($appcmd) {
    $x = & $appcmd list config -section:system.applicationHost/sites /config:* /xml 2>$null
    if (-not $x) { return $null }
    try {
        $doc = [xml]($x -join "`n")
        $lf = $doc.SelectSingleNode('//siteDefaults/logFile')
        if ($lf -and $lf.HasAttribute('localTimeRollover')) { return $lf.GetAttribute('localTimeRollover') }
        return 'default'
    } catch { return $null }
}

# ---------- state capture (first run only) ----------
if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
$StateFile = Join-Path $StateDir 'state.json'
$AuditBackup = Join-Path $StateDir 'auditpol-before.csv'
$appcmd = Get-AppCmd
if (-not (Test-Path $StateFile)) {
    & auditpol.exe /backup /file:$AuditBackup | Out-Null
    $sacl = @{}
    foreach ($p in $AutoGenKeyPaths) {
        if (Test-Path $p) {
            $a = Get-Acl -Path $p -Audit
            $sacl[$p] = @($a.Audit | ForEach-Object { '{0}|{1}|{2}' -f $_.IdentityReference, $_.RegistryRights, $_.AuditFlags })
        }
    }
    $state = [ordered]@{
        captured        = (Get-Date).ToString('o')
        cmdLine         = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
        sceNoLegacy     = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy'
        rollover        = if ($appcmd) { Get-RolloverDefault $appcmd } else { $null }
        saclBefore      = $sacl
    }
    $state | ConvertTo-Json -Depth 5 | Set-Content -Path $StateFile -Encoding UTF8
}
$state = Get-Content $StateFile -Raw | ConvertFrom-Json

# ---------- audit policy ----------
$before = Get-AuditValues
foreach ($k in $AuditGuids.Keys) {
    & auditpol.exe /set /subcategory:$($AuditGuids[$k]) /success:enable | Out-Null
}
$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if (-not (Test-Path $cmdKey)) { New-Item -Path $cmdKey -Force | Out-Null }
New-ItemProperty -Path $cmdKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -PropertyType DWord -Value 1 -Force | Out-Null
$after = Get-AuditValues
$gpoAuditCsv = Join-Path $env:windir 'security\audit\audit.csv'
$gpoGuids = @()
if (Test-Path $gpoAuditCsv) {
    foreach ($l in (Get-Content $gpoAuditCsv | Select-Object -Skip 1)) {
        $c = $l.Split(',')
        if ($c.Count -ge 7 -and $c[3] -match '^\{') { $gpoGuids += ('{0}={1}' -f $c[3], $c[6]) }
    }
}
Emit 'audit' ([ordered]@{
    before         = $before
    after          = $after
    cmdLine        = Get-RegValue $cmdKey 'ProcessCreationIncludeCmdLine_Enabled'
    sceNoLegacy    = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy'
    gpoAuditCsv    = (Test-Path $gpoAuditCsv)
    gpoAuditGuids  = $gpoGuids
})

# ---------- SACL on AutoGenKeys (security descriptor only) ----------
$saclOut = [ordered]@{}
foreach ($p in $AutoGenKeyPaths) {
    if (-not (Test-Path $p)) { $saclOut[$p] = 'absent'; continue }
    try {
        $acl = Get-Acl -Path $p -Audit
        $has = $acl.Audit | Where-Object {
            $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-1-0' -and
            ($_.RegistryRights -band [System.Security.AccessControl.RegistryRights]::QueryValues) -and
            ($_.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success)
        }
        if (-not $has) {
            $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
            $rule = New-Object System.Security.AccessControl.RegistryAuditRule($sid, 'QueryValues', 'ContainerInherit', 'None', 'Success')
            $acl.AddAuditRule($rule)
            Set-Acl -Path $p -AclObject $acl
            $saclOut[$p] = 'added'
        } else {
            $saclOut[$p] = 'present'
        }
    } catch {
        $saclOut[$p] = 'error: ' + $_.Exception.Message
    }
}
Emit 'sacl' $saclOut

# ---------- IIS local time rollover ----------
if ($appcmd) {
    $r0 = Get-RolloverDefault $appcmd
    if ($r0 -ne 'true') {
        & $appcmd set config -section:system.applicationHost/sites /siteDefaults.logFile.localTimeRollover:true /commit:apphost | Out-Null
    }
    $overrides = @()
    $x = & $appcmd list config -section:system.applicationHost/sites /xml 2>$null
    try {
        $doc = [xml]($x -join "`n")
        foreach ($s in $doc.SelectNodes('//site')) {
            $lf = $s.SelectSingleNode('logFile')
            if ($lf -and $lf.HasAttribute('localTimeRollover')) { $overrides += ('{0}={1}' -f $s.id, $lf.GetAttribute('localTimeRollover')) }
        }
    } catch { }
    Emit 'iisRollover' ([ordered]@{ before = $r0; after = (Get-RolloverDefault $appcmd); siteOverrides = $overrides; tz = [System.TimeZoneInfo]::Local.Id })
} else {
    Emit 'iisRollover' 'no appcmd'
}
