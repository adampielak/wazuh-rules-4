# sysmon-ensure.ps1
# Installs Sysmon when no Sysmon service exists, using the signed Sysinternals package and the centrally
# shared sysmonconfig.xml. Runs as SYSTEM from a Wazuh "command" wodle, daily; does nothing when Sysmon runs.
# Config changes on hosts that already run Sysmon stay with the existing reload_sysmon_config / check-sysmon jobs.
# A host where this script installed Sysmon gets a marker in $StateDir (used by sysmon-ensure-rollback.ps1).
# Output: one compressed JSON line, {"sysmon_ensure":{host,run,data}}.

$ErrorActionPreference = 'Continue'
$StateDir = Join-Path $env:ProgramData 'wazuh-sysmon-ensure'
$Marker = Join-Path $StateDir 'installed.json'
$Run = [guid]::NewGuid().ToString()

function Emit($data) {
    Write-Output (@{ sysmon_ensure = @{ host = $env:COMPUTERNAME; run = $Run; data = $data } } | ConvertTo-Json -Compress -Depth 5)
}

function Get-SysmonService {
    Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Sysmon(64)?$' } | Select-Object -First 1
}

$svc = Get-SysmonService
if ($svc) {
    $drv = Get-Service -Name 'SysmonDrv' -ErrorAction SilentlyContinue
    $exe = @("$env:windir\Sysmon64.exe", "$env:windir\Sysmon.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    Emit ([ordered]@{
        action  = 'none'
        service = '{0}:{1}' -f $svc.Name, $svc.Status
        driver  = if ($drv) { [string]$drv.Status } else { 'missing' }
        version = if ($exe) { (Get-Item $exe).VersionInfo.FileVersion } else { $null }
        byUs    = (Test-Path $Marker)
    })
    return
}

$res = [ordered]@{ action = 'install' }
$agentDir = @('C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent') | Where-Object { Test-Path $_ } | Select-Object -First 1
$cfg = Join-Path $agentDir 'shared\sysmonconfig.xml'
$work = Join-Path $StateDir 'pkg'
try {
    if (-not (Test-Path $cfg)) { throw 'shared sysmonconfig.xml missing' }
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $zip = Join-Path $work 'Sysmon.zip'
    (New-Object System.Net.WebClient).DownloadFile('https://download.sysinternals.com/files/Sysmon.zip', $zip)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $work)
    $exe = if ([Environment]::Is64BitOperatingSystem) { Join-Path $work 'Sysmon64.exe' } else { Join-Path $work 'Sysmon.exe' }
    $sig = Get-AuthenticodeSignature -FilePath $exe
    $res.signature = [string]$sig.Status
    $res.signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    if ($sig.Status -ne 'Valid' -or $res.signer -notmatch 'O=Microsoft Corporation') { throw 'signature check failed' }
    $res.version = (Get-Item $exe).VersionInfo.FileVersion
    $o = & $exe -accepteula -i $cfg 2>&1
    $res.exit = $LASTEXITCODE
    $res.output = (($o | Out-String) -replace '\s+', ' ').Trim()
    if ($res.output.Length -gt 1500) { $res.output = $res.output.Substring($res.output.Length - 1500) }
    $svc = Get-SysmonService
    $res.service = if ($svc) { '{0}:{1}' -f $svc.Name, $svc.Status } else { 'missing' }
    if ($svc) {
        (@{ installed = (Get-Date).ToString('o'); version = $res.version } | ConvertTo-Json) | Set-Content -Path $Marker -Encoding UTF8
    }
} catch {
    $res.error = $_.Exception.Message
} finally {
    if (Test-Path $work) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
}
Emit $res
