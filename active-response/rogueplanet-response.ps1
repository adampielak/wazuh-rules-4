param([string]$JsonFile)

$LogPath = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"

function Write-ARLog {
    param([string]$Message, [string]$Level = "INFO")
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Line = "[$Timestamp] [$Level] RoguePlanet-ActiveResponse: $Message"
    try {
        $stream = [System.IO.File]::Open(
            $LogPath,
            [System.IO.FileMode]::Append,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::ReadWrite
        )
        $writer = [System.IO.StreamWriter]::new($stream)
        $writer.WriteLine($Line)
        $writer.Flush()
        $writer.Close()
        $stream.Close()
    } catch {
        "$Timestamp [$Level] $Message" | Out-File -FilePath "C:\Windows\Temp\rogueplanet_ar_fallback.log" `
            -Append -ErrorAction SilentlyContinue
    }
}

Write-ARLog "Active Response started on $env:COMPUTERNAME"

$InputJson  = $null
$ShellPID   = $null
$ParentPID  = $null
$RuleID     = $null

try {
    if ($JsonFile -and (Test-Path $JsonFile)) {
        $RawInput  = Get-Content -Path $JsonFile -Raw -ErrorAction Stop
        $InputJson = $RawInput | ConvertFrom-Json

        $RuleID    = $InputJson.parameters.alert.rule.id
        $EventData = $InputJson.parameters.alert.data.win.eventdata

        # 100807 fires on the Sysmon Event 1 for the SYSTEM shell creation.
        # processId is the shell itself; parentProcessId is its conhost.exe.
        $RawShellPID  = $EventData.processId
        $RawParentPID = $EventData.parentProcessId

        if ($RawShellPID  -match '^\d+$') { $ShellPID  = [int]$RawShellPID }
        if ($RawParentPID -match '^\d+$') { $ParentPID = [int]$RawParentPID }

        Write-ARLog "Alert rule: $RuleID | Agent: $($InputJson.parameters.alert.agent.name)"
        Write-ARLog "Shell PID from alert: $ShellPID | Parent (conhost) PID: $ParentPID"

        # Forensic snapshot from the alert itself
        Write-ARLog "FORENSICS shell image: $($EventData.image)"
        Write-ARLog "FORENSICS shell cmdline: $($EventData.commandLine)"
        Write-ARLog "FORENSICS shell user: $($EventData.user) | session: $($EventData.terminalSessionId) | integrity: $($EventData.integrityLevel)"
        Write-ARLog "FORENSICS shell hashes: $($EventData.hashes)"
        Write-ARLog "FORENSICS shell create time (UTC): $($EventData.utcTime)"
        Write-ARLog "FORENSICS parent image: $($EventData.parentImage) | parent user: $($EventData.parentUser)"
    }
} catch {
    Write-ARLog "Could not parse alert JSON: $_ - proceeding with live enumeration only"
}

$SafetyExcludedPIDs = @(0, 4, $PID)


$ChildPIDs = @()

if ($ShellPID -and $ShellPID -notin $SafetyExcludedPIDs) {
    try {
        $LiveShell = Get-CimInstance Win32_Process -Filter "ProcessId = $ShellPID" -ErrorAction Stop
        if ($LiveShell) {
            $Children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $ShellPID"
            foreach ($c in $Children) {
                $ChildPIDs += [int]$c.ProcessId
                Write-ARLog "FORENSICS child spawned by shell: $($c.Name) (PID: $($c.ProcessId)) cmdline: $($c.CommandLine)"
            }
            if (-not $Children) {
                Write-ARLog "FORENSICS no child processes spawned by shell PID $ShellPID"
            }
        }
    } catch {
        Write-ARLog "Shell PID $ShellPID not live at AR runtime - may have already exited"
    }
} else {
    Write-ARLog "No valid shell PID from alert"
}


foreach ($cpid in $ChildPIDs) {
    if ($cpid -in $SafetyExcludedPIDs) { continue }
    try {
        $cproc = Get-Process -Id $cpid -ErrorAction Stop
        Stop-Process -Id $cpid -Force
        Write-ARLog "killed shell child: $($cproc.ProcessName) (PID: $cpid) process terminated"
    } catch [Microsoft.PowerShell.Commands.ProcessCommandException] {
        Write-ARLog "shell child PID $cpid already exited"
    } catch {
        Write-ARLog "failed to kill shell child PID $cpid : $_"
    }
}

if ($ShellPID -and $ShellPID -notin $SafetyExcludedPIDs) {
    try {
        $sproc = Get-Process -Id $ShellPID -ErrorAction Stop
        Stop-Process -Id $ShellPID -Force
        Write-ARLog "killed SYSTEM shell: $($sproc.ProcessName) (PID: $ShellPID) process terminated"
    } catch [Microsoft.PowerShell.Commands.ProcessCommandException] {
        Write-ARLog "SYSTEM shell PID $ShellPID already exited"
    } catch {
        Write-ARLog "failed to kill SYSTEM shell PID $ShellPID : $_"
    }
}

if ($ParentPID -and $ParentPID -notin $SafetyExcludedPIDs) {
    try {
        $pproc = Get-Process -Id $ParentPID -ErrorAction Stop
        if ($pproc.ProcessName -eq 'conhost') {
            Stop-Process -Id $ParentPID -Force
            Write-ARLog "killed console host: conhost.exe (PID: $ParentPID) process terminated"
        } else {
            Write-ARLog "parent PID $ParentPID is $($pproc.ProcessName), not conhost - not killed"
        }
    } catch [Microsoft.PowerShell.Commands.ProcessCommandException] {
        Write-ARLog "parent PID $ParentPID already exited"
    } catch {
        Write-ARLog "failed to kill parent PID $ParentPID : $_"
    }
}


try {
    Disable-ScheduledTask -TaskPath "\Microsoft\Windows\Windows Error Reporting\" -TaskName "QueueReporting" -ErrorAction Stop | Out-Null
    Write-ARLog "WER QueueReporting task disabled - SYSTEM execution vector blocked"
} catch {
    Write-ARLog "failed to disable WER QueueReporting task: $_"
}


$Cleaned = 0
$UserProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue
foreach ($Profile in $UserProfiles) {
    $TempPath = Join-Path $Profile.FullName "AppData\Local\Temp"
    if (Test-Path $TempPath) {
        $RPDirs = Get-ChildItem -Path $TempPath -Directory -Filter "RP_*" -ErrorAction SilentlyContinue
        foreach ($Dir in $RPDirs) {
            try {
                Remove-Item -Path $Dir.FullName -Recurse -Force -ErrorAction Stop
                Write-ARLog "deleted staging directory: $($Dir.FullName)"
                $Cleaned++
            } catch {
                Write-ARLog "failed to delete staging directory: $($Dir.FullName) - $_"
            }
        }
    }
}
if ($Cleaned -eq 0) { Write-ARLog "No staging directories found" }

Write-ARLog "Active Response completed on $env:COMPUTERNAME"
exit 0
