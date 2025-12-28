# Wazuh Active Response skripts procesa apturēšanai

param()

$ErrorActionPreference = 'Stop'

[Console]::InputEncoding = [System.Text.Encoding]::UTF8

# Ceļš uz Active Response žurnālu
$LOG_FILE = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"

$fullPath = $MyInvocation.MyCommand.Path
$idx = $fullPath.IndexOf("active-response")
if ($idx -ge 0) {
    $script:ScriptRelPath = $fullPath.Substring($idx).Replace('\', '/')
}
else {
    $script:ScriptRelPath = "active-response/bin/" + $MyInvocation.MyCommand.Name
}

$ADD_COMMAND = "add"
$CONTINUE_COMMAND = "continue"

function Write-ArLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    try {
        $timestamp = Get-Date -Format "yyyy'/'MM'/'dd HH:mm:ss"
        $line = "$timestamp $($script:ScriptRelPath): $Message`r`n"
        $line | Out-File -FilePath $LOG_FILE -Append -Encoding UTF8
    }
    catch {
    }
}

function Sanitize-JsonLine {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Line
    )

    try {
        $pattern = '"message"\s*:\s*"(?:\\.|[^"\\])*"'
        return ([regex]::Replace($Line, $pattern, '"message":""', [System.Text.RegularExpressions.RegexOptions]::Singleline))
    }
    catch {
        return $Line
    }
}

function Read-JsonLine {
    # Nolasa vienu rindu no STDIN un mēģina parsēt kā JSON
    try {
        $line = [Console]::In.ReadLine()
    }
    catch {
        Write-ArLog "Kļūda, lasot STDIN: $_"
        return $null
    }

    if ([string]::IsNullOrWhiteSpace($line)) {
        return $null
    }

    Write-ArLog $line

    try {
        $san = Sanitize-JsonLine -Line $line
        return ($san | ConvertFrom-Json)
    }
    catch {
        Write-ArLog "Kļūda, parsējot JSON: $_"
        return $null
    }
}

function Convert-ToIntPid {
    param(
        [Parameter(Mandatory = $true)]
        $Value
    )

    try {
        if ($null -eq $Value) { return $null }
        if ($Value -is [int]) { return $Value }

        $s = $Value.ToString().Trim()
        if ([string]::IsNullOrWhiteSpace($s)) { return $null }

        if ($s.StartsWith("0x", [System.StringComparison]::OrdinalIgnoreCase)) {
            return [Convert]::ToInt32($s.Substring(2), 16)
        }

        return [int]$s
    }
    catch {
        return $null
    }
}

function Get-TargetParentPidFromAlert {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Alert
    )

    $ev = $null
    if ($Alert.data -and $Alert.data.win -and $Alert.data.win.eventdata) { $ev = $Alert.data.win.eventdata }
    elseif ($Alert.win -and $Alert.win.eventdata) { $ev = $Alert.win.eventdata }
    if (-not $ev) { return $null }

    # Sysmon: parentProcessId = vēcakprocess, processId = bērns
    $ppid = Convert-ToIntPid -Value $ev.parentProcessId
    if (-not $ppid) { $ppid = Convert-ToIntPid -Value $ev.ParentProcessId }
    if ($ppid) { return $ppid }

    # Security 4688: processId = vēcakprocess, newProcessId = bērns
    $creator = Convert-ToIntPid -Value $ev.processId
    if (-not $creator) { $creator = Convert-ToIntPid -Value $ev.ProcessId }
    if (-not $creator) { $creator = Convert-ToIntPid -Value $ev.ProcessID }
    if ($creator) { return $creator }

    return $null
}

function Get-TargetChildPidFromAlert {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Alert
    )

    $ev = $null
    if ($Alert.data -and $Alert.data.win -and $Alert.data.win.eventdata) { $ev = $Alert.data.win.eventdata }
    elseif ($Alert.win -and $Alert.win.eventdata) { $ev = $Alert.win.eventdata }
    if (-not $ev) { return $null }

    $child = Convert-ToIntPid -Value $ev.processId
    if (-not $child) { $child = Convert-ToIntPid -Value $ev.ProcessId }
    if (-not $child) { $child = Convert-ToIntPid -Value $ev.ProcessID }
    if ($child) { return $child }

    $child = Convert-ToIntPid -Value $ev.newProcessId
    if (-not $child) { $child = Convert-ToIntPid -Value $ev.NewProcessId }
    if ($child) { return $child }

    return $null
}

function Build-CheckKeysMessage {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Keys
    )

    $obj = [ordered]@{
        version = 1
        origin = @{
            name = $script:ScriptRelPath
            module = "active-response"
        }
        command = "check_keys"
        parameters = @{
            keys = $Keys
        }
    }

    return ($obj | ConvertTo-Json -Compress)
}

# Sākotnējais JSON no wazuh-execd
$data = Read-JsonLine
if (-not $data) {
    Write-ArLog "Nav derīga sākotnējā JSON ziņojuma. Skripts beidzas."
    exit 0
}

$command = $data.command
if (-not $command) {
    Write-ArLog "JSON ziņojumā nav 'command' lauka. Skripts beidzas."
    exit 0
}

if (-not $data.parameters -or -not $data.parameters.alert) {
    Write-ArLog "JSON ziņojumā nav 'parameters.alert' objekta. Skripts beidzas."
    exit 0
}

$alert = $data.parameters.alert

$targetParentPid = Get-TargetParentPidFromAlert -Alert $alert
$targetChildPid = Get-TargetChildPidFromAlert -Alert $alert

if (-not $targetParentPid) {
    Write-ArLog "Brīdinājumā nav atrasts vecākprocesa PID. Nekas netiek darīts."
    exit 0
}

Write-ArLog "Saņemts vecākprocesa PID no brīdinājuma: $targetParentPid."

# Veic check_keys tikai 'add' gadījumā
if ($command -ne $ADD_COMMAND) {
    Write-ArLog "Komanda nav '$ADD_COMMAND' (ir '$command'). Process netiek apturēts."
    exit 0
}

# Uzbūvē un izsūta check_keys ziņojumu
$keys = @("$targetParentPid")
$keysMsg = Build-CheckKeysMessage -Keys $keys

Write-ArLog $keysMsg

[Console]::Out.WriteLine($keysMsg)
[Console]::Out.Flush()

# Sagaida execd atbildi (continue/abort)
$response = Read-JsonLine
if (-not $response) {
    Write-ArLog "Nesaņemta derīga atbilde uz 'check_keys'. Skripts beidzas."
    exit 0
}

if ($response.command -ne $CONTINUE_COMMAND) {
    Write-ArLog "Wazuh atbildēja ar '$($response.command)'. Process netiek apturēts."
    exit 0
}

# Aptur procesu(-us): vispirms bērnu (ja ir), tad vecāku
try {
    if ($targetChildPid) {
        try {
            Stop-Process -Id $targetChildPid -Force -ErrorAction Stop
            Write-ArLog "Bērnprocess ar PID $targetChildPid ir apturēts."
        }
        catch {
            Write-ArLog "Bērnprocesu ar PID $targetChildPid neizdevās apturēt (iespējams jau beidzies): $_"
        }
    }

    Stop-Process -Id $targetParentPid -Force -ErrorAction Stop
    Write-ArLog "Vecākprocess ar PID $targetParentPid ir apturēts."
}
catch {
    Write-ArLog "Kļūda, apturot vecākprocesu ar PID $targetParentPid: $_"
}

exit 0

