# Wazuh Active Response skripts IP bloķēšanai ar netsh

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
$DELETE_COMMAND = "delete"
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
        return $line | ConvertFrom-Json
    }
    catch {
        Write-ArLog "Kļūda, parsējot JSON: $_"
        return $null
    }
}

function Normalize-Ip {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Ip
    )

    $ip2 = $Ip.Trim()
    if ($ip2.StartsWith("::ffff:", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $ip2.Substring(7)
    }

    return $ip2
}

function Get-TargetIpFromAlert {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Alert
    )

    if ($Alert.data -and $Alert.data.win -and $Alert.data.win.eventdata) {
        $ip = $Alert.data.win.eventdata.ipAddress
        if (-not $ip) { $ip = $Alert.data.win.eventdata.IpAddress }
        if (-not $ip) { $ip = $Alert.data.win.eventdata.IPAddress }
        if ($ip) { return (Normalize-Ip -Ip $ip.ToString()) }
    }

    if ($Alert.data -and $Alert.data.srcip) {
        return (Normalize-Ip -Ip $Alert.data.srcip.ToString())
    }

    if ($Alert.data -and $Alert.data.src_ip) {
        return (Normalize-Ip -Ip $Alert.data.src_ip.ToString())
    }

    if ($Alert.win -and $Alert.win.eventdata) {
        $ip = $Alert.win.eventdata.ipAddress
        if (-not $ip) { $ip = $Alert.win.eventdata.IpAddress }
        if (-not $ip) { $ip = $Alert.win.eventdata.IPAddress }
        if ($ip) { return (Normalize-Ip -Ip $ip.ToString()) }
    }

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

# Izvelk IP adresi
$ipAddress = Get-TargetIpFromAlert -Alert $alert
if (-not $ipAddress) {
    Write-ArLog "Brīdinājumā nav atrasta IP adrese. Nekas netiek darīts."
    exit 0
}

Write-ArLog "Saņemta IP no brīdinājuma: $ipAddress (command='$command')."

if ($command -ne $ADD_COMMAND -and $command -ne $DELETE_COMMAND) {
    Write-ArLog "Komanda nav '$ADD_COMMAND' vai '$DELETE_COMMAND' (ir '$command'). Nekas netiek darīts."
    exit 0
}

# Veic check_keys tikai 'add' gadījumā
if ($command -eq $ADD_COMMAND) {
    $keys = @($ipAddress)
    $keysMsg = Build-CheckKeysMessage -Keys $keys

    Write-ArLog $keysMsg

    [Console]::Out.WriteLine($keysMsg)
    [Console]::Out.Flush()

    $response = Read-JsonLine
    if (-not $response) {
        Write-ArLog "Nesaņemta derīga atbilde uz 'check_keys'. Skripts beidzas."
        exit 0
    }

    if ($response.command -ne $CONTINUE_COMMAND) {
        Write-ArLog "Wazuh atbildēja ar '$($response.command)'. IP $ipAddress netiek apstrādāta."
        exit 0
    }
}

# Bloķē/atbloķē IP ar netsh
try {
    $ruleNameIn = "WAZUH ACTIVE RESPONSE BLOCKED IP"

    if ($command -eq $ADD_COMMAND) {
        & netsh advfirewall firewall add rule name="$ruleNameIn" dir=in action=block remoteip="$ipAddress" enable=yes | Out-Null
        Write-ArLog "IP $ipAddress bloķēta ar noteikumu '$ruleNameIn'."
    }
    else {
        & netsh advfirewall firewall delete rule name="$ruleNameIn" remoteip="$ipAddress" | Out-Null
        Write-ArLog "IP $ipAddress atbloķēta (dzēsts noteikums '$ruleNameIn')."
    }
}
catch {
    Write-ArLog "Kļūda, izpildot netsh IP $ipAddress (command='$command'): $_"
}

exit 0

