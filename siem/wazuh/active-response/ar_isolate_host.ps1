# Wazuh Active Response skripts darba stacijas izolēšanai (Windows Firewall)

param()

$ErrorActionPreference = 'Stop'

[Console]::InputEncoding = [System.Text.Encoding]::UTF8

# Konfigurācija (var pārrakstīt ar extra_args: dc=IP siem=IP)
$DC_IP = "10.99.10.10"
$SIEM_IP = "10.99.10.20"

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

function Get-HostKeyFromAlert {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Alert
    )

    if ($Alert.agent) {
        if ($Alert.agent.id) { return ("agent_id:" + $Alert.agent.id.ToString().Trim()) }
        if ($Alert.agent.name) { return ("agent_name:" + $Alert.agent.name.ToString().Trim()) }
    }

    if ($env:COMPUTERNAME) {
        return ("host:" + $env:COMPUTERNAME.Trim())
    }

    return "host:unknown"
}

function Apply-ExtraArgsConfig {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Data
    )

    if (-not $Data.parameters) { return }
    if (-not $Data.parameters.extra_args) { return }

    foreach ($a in $Data.parameters.extra_args) {
        if (-not $a) { continue }
        $s = $a.ToString().Trim()

        if ($s -match '^(dc|DC)\s*=\s*(.+)$') {
            $script:DC_IP = $Matches[2].Trim()
            continue
        }
        if ($s -match '^(siem|SIEM)\s*=\s*(.+)$') {
            $script:SIEM_IP = $Matches[2].Trim()
            continue
        }
    }
}

function Test-Ip {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Ip
    )

    $tmp = $null
    return [System.Net.IPAddress]::TryParse($Ip, [ref]$tmp)
}

function Isolate-Workstation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DcIp,
        [Parameter(Mandatory = $true)]
        [string]$SiemIp
    )

    try {
        Import-Module NetSecurity -ErrorAction Stop
    }
    catch {
        Write-ArLog "Neizdevās ielādēt NetSecurity moduli: $_"
        return
    }

    if (-not (Test-Ip -Ip $DcIp)) {
        Write-ArLog "Nederīga DC IP adrese: '$DcIp'. Nekas netiek darīts."
        return
    }
    if (-not (Test-Ip -Ip $SiemIp)) {
        Write-ArLog "Nederīga SIEM IP adrese: '$SiemIp'. Nekas netiek darīts."
        return
    }

    $allowed = @($DcIp, $SiemIp) | Select-Object -Unique
    $allowedStr = $allowed -join ","

    $ruleIn = "Wazuh-Isolate-Allow-In"
    $ruleOut = "Wazuh-Isolate-Allow-Out"

    try {
        Get-NetFirewallRule -DisplayName $ruleIn -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
        Get-NetFirewallRule -DisplayName $ruleOut -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
    }
    catch {
    }

    try {
        New-NetFirewallRule -DisplayName $ruleOut -Direction Outbound -Action Allow -Enabled True -Profile Any -RemoteAddress $allowedStr -Protocol Any | Out-Null
        New-NetFirewallRule -DisplayName $ruleIn -Direction Inbound -Action Allow -Enabled True -Profile Any -RemoteAddress $allowedStr -Protocol Any | Out-Null
    }
    catch {
        Write-ArLog "Kļūda, izveidojot ugunsmūra atļaujošos noteikumus: $_"
        return
    }

    try {
        Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block | Out-Null
    }
    catch {
        Write-ArLog "Kļūda, piemērojot izolācijas profila iestatījumus: $_"
        return
    }

    Write-ArLog "Darba stacija izolēta. Atļautie galapunkti: DC=$DcIp, SIEM=$SiemIp."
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

# Neatceļ izolāciju arī tad, ja Wazuh sūta timeout/delete
if ($command -ne $ADD_COMMAND) {
    Write-ArLog "Komanda nav '$ADD_COMMAND' (ir '$command'). Nekas netiek darīts."
    exit 0
}

if (-not $data.parameters -or -not $data.parameters.alert) {
    Write-ArLog "JSON ziņojumā nav 'parameters.alert' objekta. Skripts beidzas."
    exit 0
}

Apply-ExtraArgsConfig -Data $data

$alert = $data.parameters.alert

$hostKey = Get-HostKeyFromAlert -Alert $alert
Write-ArLog "Saņemts resursdatora atslēgas identifikators: '$hostKey' (command='$command')."

# Uzbūvē un izsūta check_keys ziņojumu
$keys = @($hostKey)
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
    Write-ArLog "Wazuh atbildēja ar '$($response.command)'. Izolācija netiek piemērota."
    exit 0
}

Isolate-Workstation -DcIp $DC_IP -SiemIp $SIEM_IP

exit 0

