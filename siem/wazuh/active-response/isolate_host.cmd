@echo off
REM Wazuh Active Response .cmd apvalks resursdatora izolēšanai (palaiž PowerShell skriptu).

setlocal
set "ARPATH=%ProgramFiles(x86)%\ossec-agent\active-response\bin"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ARPATH%\ar_isolate_host.ps1"
endlocal
