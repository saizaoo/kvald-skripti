@echo off
REM Wazuh Active Response .cmd apvalks procesa apturēšanai (palaiž PowerShell skriptu).

setlocal
set "ARPATH=%ProgramFiles(x86)%\ossec-agent\active-response\bin"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ARPATH%\ar_kill_process.ps1"
endlocal
