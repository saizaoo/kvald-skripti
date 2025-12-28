@echo off
REM Wazuh Active Response .cmd apvalks IP adreses bloķēšanai (palaiž PowerShell skriptu).

setlocal
set "ARPATH=%ProgramFiles(x86)%\ossec-agent\active-response\bin"

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ARPATH%\netsh_winevt.ps1"
endlocal
