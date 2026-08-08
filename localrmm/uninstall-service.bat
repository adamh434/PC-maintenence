@echo off
setlocal

net session >nul 2>&1
if errorlevel 1 (
  echo This uninstaller must be run as Administrator.
  pause
  exit /b 1
)

set "SERVICE_NAME=LocalRmmAgent"
set "INSTALL_PATH=%ProgramFiles%\localRMM"
set "AGENT_FIREWALL_RULE=localRMM Agent LAN"
schtasks.exe /End /TN "LocalRmmUI" >nul 2>&1
schtasks.exe /Delete /TN "LocalRmmUI" /F >nul 2>&1
netsh.exe advfirewall firewall delete rule name="%AGENT_FIREWALL_RULE%" >nul 2>&1
sc.exe query "%SERVICE_NAME%" >nul 2>&1
if errorlevel 1 (
  echo The localRMM Agent service is not installed.
  goto :cleanup
)

sc.exe stop "%SERVICE_NAME%" >nul 2>&1
sc.exe delete "%SERVICE_NAME%"
if errorlevel 1 (
  echo Could not remove the service. Restart Windows and try again.
  pause
  exit /b 1
)

:cleanup
timeout /t 2 /nobreak >nul
rmdir /S /Q "%INSTALL_PATH%" >nul 2>&1
echo.
echo Service and installed binaries removed. Data under %%ProgramData%%\LocalRmm was preserved.
pause
exit /b 0
