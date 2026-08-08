@echo off
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
  echo This installer must be run as Administrator.
  pause
  exit /b 1
)

set "SERVICE_NAME=LocalRmmAgent"
set "PUBLISH_PATH=%CD%\publish\win-x64"
set "INSTALL_PATH=%ProgramFiles%\localRMM"
set "EXE_PATH=%INSTALL_PATH%\LocalRmm.exe"
set "DATA_PATH=%ProgramData%\LocalRmm"
set "AGENT_FIREWALL_RULE=localRMM Agent LAN"

if not exist "%PUBLISH_PATH%\LocalRmm.exe" (
  echo The published executable was not found.
  echo Run build.bat first, then run this installer again.
  pause
  exit /b 1
)

if not exist "%DATA_PATH%" mkdir "%DATA_PATH%"
icacls "%DATA_PATH%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul
if errorlevel 1 (
  echo Could not secure the agent data directory.
  goto :failed
)

rem Stop the installed copies before replacing them. The build output itself
rem is never used as a live service path, so future builds remain unlocked.
schtasks.exe /End /TN "LocalRmmUI" >nul 2>&1
sc.exe query "%SERVICE_NAME%" >nul 2>&1
if errorlevel 1 goto :service_stopped
sc.exe stop "%SERVICE_NAME%" >nul 2>&1
for /L %%I in (1,1,15) do (
  sc.exe query "%SERVICE_NAME%" | findstr.exe /C:"STOPPED" >nul 2>&1
  if not errorlevel 1 goto :service_stopped
  timeout /t 1 /nobreak >nul
)
echo The existing service did not stop in time.
goto :failed

:service_stopped
timeout /t 1 /nobreak >nul

if not exist "%INSTALL_PATH%" mkdir "%INSTALL_PATH%"
robocopy "%PUBLISH_PATH%" "%INSTALL_PATH%" /E /R:2 /W:1 /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 (
  echo Could not copy the published application into Program Files.
  goto :failed
)

sc.exe query "%SERVICE_NAME%" >nul 2>&1
if errorlevel 1 (
  sc.exe create "%SERVICE_NAME%" binPath= "\"%EXE_PATH%\" --agent-service --no-browser" start= auto obj= LocalSystem DisplayName= "localRMM Agent"
  if errorlevel 1 goto :failed
) else (
  echo Updating the existing service registration...
  sc.exe config "%SERVICE_NAME%" binPath= "\"%EXE_PATH%\" --agent-service --no-browser" start= auto obj= LocalSystem DisplayName= "localRMM Agent"
  if errorlevel 1 goto :failed
)

sc.exe description "%SERVICE_NAME%" "Privileged localRMM controller, LAN endpoint transport, monitoring, scheduling, and maintenance orchestration."
sc.exe failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/15000/restart/60000
sc.exe failureflag "%SERVICE_NAME%" 1 >nul
netsh.exe advfirewall firewall delete rule name="%AGENT_FIREWALL_RULE%" >nul 2>&1
netsh.exe advfirewall firewall add rule name="%AGENT_FIREWALL_RULE%" dir=in action=allow protocol=TCP localport=5127 remoteip=LocalSubnet profile=domain,private
if errorlevel 1 goto :failed
schtasks.exe /Delete /TN "LocalRmm" /F >nul 2>&1
schtasks.exe /Delete /TN "LocalRmm_ResourceSnapshot" /F >nul 2>&1
schtasks.exe /End /TN "LocalRmmUI" >nul 2>&1
schtasks.exe /Create /SC ONLOGON /TN "LocalRmmUI" /TR "\"%EXE_PATH%\" --dashboard-only --no-browser" /RL LIMITED /IT /F
if errorlevel 1 goto :failed
sc.exe start "%SERVICE_NAME%"
if errorlevel 1 goto :failed
schtasks.exe /Run /TN "LocalRmmUI" >nul 2>&1

echo.
echo Privileged service installed and started.
echo The non-elevated dashboard proxy will start at user logon.
echo Open http://localhost:5000 in a browser on this PC.
echo Endpoint agents can connect over TLS on TCP 5127 from the local subnet.
echo Installed binaries are stored under %%ProgramFiles%%\localRMM.
echo Service data is stored under %%ProgramData%%\LocalRmm.
pause
exit /b 0

:failed
netsh.exe advfirewall firewall delete rule name="%AGENT_FIREWALL_RULE%" >nul 2>&1
echo.
echo Service installation failed. Review the error above.
pause
exit /b 1
