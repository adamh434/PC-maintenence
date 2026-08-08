@echo off
setlocal
cd /d "%~dp0"

if exist "publish\win-x64\LocalRmm.exe" (
  "publish\win-x64\LocalRmm.exe" --dashboard-only
  exit /b %errorlevel%
)

where dotnet >nul 2>&1
if errorlevel 1 (
  echo Build the project first or install the .NET 10 SDK.
  pause
  exit /b 1
)

dotnet run --project LocalRmm.Web.csproj -- --dashboard-only
exit /b %errorlevel%
