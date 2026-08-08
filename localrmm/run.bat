@echo off
setlocal
cd /d "%~dp0"

where dotnet >nul 2>&1
if errorlevel 1 (
  echo The .NET 10 SDK is required to run this source build.
  echo Download it from https://dotnet.microsoft.com/download/dotnet/10.0
  pause
  exit /b 1
)

dotnet restore LocalRmm.Web.csproj -p:NuGetAudit=true -p:NuGetAuditMode=all
if errorlevel 1 goto :failed
dotnet run --project LocalRmm.Web.csproj
exit /b %errorlevel%

:failed
echo.
echo Restore or startup failed. Review the error above.
pause
exit /b 1
