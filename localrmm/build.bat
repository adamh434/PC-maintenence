@echo off
setlocal
cd /d "%~dp0"

where dotnet >nul 2>&1
if errorlevel 1 (
  echo The .NET 10 SDK is required to build this project.
  echo Download it from https://dotnet.microsoft.com/download/dotnet/10.0
  pause
  exit /b 1
)

dotnet restore LocalRmm.Web.csproj -p:NuGetAudit=true -p:NuGetAuditMode=all
if errorlevel 1 goto :failed

dotnet publish LocalRmm.Web.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o publish\win-x64
if errorlevel 1 goto :failed

echo.
echo Build complete: %CD%\publish\win-x64\LocalRmm.exe
pause
exit /b 0

:failed
echo.
echo Build failed. Review the error above.
pause
exit /b 1
