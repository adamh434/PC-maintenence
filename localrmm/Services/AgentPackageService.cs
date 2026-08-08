using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class AgentPackageService
{
    private readonly RemoteAgentControllerService _controller;
    private readonly AgentRuntime _runtime;

    public AgentPackageService(RemoteAgentControllerService controller, AgentRuntime runtime)
    {
        _controller = controller;
        _runtime = runtime;
    }

    public object NetworkSuggestions()
    {
        var addresses = NetworkInterface.GetAllNetworkInterfaces()
            .Where(x => x.OperationalStatus == OperationalStatus.Up && x.NetworkInterfaceType is not NetworkInterfaceType.Loopback)
            .SelectMany(x => x.GetIPProperties().UnicastAddresses)
            .Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(x.Address))
            .Select(x => $"https://{x.Address}:{RemoteAgentControllerService.LanPort}")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return new { port = RemoteAgentControllerService.LanPort, controller_urls = addresses };
    }

    public async Task<(bool Ok, string? Error, byte[]? Bytes, string? FileName)> CreateAsync(string controllerUrl)
    {
        if (!_runtime.IsWindowsService)
            return (false, "Install and start the controller with install-service.bat before creating endpoint packages.", null, null);
        if (!Uri.TryCreate(controllerUrl, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.IsLoopback)
            return (false, "Enter the LAN-reachable HTTPS address of this controller, not localhost.", null, null);
        if (uri.Port != RemoteAgentControllerService.LanPort)
            return (false, $"The controller service listens for agents on port {RemoteAgentControllerService.LanPort}.", null, null);

        var executable = Path.Combine(AppContext.BaseDirectory, "LocalRmm.exe");
        if (!File.Exists(executable))
            return (false, "The published LocalRmm.exe was not found. Run build.bat and install the controller before creating an agent package.", null, null);

        var token = await _controller.CreateEnrollmentTokenAsync(TimeSpan.FromHours(24));
        using var certificate = AgentLanCertificate.LoadOrCreate();
        // Deliberately NOT JsonDefaults.Pretty here: agentsettings.json is read back by
        // RemoteAgentHost.cs via IConfiguration lookups on the literal PascalCase property
        // names (ControllerUrl, EnrollmentToken, ...). The app-wide snake_case naming policy
        // would rewrite these to controller_url/enrollment_token/etc., which those lookups
        // don't match, silently leaving RemoteAgentOptions empty.
        var settings = JsonSerializer.Serialize(new
        {
            ControllerUrl = uri.GetLeftPart(UriPartial.Authority),
            EnrollmentToken = token,
            ControllerCertificateSha256 = AgentLanCertificate.Sha256(certificate),
            PollSeconds = 2
        }, new JsonSerializerOptions { WriteIndented = true });

        using var memory = new MemoryStream();
        using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            var executableEntry = archive.CreateEntry("LocalRmmAgent.exe", CompressionLevel.NoCompression);
            await using (var destination = executableEntry.Open())
            await using (var source = File.OpenRead(executable))
                await source.CopyToAsync(destination);
            WriteText(archive, "agentsettings.json", settings);
            WriteText(archive, "launch-view-helper.vbs", ViewHelperLauncher);
            WriteText(archive, "install-agent.bat", InstallScript);
            WriteText(archive, "uninstall-agent.bat", UninstallScript);
            WriteText(archive, "reset-agent-identity.bat", ResetIdentityScript);
            WriteText(archive, "README.txt", Readme(uri.GetLeftPart(UriPartial.Authority)));
        }
        var suffix = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss");
        return (true, null, memory.ToArray(), $"local-rmm-agent-{suffix}.zip");
    }

    private static void WriteText(ZipArchive archive, string name, string value)
    {
        var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(value.Replace("\n", "\r\n"));
    }

    private static string Readme(string controller) => $"""
        localRMM Endpoint Agent

        Controller: {controller}
        Supported endpoints: Windows 10 and Windows 11, x64

        1. Extract every file from this ZIP.
        2. Right-click install-agent.bat and choose Run as administrator.
        3. The agent installs as an automatic Windows Service. A per-user helper starts at sign-in to provide separately consented screen viewing and remote control.
        4. Return to the controller's Agents page; the device should appear within one minute.

        The enrollment token expires after 24 hours and locks to the first PC that uses it. Another PC receives a clear "token already used" status.
        The endpoint identity is kept in ProgramData when the agent is uninstalled, so this same package can reinstall on the same PC without creating a duplicate.
        Run reset-agent-identity.bat only when you intentionally want this PC to become a new endpoint; afterward, generate a new package.
        The agent pins the controller's generated TLS certificate, so intercepted or impersonated LAN controllers are rejected.
        Files are limited to 50 MB. Viewing and mouse/keyboard control require separate approval from the signed-in user and expire after 10 minutes.
        Remote control cannot interact with the Windows secure desktop or bypass UAC.
        """;

    private const string ViewHelperLauncher = """
        Set fso = CreateObject("Scripting.FileSystemObject")
        Set shell = CreateObject("WScript.Shell")
        base = fso.GetParentFolderName(WScript.ScriptFullName)
        shell.Run Chr(34) & base & "\LocalRmmAgent.exe" & Chr(34) & " --remote-view-helper", 0, False
        """;

    private const string InstallScript = """
        @echo off
        setlocal
        cd /d "%~dp0"
        net session >nul 2>&1
        if errorlevel 1 (
          echo This installer must be run as Administrator.
          pause
          exit /b 1
        )
        set "SERVICE_NAME=LocalRmmEndpointAgent"
        set "INSTALL_DIR=%ProgramFiles%\LocalRmm Endpoint Agent"
        set "DATA_DIR=%ProgramData%\LocalRmmEndpointAgent"
        if not exist "LocalRmmAgent.exe" (
          echo LocalRmmAgent.exe is missing. Extract the complete ZIP first.
          pause
          exit /b 1
        )
        if not exist "agentsettings.json" (
          echo agentsettings.json is missing. Extract the complete ZIP first.
          pause
          exit /b 1
        )
        sc.exe stop "%SERVICE_NAME%" >nul 2>&1
        if exist "%INSTALL_DIR%\LocalRmmAgent.exe" (
          echo. > "%INSTALL_DIR%\view-helper-stop.flag" 2>nul
          timeout /t 3 /nobreak >nul
          del /Q "%INSTALL_DIR%\view-helper-stop.flag" >nul 2>&1
        ) else (
          timeout /t 2 /nobreak >nul
        )
        powershell.exe -NoProfile -NonInteractive -Command "Get-CimInstance Win32_Process ^| Where-Object { $_.CommandLine -like '*--remote-view-helper*' } ^| Invoke-CimMethod -MethodName Terminate" >nul 2>&1
        del /Q "%DATA_DIR%\agent-status.json" "%DATA_DIR%\agent-status.json.tmp" >nul 2>&1
        if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
        if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"
        copy /Y "LocalRmmAgent.exe" "%INSTALL_DIR%\LocalRmmAgent.exe" >nul
        if errorlevel 1 goto :failed
        copy /Y "agentsettings.json" "%INSTALL_DIR%\agentsettings.json" >nul
        if errorlevel 1 goto :failed
        copy /Y "launch-view-helper.vbs" "%INSTALL_DIR%\launch-view-helper.vbs" >nul
        if errorlevel 1 goto :failed
        icacls "%INSTALL_DIR%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" >nul
        if errorlevel 1 goto :failed
        icacls "%DATA_DIR%" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" >nul
        if errorlevel 1 goto :failed
        sc.exe query "%SERVICE_NAME%" >nul 2>&1
        if errorlevel 1 (
          sc.exe create "%SERVICE_NAME%" binPath= "\"%INSTALL_DIR%\LocalRmmAgent.exe\" --remote-agent --config \"%INSTALL_DIR%\agentsettings.json\"" start= auto DisplayName= "localRMM Endpoint Agent"
        ) else (
          sc.exe config "%SERVICE_NAME%" binPath= "\"%INSTALL_DIR%\LocalRmmAgent.exe\" --remote-agent --config \"%INSTALL_DIR%\agentsettings.json\"" start= auto DisplayName= "localRMM Endpoint Agent"
        )
        if errorlevel 1 goto :failed
        sc.exe description "%SERVICE_NAME%" "Headless LAN endpoint agent for the localRMM controller."
        sc.exe failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/15000/restart/60000
        sc.exe failureflag "%SERVICE_NAME%" 1 >nul
        reg.exe add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "LocalRmmEndpointViewHelper" /t REG_SZ /d "wscript.exe //B //NoLogo \"%INSTALL_DIR%\launch-view-helper.vbs\"" /f >nul
        if errorlevel 1 goto :failed
        sc.exe start "%SERVICE_NAME%"
        if errorlevel 1 goto :failed
        start "" wscript.exe //B //NoLogo "%INSTALL_DIR%\launch-view-helper.vbs"
        echo Waiting for controller enrollment...
        for /L %%I in (1,1,20) do (
          "%INSTALL_DIR%\LocalRmmAgent.exe" --remote-agent-status >nul
          if not errorlevel 1 goto :online
          if errorlevel 3 goto :rejected
          timeout /t 1 /nobreak >nul
        )
        echo.
        "%INSTALL_DIR%\LocalRmmAgent.exe" --remote-agent-status
        echo Endpoint agent installed, but it has not connected yet. Check the controller address, firewall, and certificate.
        pause
        exit /b 0
        :online
        echo.
        "%INSTALL_DIR%\LocalRmmAgent.exe" --remote-agent-status
        echo Endpoint agent installed and started. Remote viewing always asks the signed-in user for consent.
        pause
        exit /b 0
        :rejected
        echo.
        "%INSTALL_DIR%\LocalRmmAgent.exe" --remote-agent-status
        echo The Windows service was installed, but enrollment was rejected.
        echo If this package was used on another PC, or this endpoint was removed, create a fresh package on the controller.
        pause
        exit /b 2
        :failed
        echo.
        echo Agent installation failed. Review the messages above.
        pause
        exit /b 1
        """;

    private const string UninstallScript = """
        @echo off
        setlocal
        net session >nul 2>&1
        if errorlevel 1 (
          echo This uninstaller must be run as Administrator.
          pause
          exit /b 1
        )
        set "SERVICE_NAME=LocalRmmEndpointAgent"
        set "INSTALL_DIR=%ProgramFiles%\LocalRmm Endpoint Agent"
        sc.exe stop "%SERVICE_NAME%" >nul 2>&1
        sc.exe delete "%SERVICE_NAME%" >nul 2>&1
        reg.exe delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "LocalRmmEndpointViewHelper" /f >nul 2>&1
        if exist "%INSTALL_DIR%\LocalRmmAgent.exe" (
          echo. > "%INSTALL_DIR%\view-helper-stop.flag" 2>nul
          timeout /t 3 /nobreak >nul
          del /Q "%INSTALL_DIR%\view-helper-stop.flag" >nul 2>&1
        )
        powershell.exe -NoProfile -NonInteractive -Command "Get-CimInstance Win32_Process ^| Where-Object { $_.CommandLine -like '*--remote-view-helper*' } ^| Invoke-CimMethod -MethodName Terminate" >nul 2>&1
        powershell.exe -NoProfile -NonInteractive -Command "Get-Process powershell -ErrorAction SilentlyContinue ^| Where-Object { $_.MainWindowTitle -eq 'localRMM remote control' } ^| Stop-Process -Force" >nul 2>&1
        timeout /t 2 /nobreak >nul
        rmdir /S /Q "%INSTALL_DIR%" >nul 2>&1
        echo Endpoint agent removed. Its identity was preserved in %%ProgramData%%\LocalRmmEndpointAgent for a clean reinstall.
        echo To permanently forget this identity, run reset-agent-identity.bat after this uninstaller finishes.
        pause
        """;

    private const string ResetIdentityScript = """
        @echo off
        setlocal
        net session >nul 2>&1
        if errorlevel 1 (
          echo This reset must be run as Administrator.
          pause
          exit /b 1
        )
        set "SERVICE_NAME=LocalRmmEndpointAgent"
        set "DATA_DIR=%ProgramData%\LocalRmmEndpointAgent"
        sc.exe query "%SERVICE_NAME%" >nul 2>&1
        if not errorlevel 1 (
          echo Uninstall the endpoint agent before resetting its identity.
          pause
          exit /b 1
        )
        rmdir /S /Q "%DATA_DIR%" >nul 2>&1
        if exist "%DATA_DIR%" (
          echo The saved endpoint identity could not be removed.
          pause
          exit /b 1
        )
        echo The saved endpoint identity was removed. Generate a new package before reinstalling this PC.
        pause
        """;
}
