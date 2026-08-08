using System.Diagnostics;
using System.Text;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class ProcessRunner
{
    // winget.exe isn't in System32 or on the SYSTEM account's PATH — it ships inside the
    // Microsoft.DesktopAppInstaller MSIX package under %ProgramFiles%\WindowsApps, and is
    // normally reached through a per-user "App Execution Alias" that only exists in an
    // interactive user's profile (%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe). A
    // LocalSystem-service process has no such alias, so launching "winget" bare fails with
    // "the system cannot find the file specified" even though the package is installed.
    // We resolve and cache the real winget.exe path once, bypassing the alias entirely.
    private static string? _cachedWingetPath;

    public Task<ProcessResult> PowerShellAsync(string script, int timeoutSeconds = 120, CancellationToken cancellationToken = default) =>
        RunAsync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script], timeoutSeconds, cancellationToken);

    /// <summary>
    /// Runs winget by its resolved full path instead of the bare "winget" command name.
    /// Use this instead of RunAsync("winget", ...) from any context that may run as
    /// LocalSystem (the controller service and the remote endpoint agent both do).
    /// </summary>
    public async Task<ProcessResult> RunWingetAsync(IEnumerable<string> arguments, int timeoutSeconds = 120, CancellationToken cancellationToken = default)
    {
        var path = await ResolveWingetPathAsync(cancellationToken);
        if (path is null)
            return new ProcessResult(-1, "[Error] winget (App Installer) was not found on this machine. Install \"App Installer\" from the Microsoft Store, or run this check as the signed-in user instead of the service account.");
        return await RunAsync(path, arguments, timeoutSeconds, cancellationToken);
    }

    private async Task<string?> ResolveWingetPathAsync(CancellationToken cancellationToken)
    {
        if (_cachedWingetPath is not null && File.Exists(_cachedWingetPath)) return _cachedWingetPath;

        // Prefer the current user's App Execution Alias when one is available, then
        // fall back to the actual App Installer package location. The latter is what
        // makes this work from the LocalSystem services, which have no user alias.
        var probe = await RunAsync("powershell.exe",
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             """
             $ErrorActionPreference='SilentlyContinue'
             $paths=@()
             $command=Get-Command winget.exe -ErrorAction SilentlyContinue
             if($command){$paths+=$command.Source}
             if($env:LOCALAPPDATA){$paths+=(Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe')}
             $packages=@(Get-AppxPackage -Name Microsoft.DesktopAppInstaller)
             $packages+=@(Get-AppxPackage -AllUsers -Name Microsoft.DesktopAppInstaller)
             $paths+=@($packages|Sort-Object Version -Descending|ForEach-Object{Join-Path $_.InstallLocation 'winget.exe'})
             $paths|Where-Object{$_-and(Test-Path -LiteralPath $_)}|Select-Object -Unique -First 1
             """],
            30, cancellationToken);
        var candidate = probe.Output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim()).FirstOrDefault(File.Exists);
        if (probe.ExitCode != 0 || candidate is null) return null;

        _cachedWingetPath = candidate;
        return candidate;
    }

    public async Task<ProcessResult> RunAsync(
        string executable,
        IEnumerable<string> arguments,
        int timeoutSeconds = 120,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return new ProcessResult(-1, "[Error] Windows-only command execution is unavailable on this host.");

        // Bare command names (no path separator, e.g. "query", "net", "netsh") should
        // resolve reliably regardless of the host process's inherited PATH/current
        // directory — services don't always launch with the environment an interactive
        // shell has. System32 tools are resolved to a full path explicitly rather than
        // relying on search-path behavior.
        var resolvedExecutable = executable;
        if (!executable.Contains(Path.DirectorySeparatorChar) && !executable.Contains(Path.AltDirectorySeparatorChar))
        {
            var systemCandidate = Path.Combine(Environment.SystemDirectory, executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? executable : executable + ".exe");
            if (File.Exists(systemCandidate)) resolvedExecutable = systemCandidate;
        }

        var info = new ProcessStartInfo
        {
            FileName = resolvedExecutable,
            WorkingDirectory = Environment.SystemDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = info };
        try
        {
            process.Start();
            var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                try { process.Kill(true); } catch { }
                return new ProcessResult(-1, $"[Error] Command timed out after {timeoutSeconds} seconds.", true);
            }

            var output = await stdout;
            var error = await stderr;
            if (!string.IsNullOrWhiteSpace(error)) output += (output.EndsWith('\n') ? "" : Environment.NewLine) + error;
            return new ProcessResult(process.ExitCode, output.TrimEnd());
        }
        catch (Exception exception)
        {
            return new ProcessResult(-1, $"[Error] {exception.Message}");
        }
    }
}
