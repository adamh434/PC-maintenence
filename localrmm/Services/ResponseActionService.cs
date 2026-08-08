using System.Diagnostics;
using System.DirectoryServices.AccountManagement;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class ResponseActionService
{
    private static readonly HashSet<string> ProtectedProcesses = new(StringComparer.OrdinalIgnoreCase)
    { "system", "registry", "smss", "csrss", "wininit", "services", "lsass", "winlogon", "dwm", "localrmm", "localrmmagent" };
    private readonly ProcessRunner _runner;
    public static readonly string[] Keys = ["terminate_process", "lock_session", "logoff_session", "rotate_local_admin_password", "install_catalog_app"];

    public ResponseActionService(ProcessRunner runner) => _runner = runner;

    public static bool IsKnown(string key) => key is "terminate_process" or "lock_session" or "logoff_session" or "rotate_local_admin_password" or "install_catalog_app";

    public static bool IsValidPayload(string key, JsonObject? payload) => key switch
    {
        "terminate_process" => TryInt(payload, "pid", out var pid) && pid > 4 || ValidProcessName(payload?["expected_name"]?.ToString()),
        "lock_session" or "logoff_session" => payload?["session_id"] is null || TryInt(payload, "session_id", out var session) && session >= 0,
        "rotate_local_admin_password" => ValidAccount(payload?["username"]?.ToString()),
        "install_catalog_app" => Regex.IsMatch(payload?["winget_id"]?.ToString() ?? "", "^[A-Za-z0-9._-]{2,200}$"),
        _ => false
    };

    public async Task<ResponseActionResult> ExecuteAsync(string key, JsonObject? payload, CancellationToken token)
    {
        if (!IsKnown(key) || !IsValidPayload(key, payload)) return new("error", "[Error] Invalid or unsupported response action.");
        return key switch
        {
            "terminate_process" => Terminate(payload!),
            "lock_session" => Session(payload, logoff: false),
            "logoff_session" => Session(payload, logoff: true),
            "rotate_local_admin_password" => RotatePassword(payload!["username"]!.ToString()),
            "install_catalog_app" => await InstallAsync(payload!["winget_id"]!.ToString(), token),
            _ => new("error", "[Error] Unsupported response action.")
        };
    }

    private static ResponseActionResult Terminate(JsonObject payload)
    {
        var expected = payload["expected_name"]?.ToString()?.Trim();
        Process[] processes;
        if (TryInt(payload, "pid", out var pid) && pid > 4)
        {
            try { processes = [Process.GetProcessById(pid)]; }
            catch (ArgumentException) { return new("error", $"[Error] PID {pid} is no longer running."); }
        }
        else processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(expected!));
        if (processes.Length == 0) return new("error", $"[Error] No process named {expected} is running.");

        var outcomes = new List<string>(); var terminated = 0;
        foreach (var process in processes)
        using (process)
        {
            try
            {
                var name = process.ProcessName; var processId = process.Id;
                if (processId == Environment.ProcessId || processId <= 4 || ProtectedProcesses.Contains(name) || name.StartsWith("LocalRmm", StringComparison.OrdinalIgnoreCase))
                { outcomes.Add($"Protected: {name} (PID {processId})"); continue; }
                if (!string.IsNullOrWhiteSpace(expected) && !name.Equals(Path.GetFileNameWithoutExtension(expected), StringComparison.OrdinalIgnoreCase))
                { outcomes.Add($"Skipped PID {processId}: running name is {name}, expected {expected}."); continue; }
                process.Kill(entireProcessTree: true); process.WaitForExit(10_000); terminated++;
                outcomes.Add($"Terminated {name} (PID {processId}) and its child processes.");
            }
            catch (Exception exception) { outcomes.Add($"Failed PID {process.Id}: {exception.Message}"); }
        }
        return new(terminated > 0 ? "ok" : "error", (terminated > 0 ? "" : "[Error] ") + string.Join(Environment.NewLine, outcomes));
    }

    private static ResponseActionResult Session(JsonObject? payload, bool logoff)
    {
        var session = TryInt(payload, "session_id", out var requested)
            ? requested : unchecked((int)WTSGetActiveConsoleSessionId());
        if (session < 0) return new("error", "[Error] No interactive Windows session is available.");
        var ok = logoff ? WTSLogoffSession(IntPtr.Zero, session, false) : WTSDisconnectSession(IntPtr.Zero, session, false);
        return ok ? new("ok", logoff ? $"Logged off session {session}." : $"Locked/disconnected session {session}.") : new("error", $"[Error] Windows session operation failed ({Marshal.GetLastWin32Error()}).");
    }

    private static ResponseActionResult RotatePassword(string username)
    {
        try
        {
            using var context = new PrincipalContext(ContextType.Machine);
            using var user = UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, username);
            if (user is null) return new("error", $"[Error] Local account {username} was not found.");
            using var administrators = GroupPrincipal.FindByIdentity(context, IdentityType.Sid, "S-1-5-32-544");
            if (administrators is null || !user.IsMemberOf(administrators)) return new("error", $"[Error] {username} is not a local administrator.");
            var password = GeneratePassword(32);
            user.SetPassword(password);
            var data = new JsonObject { ["username"] = username, ["password"] = password, ["rotated_at"] = DatabaseService.UtcNow() };
            return new("ok", $"Rotated the password for local administrator {username}.", data);
        }
        catch (Exception exception) { return new("error", "[Error] " + exception.Message); }
    }

    private async Task<ResponseActionResult> InstallAsync(string id, CancellationToken token)
    {
        var result = await _runner.RunWingetAsync(["install", "--id", id, "--exact", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"], 900, token);
        return new(result.ExitCode == 0 ? "ok" : "error", result.Output);
    }

    private static string GeneratePassword(int length)
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%+-_=";
        var chars = new char[length];
        for (var index = 0; index < chars.Length; index++) chars[index] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        chars[0] = "ABCDEFGHJKLMNPQRSTUVWXYZ"[RandomNumberGenerator.GetInt32(24)];
        chars[1] = "abcdefghijkmnopqrstuvwxyz"[RandomNumberGenerator.GetInt32(25)];
        chars[2] = "23456789"[RandomNumberGenerator.GetInt32(8)];
        chars[3] = "!@#%+-_="[RandomNumberGenerator.GetInt32(8)];
        return new string(chars.OrderBy(_ => RandomNumberGenerator.GetInt32(int.MaxValue)).ToArray());
    }

    private static bool ValidAccount(string? value) => Regex.IsMatch(value ?? "", "^[A-Za-z0-9_. -]{1,64}$");
    private static bool ValidProcessName(string? value) => Regex.IsMatch(value ?? "", "^[A-Za-z0-9._ -]{1,128}$");

    private static bool TryInt(JsonObject? payload, string name, out int value)
    {
        value = 0;
        return payload?[name] is JsonValue node && node.TryGetValue(out value);
    }

    [DllImport("kernel32.dll")] private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSDisconnectSession(IntPtr server, int sessionId, bool wait);
    [DllImport("wtsapi32.dll", SetLastError = true)] private static extern bool WTSLogoffSession(IntPtr server, int sessionId, bool wait);
}
