using System.Text.Json;
using System.Text.RegularExpressions;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class SystemSettingsService
{
    public static IReadOnlyCollection<string> PanelKeys => [.. GetScripts.Keys, "resource_usage"];
    public static bool IsKnownPanel(string panel) => panel == "resource_usage" || GetScripts.ContainsKey(panel);

    private readonly ProcessRunner _runner;
    private readonly SettingsService _settings;
    private readonly DatabaseService _database;
    private readonly SchedulerService _scheduler;
    private readonly CheckService _checks;

    public SystemSettingsService(ProcessRunner runner, SettingsService settings, DatabaseService database, SchedulerService scheduler, CheckService checks)
    {
        _runner = runner; _settings = settings; _database = database; _scheduler = scheduler; _checks = checks;
    }

    public async Task<(int Status, object Body)> GetAsync(string panel, CancellationToken token = default)
    {
        if (panel == "resource_usage")
        {
            var settings = await _settings.LoadAsync(token);
            return (200, new { ok = true, values = new { auto_enabled = settings.ResourceSnapshotEnabled, frequency = settings.ResourceSnapshotFrequency } });
        }
        if (!GetScripts.TryGetValue(panel, out var script)) return (404, new { error = "Unknown settings panel" });
        var result = await _runner.PowerShellAsync(script, 60, token);
        if (result.ExitCode != 0) return (500, new { ok = false, error = result.Output });
        return (200, new { ok = true, values = Parse(panel, result.Output) });
    }

    public async Task<(int Status, object Body)> SetAsync(string panel, JsonElement data, CancellationToken token = default)
    {
        if (panel == "resource_usage") return await SetResourceSnapshotsAsync(data, token);
        if (!GetScripts.ContainsKey(panel)) return (404, new { error = "Unknown settings panel" });
        var commands = BuildCommands(panel, data);
        if (commands.Count == 0) return (400, new { ok = false, error = "No supported settings were supplied." });
        var lines = new List<string> { "$ErrorActionPreference='Stop'" };
        for (var i = 0; i < commands.Count; i++) lines.Add($"try{{{commands[i]}|Out-Null;'CMD_OK_{i}'}}catch{{'CMD_ERROR_{i}: '+$_.Exception.Message}}");
        var result = await _runner.PowerShellAsync(string.Join(';', lines), 120, token);
        var errors = Regex.Matches(result.Output, @"CMD_ERROR_\d+:\s*(.+)").Select(x => x.Groups[1].Value).ToArray();
        var success = result.ExitCode == 0 && errors.Length == 0 && Regex.Matches(result.Output, @"CMD_OK_\d+").Count == commands.Count;
        var current = await GetAsync(panel, token);
        var values = current.Body.GetType().GetProperty("values")?.GetValue(current.Body);
        var label = panel.Replace('_', ' ') + " settings";
        await _database.LogActionAsync("settings_" + panel, label, result.Output,
            new Dictionary<string, object?> { ["status"] = success ? "ok" : "error", ["detail"] = success ? label + " updated." : string.Join("; ", errors) });
        return success
            ? (200, new { ok = true, raw_output = result.Output, values })
            : (500, new { ok = false, error = errors.FirstOrDefault() ?? "The command did not report success.", raw_output = result.Output, values });
    }

    private async Task<(int Status, object Body)> SetResourceSnapshotsAsync(JsonElement data, CancellationToken token)
    {
        var settings = await _settings.LoadAsync(token);
        if (data.TryGetProperty("auto_enabled", out var enabled)) settings.ResourceSnapshotEnabled = enabled.GetBoolean();
        if (data.TryGetProperty("frequency", out var frequency)) settings.ResourceSnapshotFrequency = frequency.GetString() ?? "Disabled";
        var valid = new[] { "Disabled", "15min", "30min", "hourly", "6hours", "daily" };
        if (!valid.Contains(settings.ResourceSnapshotFrequency)) return (400, new { ok = false, error = "Invalid snapshot frequency" });
        await _settings.SaveAsync(settings, token);
        var output = await _scheduler.ConfigureResourceSnapshotsAsync(settings, token);
        if (data.TryGetProperty("action", out var action) && action.GetString() == "run_now")
        {
            var snapshot = await _checks.RunAsync("resource_usage", token);
            await _database.LogActionAsync("resource_usage", "Resource Usage Snapshot", snapshot.Output, snapshot.Extra);
            output += Environment.NewLine + "Snapshot captured now: " + snapshot.Extra.GetValueOrDefault("detail");
        }
        return (200, new { ok = true, raw_output = output, values = new { auto_enabled = settings.ResourceSnapshotEnabled, frequency = settings.ResourceSnapshotFrequency } });
    }

    private static Dictionary<string, object?> Parse(string panel, string output)
    {
        string? Get(string key)
        {
            var value = Regex.Match(output, $@"(?m)^{Regex.Escape(key)}=(.*)$").Groups[1].Value.Trim();
            return value.Length > 0 ? value : null;
        }
        bool? Bool(string key) => Get(key) switch { "True" or "1" => true, "False" or "0" => false, _ => null };
        int? Int(string key) => int.TryParse(Get(key), out var value) ? value : null;
        return panel switch
        {
            "uac" => new() { ["enable_lua"] = Bool("EnableLUA"), ["consent_prompt_behavior_admin"] = Int("ConsentPromptBehaviorAdmin"), ["prompt_on_secure_desktop"] = Bool("PromptOnSecureDesktop") },
            "firewall" => new() { ["domain"] = Bool("Domain"), ["private"] = Bool("Private"), ["public"] = Bool("Public") },
            "rdp" => new() { ["enabled"] = Bool("RDPEnabled"), ["require_nla"] = Bool("NLAEnabled") },
            "wu_service" => new() { ["start_type"] = Get("StartupType"), ["status"] = Get("Status") },
            "defender" => new() { ["real_time_protection"] = Bool("RealTimeProtectionEnabled"), ["cloud_protection"] = Get("MAPSReporting") is not (null or "0") },
            _ => []
        };
    }

    private static List<string> BuildCommands(string panel, JsonElement data)
    {
        var commands = new List<string>();
        bool HasBool(string key, out bool value) { value = false; return data.TryGetProperty(key, out var node) && (value = node.GetBoolean()) == value; }
        switch (panel)
        {
            case "uac":
                if (HasBool("enable_lua", out var lua)) commands.Add($"Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' EnableLUA {(lua ? 1 : 0)}");
                if (data.TryGetProperty("consent_prompt_behavior_admin", out var consent) && consent.TryGetInt32(out var c) && c is >= 0 and <= 5) commands.Add($"Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' ConsentPromptBehaviorAdmin {c}");
                if (HasBool("prompt_on_secure_desktop", out var secure)) commands.Add($"Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' PromptOnSecureDesktop {(secure ? 1 : 0)}");
                break;
            case "firewall":
                foreach (var (key, profile) in new[] { ("domain", "Domain"), ("private", "Private"), ("public", "Public") })
                    if (HasBool(key, out var enabled)) commands.Add($"Set-NetFirewallProfile -Profile {profile} -Enabled ${enabled.ToString().ToLowerInvariant()}");
                break;
            case "rdp":
                if (HasBool("enabled", out var rdp)) commands.Add($"Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections {(rdp ? 0 : 1)}");
                if (HasBool("require_nla", out var nla)) commands.Add($"Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' UserAuthentication {(nla ? 1 : 0)}");
                break;
            case "wu_service":
                if (data.TryGetProperty("start_type", out var start) && new[] { "Automatic", "Manual", "Disabled" }.Contains(start.GetString())) commands.Add($"Set-Service wuauserv -StartupType {start.GetString()}");
                if (data.TryGetProperty("action", out var serviceAction) && serviceAction.GetString() is "start" or "stop") commands.Add(serviceAction.GetString() == "start" ? "Start-Service wuauserv" : "Stop-Service wuauserv");
                break;
            case "defender":
                if (HasBool("real_time_protection", out var realtime)) commands.Add($"Set-MpPreference -DisableRealtimeMonitoring ${(!realtime).ToString().ToLowerInvariant()}");
                if (HasBool("cloud_protection", out var cloud)) commands.Add($"Set-MpPreference -MAPSReporting {(cloud ? "Advanced" : "Disabled")}");
                break;
        }
        return commands;
    }

    private static readonly Dictionary<string, string> GetScripts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["uac"] = "$k=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System';'EnableLUA='+$k.EnableLUA;'ConsentPromptBehaviorAdmin='+$k.ConsentPromptBehaviorAdmin;'PromptOnSecureDesktop='+$k.PromptOnSecureDesktop",
        ["firewall"] = "Get-NetFirewallProfile|ForEach-Object{$_.Name+'='+$_.Enabled}",
        ["rdp"] = "$k=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server';$n=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp';'RDPEnabled='+[bool]($k.fDenyTSConnections-eq 0);'NLAEnabled='+[bool]$n.UserAuthentication",
        ["wu_service"] = "$s=Get-Service wuauserv;$c=Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\";'StartupType='+$c.StartMode;'Status='+$s.Status",
        ["defender"] = "$s=Get-MpComputerStatus;$p=Get-MpPreference;'RealTimeProtectionEnabled='+$s.RealTimeProtectionEnabled;'MAPSReporting='+[int]$p.MAPSReporting"
    };
}
