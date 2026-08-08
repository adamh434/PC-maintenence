using System.Text;

namespace LocalRmm.Services;

public sealed class ScheduledScanService
{
    private readonly CheckService _checks;
    private readonly DatabaseService _database;
    private readonly SettingsService _settings;
    private readonly NotificationService _notifications;
    private readonly AppPaths _paths;

    public ScheduledScanService(CheckService checks, DatabaseService database, SettingsService settings, NotificationService notifications, AppPaths paths)
    {
        _checks = checks; _database = database; _settings = settings; _notifications = notifications; _paths = paths;
    }

    public async Task<string> RunFullScanAsync(CancellationToken token = default)
    {
        var scheduled = new (string Key, string Action, string Label)[]
        {
            ("os_updates", "os_updates", "OS Updates (scheduled scan)"),
            ("app_updates", "app_updates", "App Updates (scheduled scan)"),
            ("defender", "defender", "Defender Protection (scheduled scan)"),
            ("disk", "disk", "Disk Space (scheduled scan)"),
            ("uptime", "uptime", "System Uptime & Boot Time (scheduled scan)"),
            ("os_update_age", "os_update_age", "Days Since Last OS Update Installed (scheduled scan)"),
            ("resource_usage", "resource_usage", "Resource Usage Snapshot (scheduled scan)")
        };
        var warnings = new List<string>();
        var log = new StringBuilder($"localRMM - Scheduled Scan - {DateTime.Now}{Environment.NewLine}");
        foreach (var item in scheduled)
        {
            token.ThrowIfCancellationRequested();
            var result = await _checks.RunAsync(item.Key, token);
            log.AppendLine().AppendLine("=== " + item.Label + " ===").AppendLine(result.Output);
            await _database.LogActionAsync(item.Action, item.Label, result.Output, result.Extra);
            if (result.Extra.GetValueOrDefault("status")?.ToString() is "warn" or "error")
                warnings.Add(result.Extra.GetValueOrDefault("detail")?.ToString() ?? item.Label);
        }
        var filename = $"scan_{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.log";
        await File.WriteAllTextAsync(Path.Combine(_paths.Logs, filename), log.ToString(), new UTF8Encoding(false), token);
        var summary = warnings.Count == 0 ? "All checks look good." : string.Join("; ", warnings);
        if ((await _settings.LoadAsync(token)).NotificationsEnabled)
            await _notifications.ShowInteractiveAsync("localRMM scheduled scan", summary, token);
        return summary;
    }

    public async Task<string> RunResourceSnapshotAsync(CancellationToken token = default)
    {
        var result = await _checks.RunAsync("resource_usage", token);
        await _database.LogActionAsync("resource_usage", "Resource Usage Snapshot (auto)", result.Output, result.Extra);
        return result.Extra.GetValueOrDefault("detail")?.ToString() ?? "Resource snapshot completed.";
    }
}
