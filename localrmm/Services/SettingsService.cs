using System.Text.Json;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class SettingsService
{
    private readonly AppPaths _paths;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SettingsService(AppPaths paths) => _paths = paths;

    public async Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (!File.Exists(_paths.Settings)) return new AppSettings();
            await using var stream = File.OpenRead(_paths.Settings);
            var settings = await JsonSerializer.DeserializeAsync<AppSettings>(stream, JsonDefaults.Options, cancellationToken)
                           ?? new AppSettings();
            if (settings.SmtpPasswordProtected.Length > 0 && OperatingSystem.IsWindows())
                settings.SmtpPassword = CredentialVaultService.UnprotectText(settings.SmtpPasswordProtected);
            return settings;
        }
        catch { return new AppSettings(); }
        finally { _gate.Release(); }
    }

    public async Task SaveAsync(AppSettings value, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var temporary = _paths.Settings + ".tmp";
            await using (var stream = File.Create(temporary))
                await JsonSerializer.SerializeAsync(stream, value, JsonDefaults.Pretty, cancellationToken);
            File.Move(temporary, _paths.Settings, true);
        }
        finally { _gate.Release(); }
    }

    public static void ApplyPatch(AppSettings settings, JsonElement data)
    {
        if (data.TryGetProperty("notifications_enabled", out var notifications))
            settings.NotificationsEnabled = notifications.GetBoolean();
        if (data.TryGetProperty("disk_threshold_percent", out var threshold) && threshold.TryGetInt32(out var t))
            settings.DiskThresholdPercent = Math.Clamp(t, 5, 50);
        if (data.TryGetProperty("history_retention_value", out var retention) && retention.TryGetInt32(out var r))
            settings.HistoryRetentionValue = Math.Clamp(r, 1, 31);
        if (data.TryGetProperty("history_retention_unit", out var unit) &&
            new[] { "days", "months", "years" }.Contains(unit.GetString()))
            settings.HistoryRetentionUnit = unit.GetString()!;
        if (data.TryGetProperty("history_retention_never", out var never))
            settings.HistoryRetentionNever = never.GetBoolean();
        if (data.TryGetProperty("watcher_enabled", out var watcher))
            settings.WatcherEnabled = watcher.GetBoolean();
        if (data.TryGetProperty("resource_snapshot_enabled", out var snapshots))
            settings.ResourceSnapshotEnabled = snapshots.GetBoolean();
        if (data.TryGetProperty("resource_snapshot_frequency", out var frequency))
            settings.ResourceSnapshotFrequency = frequency.GetString() ?? "Disabled";
        if (data.TryGetProperty("sustained_cpu_threshold_percent", out var cpu) && cpu.TryGetInt32(out var cpuValue))
            settings.SustainedCpuThresholdPercent = Math.Clamp(cpuValue, 50, 100);
        if (data.TryGetProperty("sustained_memory_threshold_percent", out var memory) && memory.TryGetInt32(out var memoryValue))
            settings.SustainedMemoryThresholdPercent = Math.Clamp(memoryValue, 50, 100);
        if (data.TryGetProperty("sustained_usage_minutes", out var sustained) && sustained.TryGetInt32(out var sustainedValue))
            settings.SustainedUsageMinutes = Math.Clamp(sustainedValue, 2, 30);
        if (data.TryGetProperty("generic_webhook_enabled", out var genericEnabled)) settings.GenericWebhookEnabled = genericEnabled.GetBoolean();
        if (data.TryGetProperty("generic_webhook_url", out var genericUrl)) settings.GenericWebhookUrl = SafeUrl(genericUrl.GetString());
        if (data.TryGetProperty("slack_webhook_enabled", out var slackEnabled)) settings.SlackWebhookEnabled = slackEnabled.GetBoolean();
        if (data.TryGetProperty("slack_webhook_url", out var slackUrl)) settings.SlackWebhookUrl = SafeUrl(slackUrl.GetString());
        if (data.TryGetProperty("email_alerts_enabled", out var emailEnabled)) settings.EmailAlertsEnabled = emailEnabled.GetBoolean();
        if (data.TryGetProperty("smtp_host", out var smtpHost)) settings.SmtpHost = Limit(smtpHost.GetString(), 253);
        if (data.TryGetProperty("smtp_port", out var smtpPort) && smtpPort.TryGetInt32(out var port)) settings.SmtpPort = Math.Clamp(port, 1, 65535);
        if (data.TryGetProperty("smtp_use_tls", out var smtpTls)) settings.SmtpUseTls = smtpTls.GetBoolean();
        if (data.TryGetProperty("smtp_username", out var smtpUser)) settings.SmtpUsername = Limit(smtpUser.GetString(), 320);
        if (data.TryGetProperty("smtp_password", out var smtpPassword) && !string.IsNullOrEmpty(smtpPassword.GetString()))
        {
            settings.SmtpPassword = Limit(smtpPassword.GetString(), 512);
            settings.SmtpPasswordProtected = CredentialVaultService.ProtectText(settings.SmtpPassword);
        }
        if (data.TryGetProperty("alert_email_from", out var emailFrom)) settings.AlertEmailFrom = Limit(emailFrom.GetString(), 320);
        if (data.TryGetProperty("alert_email_to", out var emailTo)) settings.AlertEmailTo = Limit(emailTo.GetString(), 1000);
        if (data.TryGetProperty("password_rotation_enabled", out var rotationEnabled)) settings.PasswordRotationEnabled = rotationEnabled.GetBoolean();
        if (data.TryGetProperty("password_rotation_username", out var rotationUser)) settings.PasswordRotationUsername = Limit(rotationUser.GetString(), 64);
        if (data.TryGetProperty("password_rotation_days", out var rotationDays) && rotationDays.TryGetInt32(out var days)) settings.PasswordRotationDays = Math.Clamp(days, 1, 365);
    }

    private static string SafeUrl(string? raw) => Uri.TryCreate(raw?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? uri.ToString() : "";
    private static string Limit(string? value, int length) { var clean = (value ?? "").Trim(); return clean[..Math.Min(length, clean.Length)]; }
}
