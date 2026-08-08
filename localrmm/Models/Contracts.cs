using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace LocalRmm.Models;

public sealed record EndpointReport(string GeneratedAt, JsonObject State, List<Dictionary<string, object?>> Policies,
    List<Dictionary<string, object?>> Findings, List<Dictionary<string, object?>> Remediations);

public sealed record EndpointAlert(
    string AlertKey, string Category, string Severity, string Title, string Details,
    string FirstSeen, string LastSeen, int OccurrenceCount = 1, string? MetadataJson = null);

public sealed record AgentAlertBatch(string Hostname, EndpointAlert[] Alerts);
public sealed record ResponseActionResult(string Status, string Output, JsonObject? Data = null);

public sealed class AppSettings
{
    public bool NotificationsEnabled { get; set; } = true;
    public int DiskThresholdPercent { get; set; } = 15;
    public string ScheduleFrequency { get; set; } = "Disabled";
    public string ScheduleTime { get; set; } = "09:00";
    public bool HistoryRetentionNever { get; set; } = true;
    public int HistoryRetentionValue { get; set; } = 30;
    public string HistoryRetentionUnit { get; set; } = "days";
    public bool WatcherEnabled { get; set; } = true;
    public bool ResourceSnapshotEnabled { get; set; }
    public string ResourceSnapshotFrequency { get; set; } = "Disabled";
    public bool MaintenanceEnabled { get; set; }
    public string MaintenanceWindowStart { get; set; } = "02:00";
    public string MaintenanceWindowEnd { get; set; } = "05:00";
    public string[] MaintenanceDays { get; set; } = ["Sunday"];
    public bool MaintenanceInstallUpdates { get; set; } = true;
    public bool MaintenanceAllowReboot { get; set; }
    public bool MaintenanceDeferFullScreen { get; set; } = true;
    public bool MaintenanceDeferRdp { get; set; } = true;
    public bool MaintenanceRequireAcPower { get; set; } = true;
    public int MaintenanceWarningMinutes { get; set; } = 15;
    public int MaintenancePostponeMinutes { get; set; } = 60;
    public int MaintenanceMaxPostponements { get; set; } = 3;
    public int MaintenanceMinimumUptimeHours { get; set; } = 24;
    public int SustainedCpuThresholdPercent { get; set; } = 90;
    public int SustainedMemoryThresholdPercent { get; set; } = 90;
    public int SustainedUsageMinutes { get; set; } = 3;
    public bool GenericWebhookEnabled { get; set; }
    public string GenericWebhookUrl { get; set; } = "";
    public bool SlackWebhookEnabled { get; set; }
    public string SlackWebhookUrl { get; set; } = "";
    public bool EmailAlertsEnabled { get; set; }
    public string SmtpHost { get; set; } = "";
    public int SmtpPort { get; set; } = 587;
    public bool SmtpUseTls { get; set; } = true;
    public string SmtpUsername { get; set; } = "";
    [JsonIgnore] public string SmtpPassword { get; set; } = "";
    public string SmtpPasswordProtected { get; set; } = "";
    public string AlertEmailFrom { get; set; } = "";
    public string AlertEmailTo { get; set; } = "";
    public bool PasswordRotationEnabled { get; set; }
    public string PasswordRotationUsername { get; set; } = "LocalRmmAdmin";
    public int PasswordRotationDays { get; set; } = 30;
}

public sealed record ProcessResult(int ExitCode, string Output, bool TimedOut = false);

public sealed class ActionResult
{
    public string Output { get; init; } = "";
    public Dictionary<string, object?> Extra { get; init; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class JobState
{
    public string Status { get; set; } = "running";
    public string Output { get; set; } = "";
    public Dictionary<string, object?> Extra { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed record ActionDefinition(
    string Key,
    string Label,
    string Command,
    bool IsPowerShell = true,
    int TimeoutSeconds = 120,
    string Parser = "lines",
    string? Classifier = null);

public sealed record CatalogItem(
    string Key,
    string Category,
    string Description,
    string? Label = null,
    string? Kind = null,
    string? Risk = null,
    bool? Reboot = null,
    string? Confirm = null);

public static class JsonDefaults
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false
    };

    public static readonly JsonSerializerOptions Pretty = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true
    };

    public static JsonNode? ParseOrNull(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        try { return JsonNode.Parse(value); }
        catch { return null; }
    }
}
