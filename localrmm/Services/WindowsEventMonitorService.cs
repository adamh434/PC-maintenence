using System.Diagnostics.Eventing.Reader;
using System.Threading.Channels;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class WindowsEventMonitorService : BackgroundService
{
    private sealed record Subscription(string Channel, string Query, string Category, string Label, string DefaultStatus);
    private sealed record MonitoredEvent(
        string Category,
        string Label,
        string Status,
        string Channel,
        string Provider,
        int EventId,
        long? RecordId,
        DateTime? Created,
        string Level,
        string Message);

    private static readonly Subscription[] Subscriptions =
    [
        new("System", "*[System[(EventID=41 or EventID=6008 or EventID=7 or EventID=51 or EventID=55 or EventID=129 or EventID=153)]]", "system_health", "System reliability event", "error"),
        new("System", "*[System[(EventID=7031 or EventID=7034)]]", "service_failure", "Windows service failure", "error"),
        new("Application", "*[System[(EventID=1000 or EventID=1001)]]", "application_crash", "Application crash", "warn"),
        new("Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010)]]", "defender_event", "Microsoft Defender event", "error"),
        new("Microsoft-Windows-WindowsUpdateClient/Operational", "*[System[(EventID=19 or EventID=20 or EventID=25 or EventID=31 or EventID=34)]]", "windows_update_event", "Windows Update event", "warn"),
        new("Microsoft-Windows-TaskScheduler/Operational", "*[System[(EventID=106 or EventID=140 or EventID=141)]]", "scheduled_task_change", "Scheduled task changed", "warn"),
        new("Security", "*[System[(EventID=4719 or EventID=4720 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=4738)]]", "account_security_change", "Account or security policy changed", "warn"),
        new("Security", "*[System[(EventID=4625)]]", "failed_login", "Repeated failed logins", "error")
    ];

    private readonly DatabaseService _database;
    private readonly ILogger<WindowsEventMonitorService> _logger;
    private readonly AlertService _alerts;
    private readonly Dictionary<string, Queue<DateTimeOffset>> _serviceFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DateTimeOffset> _failedLogins = new();
    private readonly Channel<MonitoredEvent> _events = Channel.CreateBounded<MonitoredEvent>(new BoundedChannelOptions(512)
    {
        SingleReader = true,
        SingleWriter = false,
        FullMode = BoundedChannelFullMode.DropOldest
    });
    private readonly List<EventLogWatcher> _watchers = [];

    public WindowsEventMonitorService(DatabaseService database, AlertService alerts, ILogger<WindowsEventMonitorService> logger)
    {
        _database = database;
        _alerts = alerts;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows()) return;

        foreach (var subscription in Subscriptions)
        {
            try
            {
                var query = new EventLogQuery(subscription.Channel, PathType.LogName, subscription.Query)
                {
                    ReverseDirection = false,
                    TolerateQueryErrors = true
                };
                var watcher = new EventLogWatcher(query);
                watcher.EventRecordWritten += (_, args) => Capture(subscription, args);
                watcher.Enabled = true;
                _watchers.Add(watcher);
            }
            catch (Exception exception)
            {
                _logger.LogWarning(exception, "Could not subscribe to Windows event channel {Channel}", subscription.Channel);
            }
        }

        try
        {
            await foreach (var item in _events.Reader.ReadAllAsync(stoppingToken))
            {
                var timestamp = item.Created?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") ?? DatabaseService.UtcNow();
                var output = $"Channel: {item.Channel}{Environment.NewLine}Provider: {item.Provider}{Environment.NewLine}Event ID: {item.EventId}{Environment.NewLine}Record ID: {item.RecordId}{Environment.NewLine}Level: {item.Level}{Environment.NewLine}Created: {timestamp}{Environment.NewLine}{Environment.NewLine}{item.Message}";
                await _database.LogActionAsync(
                    "event_" + item.Category,
                    item.Label,
                    output,
                    new Dictionary<string, object?>
                    {
                        ["status"] = item.Status,
                        ["detail"] = $"{item.Provider} event {item.EventId}",
                        ["items"] = new[] { new { text = $"{item.Channel} · {item.Provider} · Event {item.EventId}", status = item.Status } }
                    });
                await RaiseAlertAsync(item, timestamp, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        finally
        {
            foreach (var watcher in _watchers)
            {
                try { watcher.Enabled = false; } catch { }
                watcher.Dispose();
            }
            _watchers.Clear();
        }
    }

    private async Task RaiseAlertAsync(MonitoredEvent item, string timestamp, CancellationToken token)
    {
        var now = DateTimeOffset.UtcNow;
        if (item.Category == "defender_event" && item.EventId == 1116)
        {
            await _alerts.RaiseAsync("local", Environment.MachineName,
                new EndpointAlert($"defender:{item.RecordId ?? now.ToUnixTimeSeconds()}", "defender", "critical", "Microsoft Defender detected a threat", item.Message, timestamp, timestamp), true, token);
            return;
        }
        if (item.Category == "service_failure")
        {
            var service = Regex.Match(item.Message, @"(?i)(?:the\s+)?(.+?)\s+service").Groups[1].Value.Trim();
            if (service.Length == 0) service = item.Provider;
            var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(service.ToUpperInvariant())))[..16];
            var queue = _serviceFailures.GetValueOrDefault(key) ?? (_serviceFailures[key] = new Queue<DateTimeOffset>());
            queue.Enqueue(now); Trim(queue, now - TimeSpan.FromMinutes(10));
            if (queue.Count >= 3)
                await _alerts.RaiseAsync("local", Environment.MachineName,
                    new EndpointAlert("service-crash-loop:" + key, "service", "high", $"Service crash loop: {service}", $"{service} failed {queue.Count} times in the last 10 minutes. Latest event: {item.Message}", timestamp, timestamp), true, token);
            return;
        }
        if (item.Category == "failed_login")
        {
            _failedLogins.Enqueue(now); Trim(_failedLogins, now - TimeSpan.FromMinutes(10));
            if (_failedLogins.Count >= 5)
                await _alerts.RaiseAsync("local", Environment.MachineName,
                    new EndpointAlert("security:repeated-failed-logins", "authentication", "high", "Repeated failed logins", $"{_failedLogins.Count} failed Windows logons occurred in the last 10 minutes. Latest event:{Environment.NewLine}{item.Message}", timestamp, timestamp), true, token);
        }
    }

    private static void Trim(Queue<DateTimeOffset> queue, DateTimeOffset cutoff)
    {
        while (queue.TryPeek(out var value) && value < cutoff) queue.Dequeue();
    }

    private void Capture(Subscription subscription, EventRecordWrittenEventArgs args)
    {
        if (args.EventException is not null)
        {
            _logger.LogDebug(args.EventException, "Windows event subscription reported an error for {Channel}", subscription.Channel);
            return;
        }
        using var record = args.EventRecord;
        if (record is null) return;
        string message;
        try { message = record.FormatDescription() ?? "No formatted description was provided."; }
        catch { message = "The event description could not be formatted on this computer."; }
        if (message.Length > 8_000) message = message[..8_000];

        var status = EventStatus(subscription, record.Id, record.Level);
        _events.Writer.TryWrite(new MonitoredEvent(
            subscription.Category,
            subscription.Label,
            status,
            record.LogName ?? subscription.Channel,
            record.ProviderName ?? "Unknown provider",
            record.Id,
            record.RecordId,
            record.TimeCreated,
            record.LevelDisplayName ?? record.Level?.ToString() ?? "Unknown",
            message));
    }

    private static string EventStatus(Subscription subscription, int eventId, byte? level)
    {
        if (level is 1 or 2) return "error";
        if (level == 3) return "warn";
        return (subscription.Category, eventId) switch
        {
            ("windows_update_event", 19) => "ok",
            ("windows_update_event", 20 or 25 or 31 or 34) => "error",
            ("defender_event", 1117) => "ok",
            ("defender_event", 1116) => "warn",
            ("system_health", 129 or 153) => "warn",
            _ => subscription.DefaultStatus
        };
    }
}
