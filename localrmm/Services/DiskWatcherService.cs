namespace LocalRmm.Services;

public sealed class DiskWatcherService : BackgroundService
{
    private readonly SettingsService _settings;
    private readonly DatabaseService _database;
    private readonly AlertService _alerts;
    private Dictionary<string, string>? _previous;

    public DiskWatcherService(SettingsService settings, DatabaseService database, AlertService alerts)
    {
        _settings = settings; _database = database; _alerts = alerts;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                var settings = await _settings.LoadAsync(stoppingToken);
                if (!settings.WatcherEnabled) { _previous = null; continue; }
                var current = DriveInfo.GetDrives().Where(x => x.DriveType == DriveType.Fixed && x.IsReady).ToDictionary(
                    x => x.Name,
                    x => 100.0 * x.AvailableFreeSpace / x.TotalSize < settings.DiskThresholdPercent ? "warn" : "ok");
                if (_previous is not null)
                {
                    foreach (var (drive, status) in current)
                        if (_previous.GetValueOrDefault(drive) is { } prior && prior != status)
                        {
                            await _database.LogActionAsync("disk_watch", "Disk Space Watcher", $"Drive {drive} changed from {prior} to {status}.",
                                new Dictionary<string, object?> { ["status"] = status, ["detail"] = status == "warn" ? "Disk crossed below the free-space threshold" : "Disk space recovered" });
                        }
                    foreach (var (drive, status) in current)
                    {
                        var key = "disk-low:" + drive.TrimEnd('\\').ToUpperInvariant();
                        if (status == "warn")
                        {
                            var now = DatabaseService.UtcNow();
                            await _alerts.RaiseAsync("local", Environment.MachineName,
                                new(key, "disk", "high", $"Low disk space on {drive}", $"Drive {drive} is below the configured {settings.DiskThresholdPercent}% free-space threshold.", now, now), true, stoppingToken);
                        }
                        else await _alerts.ResolveAsync("local", key);
                    }
                }
                _previous = current;
            }
            catch when (!stoppingToken.IsCancellationRequested) { }
        }
    }
}
