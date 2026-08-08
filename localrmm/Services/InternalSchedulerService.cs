using System.Text.Json;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class InternalSchedulerService : BackgroundService
{
    private sealed class SchedulerState
    {
        public string? LastMainSlot { get; set; }
        public DateTimeOffset? LastResourceSnapshot { get; set; }
    }

    private readonly AgentRuntime _runtime;
    private readonly SettingsService _settings;
    private readonly ScheduledScanService _scans;
    private readonly DatabaseService _database;
    private readonly string _statePath;
    private SchedulerState _state = new();

    public InternalSchedulerService(AgentRuntime runtime, SettingsService settings, ScheduledScanService scans, DatabaseService database, AppPaths paths)
    {
        _runtime = runtime; _settings = settings; _scans = scans; _database = database;
        _statePath = Path.Combine(paths.Root, "internal-scheduler.json");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_runtime.IsPrivilegedAgent) return;
        await LoadAsync(stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        do
        {
            try { await EvaluateAsync(stoppingToken); }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                await _database.LogActionAsync("internal_scheduler_error", "Internal Scheduler", exception.ToString(),
                    new Dictionary<string, object?> { ["status"] = "error", ["detail"] = exception.Message });
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task EvaluateAsync(CancellationToken token)
    {
        var settings = await _settings.LoadAsync(token);
        var now = DateTimeOffset.Now;
        if (ShouldRunMain(settings, now, out var mainSlot) && _state.LastMainSlot != mainSlot)
        {
            _state.LastMainSlot = mainSlot;
            await SaveAsync(token);
            var summary = await _scans.RunFullScanAsync(token);
            await _database.LogActionAsync("internal_schedule_run", "Internal scheduled scan", summary,
                new Dictionary<string, object?> { ["status"] = "ok", ["detail"] = summary });
        }

        var interval = ResourceInterval(settings);
        if (interval is not null && (_state.LastResourceSnapshot is null || now - _state.LastResourceSnapshot >= interval))
        {
            _state.LastResourceSnapshot = now;
            await SaveAsync(token);
            await _scans.RunResourceSnapshotAsync(token);
        }
    }

    private static bool ShouldRunMain(AppSettings settings, DateTimeOffset now, out string slot)
    {
        slot = "";
        if (settings.ScheduleFrequency == "Disabled" || !TimeOnly.TryParse(settings.ScheduleTime, out var scheduled)) return false;
        if (settings.ScheduleFrequency == "Weekly" && now.DayOfWeek != DayOfWeek.Monday) return false;
        if (TimeOnly.FromDateTime(now.DateTime) < scheduled) return false;
        slot = settings.ScheduleFrequency == "Weekly"
            ? $"weekly:{now:yyyy-MM-dd}:{settings.ScheduleTime}"
            : $"daily:{now:yyyy-MM-dd}:{settings.ScheduleTime}";
        return true;
    }

    private static TimeSpan? ResourceInterval(AppSettings settings)
    {
        if (!settings.ResourceSnapshotEnabled) return null;
        return settings.ResourceSnapshotFrequency switch
        {
            "15min" => TimeSpan.FromMinutes(15),
            "30min" => TimeSpan.FromMinutes(30),
            "hourly" => TimeSpan.FromHours(1),
            "6hours" => TimeSpan.FromHours(6),
            "daily" => TimeSpan.FromDays(1),
            _ => null
        };
    }

    private async Task LoadAsync(CancellationToken token)
    {
        try
        {
            if (!File.Exists(_statePath)) return;
            await using var stream = File.OpenRead(_statePath);
            _state = await JsonSerializer.DeserializeAsync<SchedulerState>(stream, JsonDefaults.Options, token) ?? new();
        }
        catch { _state = new(); }
    }

    private async Task SaveAsync(CancellationToken token)
    {
        var temporary = _statePath + ".tmp";
        await using (var stream = File.Create(temporary))
            await JsonSerializer.SerializeAsync(stream, _state, JsonDefaults.Pretty, token);
        File.Move(temporary, _statePath, true);
    }
}
