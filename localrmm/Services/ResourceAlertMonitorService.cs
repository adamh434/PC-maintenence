using System.Management;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class ResourceAlertMonitorService : BackgroundService
{
    private readonly SettingsService _settings;
    private readonly AlertService _alerts;
    private int _cpuStreak;
    private int _memoryStreak;

    public ResourceAlertMonitorService(SettingsService settings, AlertService alerts)
    {
        _settings = settings;
        _alerts = alerts;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                var settings = await _settings.LoadAsync(stoppingToken);
                var (cpu, memory) = Sample();
                _cpuStreak = cpu >= settings.SustainedCpuThresholdPercent ? _cpuStreak + 1 : 0;
                _memoryStreak = memory >= settings.SustainedMemoryThresholdPercent ? _memoryStreak + 1 : 0;
                var required = settings.SustainedUsageMinutes;
                await UpdateAsync("resource:cpu-sustained", "CPU", cpu, settings.SustainedCpuThresholdPercent, _cpuStreak, required, stoppingToken);
                await UpdateAsync("resource:memory-sustained", "memory", memory, settings.SustainedMemoryThresholdPercent, _memoryStreak, required, stoppingToken);
            }
            catch when (!stoppingToken.IsCancellationRequested) { }
        }
    }

    private async Task UpdateAsync(string key, string resource, double value, int threshold, int streak, int required, CancellationToken token)
    {
        if (streak >= required)
        {
            var now = DatabaseService.UtcNow();
            await _alerts.RaiseAsync("local", Environment.MachineName,
                new EndpointAlert(key, "performance", value >= 98 ? "critical" : "high", $"Sustained high {resource} usage",
                    $"{resource} usage has remained at or above {threshold}% for {streak} minute(s). Latest reading: {value:F1}%.", now, now), true, token);
        }
        else if (streak == 0) await _alerts.ResolveAsync("local", key);
    }

    private static (double Cpu, double Memory) Sample()
    {
        using var cpuSearch = new ManagementObjectSearcher("SELECT LoadPercentage FROM Win32_Processor");
        var cpuValues = cpuSearch.Get().Cast<ManagementObject>().Select(item => Convert.ToDouble(item["LoadPercentage"] ?? 0)).ToArray();
        using var memorySearch = new ManagementObjectSearcher("SELECT FreePhysicalMemory,TotalVisibleMemorySize FROM Win32_OperatingSystem");
        using var memoryRows = memorySearch.Get();
        var os = memoryRows.Cast<ManagementObject>().FirstOrDefault();
        var total = Convert.ToDouble(os?["TotalVisibleMemorySize"] ?? 0);
        var free = Convert.ToDouble(os?["FreePhysicalMemory"] ?? 0);
        return (cpuValues.Length == 0 ? 0 : cpuValues.Average(), total <= 0 ? 0 : 100 * (1 - free / total));
    }
}
