using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class SchedulerService
{
    private readonly ProcessRunner _runner;
    private readonly AgentRuntime _runtime;

    public SchedulerService(ProcessRunner runner, AgentRuntime runtime)
    {
        _runner = runner;
        _runtime = runtime;
    }

    public async Task<string> ConfigureMainAsync(AppSettings settings, CancellationToken token = default)
    {
        await _runner.RunAsync("schtasks.exe", ["/Delete", "/TN", "LocalRmm", "/F"], 30, token);
        if (_runtime.IsPrivilegedAgent)
            return settings.ScheduleFrequency == "Disabled"
                ? "Internal service schedule disabled. Legacy Scheduled Task removed."
                : $"Internal service schedule saved: {settings.ScheduleFrequency} at {settings.ScheduleTime}. Legacy Scheduled Task removed.";
        if (settings.ScheduleFrequency == "Disabled") return "Schedule disabled. No scheduled task created.";
        var taskCommand = ScheduledCommand("--silent");
        var args = new List<string> { "/Create", "/SC", settings.ScheduleFrequency == "Daily" ? "DAILY" : "WEEKLY" };
        if (settings.ScheduleFrequency == "Weekly") args.AddRange(["/D", "MON"]);
        args.AddRange(["/TN", "LocalRmm", "/TR", taskCommand, "/ST", settings.ScheduleTime, "/F"]);
        return (await _runner.RunAsync("schtasks.exe", args, 60, token)).Output;
    }

    public async Task<string> ConfigureResourceSnapshotsAsync(AppSettings settings, CancellationToken token = default)
    {
        const string name = "LocalRmm_ResourceSnapshot";
        await _runner.RunAsync("schtasks.exe", ["/Delete", "/TN", name, "/F"], 30, token);
        if (_runtime.IsPrivilegedAgent)
            return !settings.ResourceSnapshotEnabled || settings.ResourceSnapshotFrequency == "Disabled"
                ? "Internal resource snapshots disabled. Legacy Scheduled Task removed."
                : $"Internal service resource snapshots saved: {settings.ResourceSnapshotFrequency}. Legacy Scheduled Task removed.";
        if (!settings.ResourceSnapshotEnabled || settings.ResourceSnapshotFrequency == "Disabled") return "Automatic snapshots disabled. No scheduled task created.";
        var schedule = settings.ResourceSnapshotFrequency switch
        {
            "15min" => ("MINUTE", "15"), "30min" => ("MINUTE", "30"), "hourly" => ("HOURLY", "1"),
            "6hours" => ("HOURLY", "6"), _ => ("DAILY", "1")
        };
        return (await _runner.RunAsync("schtasks.exe", ["/Create", "/SC", schedule.Item1, "/MO", schedule.Item2, "/TN", name, "/TR", ScheduledCommand("--silent-resource-usage"), "/F"], 60, token)).Output;
    }

    private static string ScheduledCommand(string mode)
    {
        var process = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "LocalRmm.exe");
        if (string.Equals(Path.GetFileNameWithoutExtension(process), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var assembly = System.Reflection.Assembly.GetEntryAssembly()?.Location ?? Path.Combine(AppContext.BaseDirectory, "LocalRmm.dll");
            return $"\"{process}\" \"{assembly}\" {mode}";
        }
        return $"\"{process}\" {mode}";
    }
}
