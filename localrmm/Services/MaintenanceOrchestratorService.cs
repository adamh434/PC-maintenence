using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class MaintenanceOrchestratorService : BackgroundService
{
    private sealed class MaintenanceState
    {
        public string Phase { get; set; } = "idle";
        public string Detail { get; set; } = "Maintenance automation is idle.";
        public string? WindowKey { get; set; }
        public string? LastCompletedWindow { get; set; }
        public bool UpdatesAttempted { get; set; }
        public int UpdatesInstalled { get; set; }
        public bool RebootRequired { get; set; }
        public int PostponementsUsed { get; set; }
        public DateTimeOffset? NextActionAt { get; set; }
        public DateTimeOffset? PostponedUntil { get; set; }
        public DateTimeOffset? RestartRequestedAt { get; set; }
        public DateTimeOffset? BootTimeBeforeRestart { get; set; }
        public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    }

    private sealed record Presence(bool PresentationOrFullScreen, bool UserBusy, string State, DateTimeOffset ObservedAt);
    private sealed record UpdateResult(int Installed, bool RebootRequired, string Detail);

    private readonly AgentRuntime _runtime;
    private readonly SettingsService _settings;
    private readonly DatabaseService _database;
    private readonly CheckService _checks;
    private readonly ProcessRunner _runner;
    private readonly NotificationService _notifications;
    private readonly string _statePath;
    private readonly SemaphoreSlim _stateGate = new(1, 1);
    private readonly SemaphoreSlim _evaluationGate = new(1, 1);
    private readonly ConcurrentDictionary<int, Presence> _presence = new();
    private MaintenanceState _state = new();

    public MaintenanceOrchestratorService(
        AgentRuntime runtime,
        SettingsService settings,
        DatabaseService database,
        CheckService checks,
        ProcessRunner runner,
        NotificationService notifications,
        AppPaths paths)
    {
        _runtime = runtime; _settings = settings; _database = database; _checks = checks;
        _runner = runner; _notifications = notifications;
        _statePath = Path.Combine(paths.Root, "maintenance-state.json");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_runtime.IsPrivilegedAgent || !OperatingSystem.IsWindows()) return;
        await LoadStateAsync(stoppingToken);
        await ResumeAfterRebootAsync(stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        do
        {
            try { await EvaluateAsync(stoppingToken); }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                await SetStateAsync(state =>
                {
                    state.Phase = "error";
                    state.Detail = exception.Message;
                }, stoppingToken);
                await _database.LogActionAsync("maintenance_error", "Maintenance orchestration", exception.ToString(),
                    new Dictionary<string, object?> { ["status"] = "error", ["detail"] = exception.Message });
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public void RecordPresence(int sessionId, bool presentationOrFullScreen, bool userBusy, string state, DateTimeOffset observedAt) =>
        _presence[sessionId] = new Presence(presentationOrFullScreen, userBusy, state, observedAt);

    public async Task<object> GetStatusAsync(CancellationToken token = default)
    {
        var settings = await _settings.LoadAsync(token);
        await _stateGate.WaitAsync(token);
        try
        {
            var onAc = IsOnAcPower();
            var fullScreen = HasFreshFullScreenPresence();
            var presenceUnknown = HasUnknownInteractivePresence();
            var rdp = HasActiveRdpSession();
            return new
            {
                service_active = _runtime.IsPrivilegedAgent,
                policy = PolicyView(settings),
                state = new
                {
                    phase = _state.Phase,
                    detail = _state.Detail,
                    window_key = _state.WindowKey,
                    last_completed_window = _state.LastCompletedWindow,
                    updates_installed = _state.UpdatesInstalled,
                    reboot_required = _state.RebootRequired,
                    postponements_used = _state.PostponementsUsed,
                    postponements_remaining = Math.Max(0, settings.MaintenanceMaxPostponements - _state.PostponementsUsed),
                    next_action_at = _state.NextActionAt,
                    postponed_until = _state.PostponedUntil,
                    updated_at = _state.UpdatedAt
                },
                conditions = new
                {
                    on_ac_power = onAc,
                    presentation_or_fullscreen = fullScreen,
                    interactive_presence_available = !presenceUnknown,
                    active_rdp_session = rdp
                }
            };
        }
        finally { _stateGate.Release(); }
    }

    public async Task<(bool Ok, string Message, object Status)> UpdatePolicyAsync(JsonElement body, CancellationToken token = default)
    {
        var settings = await _settings.LoadAsync(token);
        if (body.TryGetProperty("enabled", out var enabled)) settings.MaintenanceEnabled = enabled.GetBoolean();
        if (body.TryGetProperty("window_start", out var start)) settings.MaintenanceWindowStart = start.GetString() ?? "";
        if (body.TryGetProperty("window_end", out var end)) settings.MaintenanceWindowEnd = end.GetString() ?? "";
        if (!TimeOnly.TryParseExact(settings.MaintenanceWindowStart, "HH:mm", out var startTime) ||
            !TimeOnly.TryParseExact(settings.MaintenanceWindowEnd, "HH:mm", out var endTime) || startTime == endTime)
            return (false, "Maintenance start and end must be different valid 24-hour times.", await GetStatusAsync(token));

        if (body.TryGetProperty("days", out var days) && days.ValueKind == JsonValueKind.Array)
        {
            var allowed = Enum.GetNames<DayOfWeek>();
            var selected = days.EnumerateArray().Select(x => x.GetString()).Where(x => x is not null && allowed.Contains(x)).Cast<string>().Distinct().ToArray();
            if (selected.Length == 0) return (false, "Select at least one maintenance day.", await GetStatusAsync(token));
            settings.MaintenanceDays = selected;
        }
        if (body.TryGetProperty("install_updates", out var install)) settings.MaintenanceInstallUpdates = install.GetBoolean();
        if (body.TryGetProperty("allow_reboot", out var reboot)) settings.MaintenanceAllowReboot = reboot.GetBoolean();
        if (body.TryGetProperty("defer_full_screen", out var fullScreen)) settings.MaintenanceDeferFullScreen = fullScreen.GetBoolean();
        if (body.TryGetProperty("defer_rdp", out var rdp)) settings.MaintenanceDeferRdp = rdp.GetBoolean();
        if (body.TryGetProperty("require_ac_power", out var ac)) settings.MaintenanceRequireAcPower = ac.GetBoolean();
        if (body.TryGetProperty("warning_minutes", out var warning) && warning.TryGetInt32(out var warningValue)) settings.MaintenanceWarningMinutes = Math.Clamp(warningValue, 1, 120);
        if (body.TryGetProperty("postpone_minutes", out var postpone) && postpone.TryGetInt32(out var postponeValue)) settings.MaintenancePostponeMinutes = Math.Clamp(postponeValue, 5, 480);
        if (body.TryGetProperty("max_postponements", out var max) && max.TryGetInt32(out var maxValue)) settings.MaintenanceMaxPostponements = Math.Clamp(maxValue, 0, 10);
        if (body.TryGetProperty("minimum_uptime_hours", out var uptime) && uptime.TryGetInt32(out var uptimeValue)) settings.MaintenanceMinimumUptimeHours = Math.Clamp(uptimeValue, 1, 720);
        await _settings.SaveAsync(settings, token);
        if (!settings.MaintenanceEnabled) await MarkDisabledAsync(token);
        else if (!settings.MaintenanceAllowReboot && await AbortScheduledRestartAsync(token))
        {
            await SetStateAsync(state =>
            {
                state.Phase = "completed";
                state.Detail = "The scheduled restart was cancelled because automatic restart is disabled.";
            }, token);
        }
        await _database.LogActionAsync("maintenance_policy", "Maintenance policy updated", JsonSerializer.Serialize(PolicyView(settings), JsonDefaults.Pretty),
            new Dictionary<string, object?> { ["status"] = "ok", ["detail"] = settings.MaintenanceEnabled ? "Maintenance automation enabled" : "Maintenance automation disabled" });
        return (true, "Maintenance policy saved.", await GetStatusAsync(token));
    }

    public async Task<(bool Ok, string Message, object Status)> PostponeAsync(CancellationToken token = default)
    {
        var settings = await _settings.LoadAsync(token);
        await _stateGate.WaitAsync(token);
        try
        {
            if (_state.Phase is not ("restart_warning" or "postponed" or "restart_scheduled"))
                return (false, "There is no pending maintenance restart to postpone.", await StatusWithoutLockAsync(settings, token));
            if (_state.PostponementsUsed >= settings.MaintenanceMaxPostponements)
                return (false, "The maximum number of postponements has been used.", await StatusWithoutLockAsync(settings, token));

            if (_state.Phase == "restart_scheduled")
            {
                var cancellation = await _runner.RunAsync("shutdown.exe", ["/a"], 15, token);
                if (cancellation.ExitCode != 0)
                    return (false, "Windows did not confirm cancellation of the scheduled restart.", await StatusWithoutLockAsync(settings, token));
                _state.RestartRequestedAt = null;
                _state.BootTimeBeforeRestart = null;
            }
            _state.PostponementsUsed++;
            _state.PostponedUntil = DateTimeOffset.Now.AddMinutes(settings.MaintenancePostponeMinutes);
            _state.NextActionAt = _state.PostponedUntil;
            _state.Phase = "postponed";
            _state.Detail = $"Restart postponed until {_state.PostponedUntil:yyyy-MM-dd HH:mm zzz}.";
            _state.UpdatedAt = DateTimeOffset.UtcNow;
            await SaveStateUnlockedAsync(token);
        }
        finally { _stateGate.Release(); }
        await _notifications.ShowInteractiveAsync("localRMM", $"Restart postponed for {settings.MaintenancePostponeMinutes} minutes.", token);
        await _database.LogActionAsync("maintenance_postponed", "Maintenance restart postponed", _state.Detail,
            new Dictionary<string, object?> { ["status"] = "warn", ["detail"] = _state.Detail });
        return (true, _state.Detail, await GetStatusAsync(token));
    }

    private async Task EvaluateAsync(CancellationToken token)
    {
        if (!await _evaluationGate.WaitAsync(0, token)) return;
        try
        {
            var settings = await _settings.LoadAsync(token);
            if (!settings.MaintenanceEnabled)
            {
                await MarkDisabledAsync(token);
                return;
            }

            var now = DateTimeOffset.Now;
            if (!TryGetCurrentWindow(settings, now, out var windowKey))
            {
                await SetStateAsync(state =>
                {
                    if (state.Phase != "restart_scheduled") state.Phase = "waiting_window";
                    state.Detail = "Waiting for the next configured maintenance window.";
                }, token);
                return;
            }

            await _stateGate.WaitAsync(token);
            try
            {
                if (_state.LastCompletedWindow == windowKey) return;
                if (_state.WindowKey != windowKey)
                {
                    var carryPendingReboot = _state.RebootRequired;
                    _state.WindowKey = windowKey;
                    _state.UpdatesAttempted = carryPendingReboot;
                    _state.UpdatesInstalled = 0;
                    _state.PostponementsUsed = 0;
                    _state.PostponedUntil = null;
                    _state.NextActionAt = null;
                }
            }
            finally { _stateGate.Release(); }

            var deferral = GetDeferralReason(settings);
            if (deferral is not null)
            {
                await SetStateAsync(state => { state.Phase = "deferred"; state.Detail = deferral; }, token);
                return;
            }

            bool updatesAttempted;
            await _stateGate.WaitAsync(token);
            try { updatesAttempted = _state.UpdatesAttempted; }
            finally { _stateGate.Release(); }
            if (!updatesAttempted)
            {
                await SetStateAsync(state => { state.Phase = "installing_updates"; state.Detail = settings.MaintenanceInstallUpdates ? "Installing approved Windows updates." : "Checking restart requirements."; }, token);
                var update = settings.MaintenanceInstallUpdates ? await InstallWindowsUpdatesAsync(token) : new UpdateResult(0, false, "Update installation is disabled by policy.");
                var rebootRequired = update.RebootRequired || IsPendingReboot();
                await SetStateAsync(state =>
                {
                    state.UpdatesAttempted = true;
                    state.UpdatesInstalled = update.Installed;
                    state.RebootRequired = rebootRequired;
                    state.Detail = update.Detail;
                }, token);
                await _database.LogActionAsync("maintenance_updates", "Maintenance update installation", update.Detail,
                    new Dictionary<string, object?> { ["status"] = "ok", ["detail"] = update.Detail });
            }

            bool rebootNeeded;
            DateTimeOffset? nextAction;
            DateTimeOffset? postponedUntil;
            await _stateGate.WaitAsync(token);
            try { rebootNeeded = _state.RebootRequired || IsPendingReboot(); nextAction = _state.NextActionAt; postponedUntil = _state.PostponedUntil; }
            finally { _stateGate.Release(); }

            if (!rebootNeeded || !settings.MaintenanceAllowReboot)
            {
                await CompleteWindowAsync(windowKey, rebootNeeded ? "Updates completed; automatic restart is disabled." : "Maintenance completed; no restart is required.", token);
                return;
            }

            var uptimeHours = TimeSpan.FromMilliseconds(Environment.TickCount64).TotalHours;
            if (uptimeHours < settings.MaintenanceMinimumUptimeHours)
            {
                await SetStateAsync(state => { state.Phase = "deferred"; state.Detail = $"Restart deferred until uptime reaches {settings.MaintenanceMinimumUptimeHours} hours."; }, token);
                return;
            }

            if (postponedUntil is not null && postponedUntil > now)
            {
                await SetStateAsync(state => { state.Phase = "postponed"; state.Detail = $"Restart postponed until {postponedUntil:yyyy-MM-dd HH:mm zzz}."; }, token);
                return;
            }

            if (postponedUntil is not null)
            {
                await SetStateAsync(state =>
                {
                    state.PostponedUntil = null;
                    state.NextActionAt = null;
                }, token);
                nextAction = null;
            }

            if (nextAction is null)
            {
                var due = now.AddMinutes(settings.MaintenanceWarningMinutes);
                await SetStateAsync(state =>
                {
                    state.Phase = "restart_warning";
                    state.NextActionAt = due;
                    state.PostponedUntil = null;
                    state.Detail = $"Restart planned for {due:yyyy-MM-dd HH:mm zzz}.";
                }, token);
                await _notifications.ShowInteractiveAsync("localRMM restart warning", $"Windows will restart in {settings.MaintenanceWarningMinutes} minutes. Save your work or postpone from the dashboard.", token);
                return;
            }
            if (nextAction > now) return;

            deferral = GetDeferralReason(settings);
            if (deferral is not null)
            {
                await SetStateAsync(state =>
                {
                    state.Phase = "deferred";
                    state.Detail = deferral;
                    state.NextActionAt = now.AddMinutes(5);
                }, token);
                return;
            }

            var bootTime = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
            var result = await _runner.RunAsync("shutdown.exe", ["/r", "/t", "60", "/d", "p:2:17", "/c", "localRMM scheduled restart. Save your work."], 15, token);
            if (result.ExitCode != 0) throw new InvalidOperationException("Windows rejected the scheduled restart: " + result.Output);
            await SetStateAsync(state =>
            {
                state.Phase = "restart_scheduled";
                state.Detail = "Windows restart scheduled in 60 seconds.";
                state.RestartRequestedAt = DateTimeOffset.UtcNow;
                state.BootTimeBeforeRestart = bootTime;
            }, token);
            await _database.LogActionAsync("maintenance_restart", "Maintenance restart scheduled", "Windows restart scheduled in 60 seconds.",
                new Dictionary<string, object?> { ["status"] = "warn", ["detail"] = "Restart scheduled" });
        }
        finally { _evaluationGate.Release(); }
    }

    private async Task ResumeAfterRebootAsync(CancellationToken token)
    {
        DateTimeOffset? requested;
        DateTimeOffset? priorBoot;
        await _stateGate.WaitAsync(token);
        try { requested = _state.RestartRequestedAt; priorBoot = _state.BootTimeBeforeRestart; }
        finally { _stateGate.Release(); }
        if (requested is null || priorBoot is null) return;
        var currentBoot = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        if (currentBoot <= requested.Value || currentBoot <= priorBoot.Value.AddMinutes(1)) return;

        var reports = new List<string>();
        foreach (var key in new[] { "pending_reboot_check", "os_updates_detailed", "uptime" })
        {
            var result = await _checks.RunAsync(key, token);
            reports.Add($"=== {key} ==={Environment.NewLine}{result.Output}");
        }
        var output = string.Join(Environment.NewLine + Environment.NewLine, reports);
        await _database.LogActionAsync("maintenance_resumed", "Maintenance resumed after reboot", output,
            new Dictionary<string, object?> { ["status"] = "ok", ["detail"] = "Post-reboot verification completed" });
        await _stateGate.WaitAsync(token);
        try
        {
            _state.Phase = "completed";
            _state.Detail = "Maintenance resumed and verified after reboot.";
            _state.LastCompletedWindow = _state.WindowKey;
            _state.RebootRequired = false;
            _state.NextActionAt = null;
            _state.PostponedUntil = null;
            _state.RestartRequestedAt = null;
            _state.BootTimeBeforeRestart = null;
            _state.UpdatedAt = DateTimeOffset.UtcNow;
            await SaveStateUnlockedAsync(token);
        }
        finally { _stateGate.Release(); }
    }

    private async Task CompleteWindowAsync(string windowKey, string detail, CancellationToken token)
    {
        await SetStateAsync(state =>
        {
            state.Phase = "completed";
            state.Detail = detail;
            state.LastCompletedWindow = windowKey;
            state.NextActionAt = null;
            state.PostponedUntil = null;
        }, token);
        await _database.LogActionAsync("maintenance_completed", "Maintenance window completed", detail,
            new Dictionary<string, object?> { ["status"] = "ok", ["detail"] = detail });
    }

    private string? GetDeferralReason(AppSettings settings)
    {
        if (settings.MaintenanceRequireAcPower && !IsOnAcPower()) return "Maintenance deferred because the computer is running on battery power.";
        if (settings.MaintenanceDeferFullScreen && HasFreshFullScreenPresence()) return "Maintenance deferred while a presentation or full-screen application is active.";
        if (settings.MaintenanceDeferFullScreen && HasUnknownInteractivePresence()) return "Maintenance deferred because an active user's presentation/full-screen state is unavailable.";
        if (settings.MaintenanceDeferRdp && HasActiveRdpSession()) return "Maintenance deferred while an RDP session is active.";
        return null;
    }

    private bool HasFreshFullScreenPresence()
    {
        var cutoff = DateTimeOffset.UtcNow.AddSeconds(-90);
        foreach (var item in _presence.ToArray())
        {
            if (item.Value.ObservedAt < cutoff) { _presence.TryRemove(item.Key, out _); continue; }
            if (item.Value.PresentationOrFullScreen) return true;
        }
        return false;
    }

    private bool HasUnknownInteractivePresence()
    {
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out var count)) return true;
        try
        {
            var cutoff = DateTimeOffset.UtcNow.AddSeconds(-90);
            var size = Marshal.SizeOf<WtsSessionInfo>();
            for (var i = 0; i < count; i++)
            {
                var session = Marshal.PtrToStructure<WtsSessionInfo>(IntPtr.Add(buffer, i * size));
                if (session.State is not (WtsConnectState.Active or WtsConnectState.Connected)) continue;
                if (!_presence.TryGetValue(session.SessionId, out var presence) || presence.ObservedAt < cutoff) return true;
            }
            return false;
        }
        finally { WTSFreeMemory(buffer); }
    }

    private static bool TryGetCurrentWindow(AppSettings settings, DateTimeOffset now, out string key)
    {
        key = "";
        if (!TimeOnly.TryParseExact(settings.MaintenanceWindowStart, "HH:mm", out var start) ||
            !TimeOnly.TryParseExact(settings.MaintenanceWindowEnd, "HH:mm", out var end) || start == end) return false;
        var current = TimeOnly.FromDateTime(now.DateTime);
        DateOnly windowDate;
        var inside = start < end
            ? current >= start && current < end
            : current >= start || current < end;
        if (!inside) return false;
        windowDate = DateOnly.FromDateTime(now.DateTime);
        if (start > end && current < end) windowDate = windowDate.AddDays(-1);
        if (!(settings.MaintenanceDays ?? []).Contains(windowDate.DayOfWeek.ToString(), StringComparer.OrdinalIgnoreCase)) return false;
        key = $"{windowDate:yyyy-MM-dd}:{settings.MaintenanceWindowStart}-{settings.MaintenanceWindowEnd}";
        return true;
    }

    private static object PolicyView(AppSettings settings) => new
    {
        enabled = settings.MaintenanceEnabled,
        window_start = settings.MaintenanceWindowStart,
        window_end = settings.MaintenanceWindowEnd,
        days = settings.MaintenanceDays ?? [],
        install_updates = settings.MaintenanceInstallUpdates,
        allow_reboot = settings.MaintenanceAllowReboot,
        defer_full_screen = settings.MaintenanceDeferFullScreen,
        defer_rdp = settings.MaintenanceDeferRdp,
        require_ac_power = settings.MaintenanceRequireAcPower,
        warning_minutes = settings.MaintenanceWarningMinutes,
        postpone_minutes = settings.MaintenancePostponeMinutes,
        max_postponements = settings.MaintenanceMaxPostponements,
        minimum_uptime_hours = settings.MaintenanceMinimumUptimeHours
    };

    private async Task<object> StatusWithoutLockAsync(AppSettings settings, CancellationToken token)
    {
        await Task.CompletedTask;
        return new
        {
            service_active = _runtime.IsPrivilegedAgent,
            policy = PolicyView(settings),
            state = new
            {
                phase = _state.Phase, detail = _state.Detail, window_key = _state.WindowKey,
                updates_installed = _state.UpdatesInstalled, reboot_required = _state.RebootRequired,
                postponements_used = _state.PostponementsUsed,
                postponements_remaining = Math.Max(0, settings.MaintenanceMaxPostponements - _state.PostponementsUsed),
                next_action_at = _state.NextActionAt, postponed_until = _state.PostponedUntil, updated_at = _state.UpdatedAt
            }
        };
    }

    private async Task SetStateAsync(Action<MaintenanceState> update, CancellationToken token)
    {
        await _stateGate.WaitAsync(token);
        try
        {
            update(_state);
            _state.UpdatedAt = DateTimeOffset.UtcNow;
            await SaveStateUnlockedAsync(token);
        }
        finally { _stateGate.Release(); }
    }

    private async Task MarkDisabledAsync(CancellationToken token)
    {
        var restartScheduled = await AbortScheduledRestartAsync(token);
        await SetStateAsync(state =>
        {
            state.Phase = "disabled";
            state.Detail = restartScheduled
                ? "Maintenance automation is disabled; the scheduled restart was cancelled."
                : "Maintenance automation is disabled.";
            state.NextActionAt = null;
            state.PostponedUntil = null;
            state.RestartRequestedAt = null;
            state.BootTimeBeforeRestart = null;
        }, token);
    }

    private async Task<bool> AbortScheduledRestartAsync(CancellationToken token)
    {
        await _stateGate.WaitAsync(token);
        try
        {
            if (_state.Phase != "restart_scheduled") return false;
        }
        finally { _stateGate.Release(); }

        var result = await _runner.RunAsync("shutdown.exe", ["/a"], 15, token);
        if (result.ExitCode != 0)
            throw new InvalidOperationException("Windows did not confirm cancellation of the scheduled restart: " + result.Output);
        await SetStateAsync(state =>
        {
            state.NextActionAt = null;
            state.PostponedUntil = null;
            state.RestartRequestedAt = null;
            state.BootTimeBeforeRestart = null;
        }, token);
        return true;
    }

    private async Task LoadStateAsync(CancellationToken token)
    {
        try
        {
            if (!File.Exists(_statePath)) return;
            await using var stream = File.OpenRead(_statePath);
            _state = await JsonSerializer.DeserializeAsync<MaintenanceState>(stream, JsonDefaults.Options, token) ?? new();
        }
        catch { _state = new(); }
    }

    private async Task SaveStateUnlockedAsync(CancellationToken token)
    {
        var temporary = _statePath + ".tmp";
        await using (var stream = File.Create(temporary))
            await JsonSerializer.SerializeAsync(stream, _state, JsonDefaults.Pretty, token);
        File.Move(temporary, _statePath, true);
    }

    private static bool IsPendingReboot()
    {
        using var cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        using var update = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        using var manager = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
        var pendingFiles = manager?.GetValue("PendingFileRenameOperations") as string[] ?? [];
        var meaningfulFileOperation = pendingFiles.Any(value =>
            !string.IsNullOrWhiteSpace(value) &&
            !value.Contains("gamingservicesproxy_11.dll.0", StringComparison.OrdinalIgnoreCase));
        return cbs is not null || update is not null || meaningfulFileOperation;
    }

    private static async Task<UpdateResult> InstallWindowsUpdatesAsync(CancellationToken token)
    {
        return await Task.Run(() =>
        {
            object? sessionObject = null; object? searcherObject = null; object? searchObject = null;
            object? selectedObject = null; object? downloadedObject = null; object? downloaderObject = null;
            object? downloadResultObject = null; object? installerObject = null; object? installResultObject = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session") ?? throw new InvalidOperationException("Windows Update Agent is unavailable.");
                var collectionType = Type.GetTypeFromProgID("Microsoft.Update.UpdateColl") ?? throw new InvalidOperationException("Windows Update collection is unavailable.");
                sessionObject = Activator.CreateInstance(sessionType); dynamic session = sessionObject!;
                searcherObject = session.CreateUpdateSearcher(); dynamic searcher = searcherObject!;
                searchObject = searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'"); dynamic search = searchObject!;
                selectedObject = Activator.CreateInstance(collectionType); dynamic selected = selectedObject!;
                for (var i = 0; i < (int)search.Updates.Count; i++)
                {
                    token.ThrowIfCancellationRequested();
                    dynamic update = search.Updates.Item(i);
                    if (!(bool)update.EulaAccepted) update.AcceptEula();
                    selected.Add(update);
                }
                if ((int)selected.Count == 0) return new UpdateResult(0, false, "No pending Windows updates were found.");
                downloaderObject = session.CreateUpdateDownloader(); dynamic downloader = downloaderObject!; downloader.Updates = selected;
                downloadResultObject = downloader.Download();
                downloadedObject = Activator.CreateInstance(collectionType); dynamic downloaded = downloadedObject!;
                for (var i = 0; i < (int)selected.Count; i++)
                {
                    token.ThrowIfCancellationRequested();
                    dynamic update = selected.Item(i);
                    if ((bool)update.IsDownloaded) downloaded.Add(update);
                }
                if ((int)downloaded.Count == 0)
                    return new UpdateResult(0, false, $"Windows Update download completed with result code {((dynamic)downloadResultObject!).ResultCode}, but no updates were ready to install.");

                installerObject = session.CreateUpdateInstaller(); dynamic installer = installerObject!; installer.Updates = downloaded;
                installResultObject = installer.Install(); dynamic result = installResultObject!;
                var installed = 0;
                for (var i = 0; i < (int)downloaded.Count; i++)
                {
                    object? itemResultObject = null;
                    try
                    {
                        itemResultObject = result.GetUpdateResult(i); dynamic itemResult = itemResultObject!;
                        var code = (int)itemResult.ResultCode;
                        if (code is 2 or 3) installed++;
                    }
                    finally { ReleaseCom(itemResultObject); }
                }
                return new UpdateResult(installed, (bool)result.RebootRequired, $"Windows Update completed with result code {result.ResultCode}; installed {installed} of {(int)downloaded.Count} downloaded update(s). RebootRequired={(bool)result.RebootRequired}.");
            }
            finally
            {
                ReleaseCom(installResultObject); ReleaseCom(installerObject); ReleaseCom(downloadResultObject); ReleaseCom(downloaderObject);
                ReleaseCom(downloadedObject); ReleaseCom(selectedObject);
                ReleaseCom(searchObject); ReleaseCom(searcherObject); ReleaseCom(sessionObject);
            }
        }, token);
    }

    private static void ReleaseCom(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) try { Marshal.FinalReleaseComObject(value); } catch { }
    }

    private static bool IsOnAcPower() =>
        GetSystemPowerStatus(out var status) && status.ACLineStatus == 1;

    private static bool HasActiveRdpSession()
    {
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out var count)) return true;
        try
        {
            var size = Marshal.SizeOf<WtsSessionInfo>();
            for (var i = 0; i < count; i++)
            {
                var session = Marshal.PtrToStructure<WtsSessionInfo>(IntPtr.Add(buffer, i * size));
                if (session.State is not (WtsConnectState.Active or WtsConnectState.Connected)) continue;
                if (!WTSQuerySessionInformationW(IntPtr.Zero, session.SessionId, WtsInfoClass.ClientProtocolType, out var protocolBuffer, out var bytes)) return true;
                try { if (bytes >= 2 && Marshal.ReadInt16(protocolBuffer) == 2) return true; }
                finally { WTSFreeMemory(protocolBuffer); }
            }
            return false;
        }
        finally { WTSFreeMemory(buffer); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public uint BatteryLifeTime;
        public uint BatteryFullLifeTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WtsSessionInfo
    {
        public int SessionId;
        public IntPtr WinStationName;
        public WtsConnectState State;
    }

    private enum WtsConnectState { Active, Connected, ConnectQuery, Shadow, Disconnected, Idle, Listen, Reset, Down, Init }
    private enum WtsInfoClass { ClientProtocolType = 16 }

    [DllImport("kernel32.dll")]
    private static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int sessionId, WtsInfoClass infoClass, out IntPtr buffer, out int bytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
}
