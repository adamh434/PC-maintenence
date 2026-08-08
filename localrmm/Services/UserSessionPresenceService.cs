using System.Runtime.InteropServices;

namespace LocalRmm.Services;

public sealed class UserSessionPresenceService : BackgroundService
{
    private readonly AgentPipeClient _agent;
    private readonly ILogger<UserSessionPresenceService> _logger;

    public UserSessionPresenceService(AgentPipeClient agent, ILogger<UserSessionPresenceService> logger)
    {
        _agent = agent;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(20));
        do
        {
            try
            {
                var state = QueryState();
                _ = ProcessIdToSessionId((uint)Environment.ProcessId, out var sessionId);
                await _agent.PostJsonAsync("/api/maintenance/presence", new
                {
                    session_id = sessionId,
                    presentation_or_fullscreen = state is UserNotificationState.PresentationMode or UserNotificationState.RunningDirect3dFullScreen,
                    user_busy = state is UserNotificationState.Busy or UserNotificationState.PresentationMode or UserNotificationState.RunningDirect3dFullScreen,
                    state = state.ToString(),
                    observed_at = DateTimeOffset.UtcNow
                }, stoppingToken);
            }
            catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogDebug(exception, "Could not report the interactive-session state to the management agent.");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private static UserNotificationState QueryState() =>
        SHQueryUserNotificationState(out var state) == 0 ? state : UserNotificationState.AcceptsNotifications;

    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out UserNotificationState state);

    [DllImport("kernel32.dll")]
    private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

    private enum UserNotificationState
    {
        NotPresent = 1,
        Busy = 2,
        RunningDirect3dFullScreen = 3,
        PresentationMode = 4,
        AcceptsNotifications = 5,
        QuietTime = 6,
        App = 7
    }
}
