using System.Text.Json.Nodes;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class PasswordRotationSchedulerService : BackgroundService
{
    private readonly SettingsService _settings;
    private readonly DatabaseService _database;
    private readonly RemoteAgentControllerService _agents;
    private readonly ILogger<PasswordRotationSchedulerService> _logger;

    public PasswordRotationSchedulerService(SettingsService settings, DatabaseService database,
        RemoteAgentControllerService agents, ILogger<PasswordRotationSchedulerService> logger)
    {
        _settings = settings;
        _database = database;
        _agents = agents;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await QueueDueRotationsAsync(stoppingToken); }
            catch (Exception exception) { _logger.LogWarning(exception, "Scheduled local administrator rotation check failed."); }
            await Task.Delay(TimeSpan.FromHours(6), stoppingToken);
        }
    }

    private async Task QueueDueRotationsAsync(CancellationToken token)
    {
        var settings = await _settings.LoadAsync(token);
        if (!settings.PasswordRotationEnabled || string.IsNullOrWhiteSpace(settings.PasswordRotationUsername)) return;
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection, """
            SELECT a.agent_id,a.last_seen,c.rotated_at,
                   EXISTS(SELECT 1 FROM agent_commands q WHERE q.agent_id=a.agent_id AND q.kind='response_action'
                       AND q.action_key='rotate_local_admin_password' AND q.status IN ('pending','delivered','running')) AS pending
            FROM managed_agents a
            LEFT JOIN managed_credentials c ON c.endpoint_id=a.agent_id AND c.username=$username
            WHERE a.revoked_at IS NULL
            """, ("$username", settings.PasswordRotationUsername));
        var dueBefore = DateTimeOffset.UtcNow.AddDays(-settings.PasswordRotationDays);
        foreach (var row in rows)
        {
            if (Convert.ToInt32(row["pending"] ?? 0) != 0) continue;
            if (!DateTimeOffset.TryParse(row["last_seen"]?.ToString(), out var seen) || DateTimeOffset.UtcNow - seen > TimeSpan.FromSeconds(75)) continue;
            if (DateTimeOffset.TryParse(row["rotated_at"]?.ToString(), out var rotated) && rotated > dueBefore) continue;
            await _agents.QueueCommandAsync(row["agent_id"]!.ToString()!, new QueueAgentCommandRequest(
                "response_action", "rotate_local_admin_password", new JsonObject { ["username"] = settings.PasswordRotationUsername }));
        }
    }
}
