using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class AlertService
{
    private static readonly string[] Severities = ["low", "medium", "high", "critical"];
    private readonly DatabaseService _database;
    private readonly NotificationService _notifications;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public AlertService(DatabaseService database, NotificationService notifications)
    {
        _database = database;
        _notifications = notifications;
    }

    public async Task RaiseAsync(string endpointId, string endpointName, EndpointAlert alert, bool outbound = true, CancellationToken token = default)
    {
        endpointId = Limit(endpointId, 128); endpointName = Limit(endpointName, 200);
        var severity = Severities.Contains(alert.Severity, StringComparer.OrdinalIgnoreCase) ? alert.Severity.ToLowerInvariant() : "medium";
        var now = DatabaseService.UtcNow();
        bool notify; int totalOccurrences;
        await _gate.WaitAsync(token);
        try
        {
            await using var connection = _database.Open();
            var existing = (await DatabaseService.QueryAsync(connection,
                "SELECT status,last_notified_at FROM alerts WHERE endpoint_id=$endpoint AND alert_key=$key",
                ("$endpoint", endpointId), ("$key", Limit(alert.AlertKey, 300)))).FirstOrDefault();
            notify = existing is null || existing["status"]?.ToString() == "resolved" ||
                !DateTimeOffset.TryParse(existing["last_notified_at"]?.ToString(), out var last) || DateTimeOffset.UtcNow - last > TimeSpan.FromMinutes(30);
            await EndpointService.ExecuteAsync(connection, """
                INSERT INTO alerts(endpoint_id,endpoint_name,alert_key,category,severity,title,details,status,occurrence_count,first_seen,last_seen,last_notified_at,metadata_json)
                VALUES($endpoint,$name,$key,$category,$severity,$title,$details,'open',$count,$first,$last,$notified,$metadata)
                ON CONFLICT(endpoint_id,alert_key) DO UPDATE SET endpoint_name=excluded.endpoint_name,category=excluded.category,severity=excluded.severity,
                  title=excluded.title,details=excluded.details,status=CASE WHEN alerts.status='resolved' THEN 'open' ELSE alerts.status END,
                  occurrence_count=alerts.occurrence_count+excluded.occurrence_count,last_seen=excluded.last_seen,resolved_at=NULL,
                  last_notified_at=CASE WHEN $notify=1 THEN excluded.last_notified_at ELSE alerts.last_notified_at END,metadata_json=excluded.metadata_json
                """, ("$endpoint", endpointId), ("$name", endpointName), ("$key", Limit(alert.AlertKey, 300)),
                ("$category", Limit(alert.Category, 80)), ("$severity", severity), ("$title", Limit(alert.Title, 300)),
                ("$details", Limit(alert.Details, 8000)), ("$count", Math.Clamp(alert.OccurrenceCount, 1, 10000)),
                ("$first", alert.FirstSeen), ("$last", alert.LastSeen), ("$notified", now), ("$notify", notify ? 1 : 0),
                ("$metadata", alert.MetadataJson));
            totalOccurrences = Convert.ToInt32(await DatabaseService.ScalarAsync(connection,
                "SELECT occurrence_count FROM alerts WHERE endpoint_id=$endpoint AND alert_key=$key",
                ("$endpoint", endpointId), ("$key", Limit(alert.AlertKey, 300))) ?? alert.OccurrenceCount);
        }
        finally { _gate.Release(); }
        if (notify && outbound)
            await _notifications.SendAlertAsync(alert with { Severity = severity, OccurrenceCount = totalOccurrences }, endpointName, token);
    }

    public async Task IngestAsync(string agentId, AgentAlertBatch batch, CancellationToken token)
    {
        foreach (var alert in batch.Alerts.Take(100))
        {
            await using var connection = _database.Open();
            var prior = await DatabaseService.ScalarAsync(connection, "SELECT occurrence_count FROM alerts WHERE endpoint_id=$endpoint AND alert_key=$key",
                ("$endpoint", agentId), ("$key", Limit(alert.AlertKey, 300)));
            var delta = prior is null ? alert.OccurrenceCount : alert.OccurrenceCount - Convert.ToInt32(prior);
            if (delta <= 0) continue;
            await RaiseAsync(agentId, batch.Hostname, alert with { OccurrenceCount = delta }, true, token);
        }
    }

    public async Task<object> ListAsync(string? status, int limit)
    {
        var cleanStatus = status is "open" or "acknowledged" or "resolved" ? status : null;
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection,
            "SELECT id,endpoint_id,endpoint_name,category,severity,title,details,status,occurrence_count,first_seen,last_seen,acknowledged_at,resolved_at FROM alerts WHERE ($status IS NULL OR status=$status) ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,last_seen DESC LIMIT $limit",
            ("$status", cleanStatus), ("$limit", Math.Clamp(limit, 1, 500)));
        return new { alerts = rows, open_count = await DatabaseService.ScalarAsync(connection, "SELECT COUNT(*) FROM alerts WHERE status IN ('open','acknowledged')") };
    }

    public async Task<bool> SetStatusAsync(long id, string status)
    {
        if (status is not ("acknowledged" or "resolved" or "open")) return false;
        await using var connection = _database.Open();
        var column = status == "acknowledged" ? "acknowledged_at" : status == "resolved" ? "resolved_at" : null;
        var sql = column is null ? "UPDATE alerts SET status='open',acknowledged_at=NULL,resolved_at=NULL WHERE id=$id" : $"UPDATE alerts SET status=$status,{column}=$now WHERE id=$id";
        await EndpointService.ExecuteAsync(connection, sql, ("$status", status), ("$now", DatabaseService.UtcNow()), ("$id", id));
        return Convert.ToInt32(await DatabaseService.ScalarAsync(connection, "SELECT changes()")) > 0;
    }

    public async Task ResolveAsync(string endpointId, string alertKey)
    {
        await using var connection = _database.Open();
        await EndpointService.ExecuteAsync(connection, "UPDATE alerts SET status='resolved',resolved_at=$now WHERE endpoint_id=$endpoint AND alert_key=$key AND status!='resolved'",
            ("$now", DatabaseService.UtcNow()), ("$endpoint", endpointId), ("$key", alertKey));
    }

    public async Task<EndpointAlert[]> SyncBatchAsync()
    {
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection, "SELECT alert_key,category,severity,title,details,first_seen,last_seen,occurrence_count,metadata_json FROM alerts WHERE status IN ('open','acknowledged') ORDER BY last_seen DESC LIMIT 100");
        return rows.Select(row => new EndpointAlert(row["alert_key"]!.ToString()!, row["category"]!.ToString()!, row["severity"]!.ToString()!, row["title"]!.ToString()!, row["details"]!.ToString()!, row["first_seen"]!.ToString()!, row["last_seen"]!.ToString()!, Convert.ToInt32(row["occurrence_count"]), row["metadata_json"]?.ToString())).ToArray();
    }

    private static string Limit(string? value, int length) { var clean = (value ?? "").Trim(); return clean[..Math.Min(length, clean.Length)]; }
}
