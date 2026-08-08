using System.Security.Cryptography;
using System.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;
using Microsoft.Data.Sqlite;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class RemoteAgentControllerService
{
    public const int LanPort = 5127;
    private static readonly HashSet<string> CommandKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        "check", "remediation", "settings_get", "settings_set", "apps_list", "apps_uninstall", "endpoint_scan", "endpoint_report",
        "file_receive", "file_send", "screen_capture", "remote_control_start", "remote_control_stop", "remote_input", "response_action"
    };

    private readonly DatabaseService _database;
    private readonly CuratedPackageService _packages;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _commandSignals = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<bool>> _resultSignals = new(StringComparer.OrdinalIgnoreCase);

    public RemoteAgentControllerService(DatabaseService database, CuratedPackageService packages)
    {
        _database = database;
        _packages = packages;
    }

    public sealed record EnrollmentResult(bool Ok, AgentEnrollmentResponse? Enrollment, string? Code, string? Error)
    {
        public static EnrollmentResult Success(string agentId, string secret) =>
            new(true, new AgentEnrollmentResponse(agentId, secret), null, null);
        public static EnrollmentResult Failure(string code, string error) => new(false, null, code, error);
    }

    public async Task<string> CreateEnrollmentTokenAsync(TimeSpan lifetime)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            await ExecuteAsync(connection, "INSERT INTO agent_enrollment_tokens(token_hash,created_at,expires_at) VALUES($hash,$created,$expires)",
                ("$hash", Hash(token)), ("$created", DatabaseService.UtcNow()),
                ("$expires", DateTimeOffset.UtcNow.Add(lifetime).ToString("O")));
        }
        finally { _gate.Release(); }
        return token;
    }

    public async Task<EnrollmentResult> EnrollAsync(AgentEnrollmentRequest request, string? remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(request.EnrollmentToken) || string.IsNullOrWhiteSpace(request.Hostname) || !ValidDeviceId(request.DeviceId))
            return EnrollmentResult.Failure("invalid_request", "The enrollment request is incomplete or has an invalid device identity.");
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            var tokens = await DatabaseService.QueryAsync(connection,
                "SELECT id,expires_at,used_at,agent_id FROM agent_enrollment_tokens WHERE token_hash=$hash LIMIT 1",
                ("$hash", Hash(request.EnrollmentToken)));
            if (tokens.Count == 0)
                return EnrollmentResult.Failure("token_invalid", "This enrollment token is not recognized by the controller.");

            var tokenRow = tokens[0];
            if (!DateTimeOffset.TryParse(tokenRow["expires_at"]?.ToString(), out var expires) || expires <= DateTimeOffset.UtcNow)
                return EnrollmentResult.Failure("token_expired", "This enrollment token has expired. Create a new endpoint package.");

            var now = DatabaseService.UtcNow();
            var deviceId = request.DeviceId.ToUpperInvariant();
            var boundAgentId = tokenRow["agent_id"]?.ToString();
            if (tokenRow["used_at"] is not null)
            {
                if (string.IsNullOrWhiteSpace(boundAgentId))
                    return EnrollmentResult.Failure("token_already_used", "This enrollment token has already been used by another endpoint.");
                var boundAgents = await DatabaseService.QueryAsync(connection,
                    "SELECT device_id,revoked_at FROM managed_agents WHERE agent_id=$id", ("$id", boundAgentId));
                if (boundAgents.Count == 0 || !string.Equals(boundAgents[0]["device_id"]?.ToString(), deviceId, StringComparison.OrdinalIgnoreCase))
                    return EnrollmentResult.Failure("token_already_used", "This enrollment token has already been used by another endpoint.");
                if (boundAgents[0]["revoked_at"] is not null)
                    return EnrollmentResult.Failure("endpoint_removed", "This endpoint was removed from the controller. Generate a new deployment package to add it again.");
            }

            var existing = await DatabaseService.QueryAsync(connection, """
                SELECT agent_id,group_name FROM managed_agents
                WHERE device_id=$device ORDER BY CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END,last_seen DESC LIMIT 1
                """, ("$device", deviceId));
            var agentId = !string.IsNullOrWhiteSpace(boundAgentId)
                ? boundAgentId!
                : existing.FirstOrDefault()?["agent_id"]?.ToString() ?? Guid.NewGuid().ToString("N");

            var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            await ExecuteAsync(connection, "UPDATE agent_enrollment_tokens SET used_at=$now,agent_id=$agent WHERE id=$id",
                ("$now", tokenRow["used_at"]?.ToString() ?? now), ("$agent", agentId), ("$id", tokenRow["id"]));

            var updated = await ExecuteAsync(connection, """
                UPDATE managed_agents SET secret_hash=$secret,device_id=$device,hostname=$host,operating_system=$os,
                    agent_version=$version,last_seen=$now,remote_address=$address,revoked_at=NULL
                WHERE agent_id=$id
                """, ("$secret", Hash(secret)), ("$device", deviceId), ("$host", Limit(request.Hostname, 200)),
                ("$os", Limit(request.OperatingSystem, 300)), ("$version", Limit(request.AgentVersion, 80)),
                ("$now", now), ("$address", remoteAddress), ("$id", agentId));
            if (updated == 0)
            {
                await ExecuteAsync(connection, """
                    INSERT INTO managed_agents(agent_id,secret_hash,device_id,hostname,operating_system,agent_version,enrolled_at,last_seen,remote_address,capabilities_json)
                    VALUES($id,$secret,$device,$host,$os,$version,$now,$now,$address,'[]')
                    """, ("$id", agentId), ("$secret", Hash(secret)), ("$device", deviceId),
                    ("$host", Limit(request.Hostname, 200)), ("$os", Limit(request.OperatingSystem, 300)),
                    ("$version", Limit(request.AgentVersion, 80)), ("$now", now), ("$address", remoteAddress));
            }
            await RetireDuplicateAgentsAsync(connection, agentId, deviceId, request.Hostname, now);
            return EnrollmentResult.Success(agentId, secret);
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> AuthenticateAsync(string? agentId, string? secret)
    {
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(secret)) return false;
        await using var connection = _database.Open();
        var expected = await DatabaseService.ScalarAsync(connection,
            "SELECT secret_hash FROM managed_agents WHERE agent_id=$id AND revoked_at IS NULL", ("$id", agentId));
        return expected is string hash && FixedEquals(hash, Hash(secret));
    }

    public async Task<bool> HeartbeatAsync(string agentId, AgentHeartbeatRequest heartbeat, string? remoteAddress)
    {
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            var now = DatabaseService.UtcNow();
            var deviceId = ValidDeviceId(heartbeat.DeviceId) ? heartbeat.DeviceId!.ToUpperInvariant() : null;
            var changed = await ExecuteAsync(connection, """
                UPDATE managed_agents SET device_id=COALESCE($device,device_id),hostname=$host,operating_system=$os,agent_version=$version,last_seen=$now,
                    remote_address=$address,capabilities_json=$capabilities WHERE agent_id=$id AND revoked_at IS NULL
                """, ("$device", deviceId), ("$host", Limit(heartbeat.Hostname, 200)), ("$os", Limit(heartbeat.OperatingSystem, 300)),
                ("$version", Limit(heartbeat.AgentVersion, 80)), ("$now", now),
                ("$address", remoteAddress), ("$capabilities", JsonSerializer.Serialize(heartbeat.Capabilities, JsonDefaults.Options)), ("$id", agentId));
            if (changed > 0 && deviceId is not null)
                await RetireDuplicateAgentsAsync(connection, agentId, deviceId, heartbeat.Hostname, now);
            return changed > 0;
        }
        finally { _gate.Release(); }
    }

    private static async Task RetireDuplicateAgentsAsync(SqliteConnection connection, string agentId, string deviceId,
        string hostname, string now)
    {
        await ExecuteAsync(connection, """
            UPDATE managed_agents SET revoked_at=$now
            WHERE agent_id<>$id AND revoked_at IS NULL AND (
                device_id=$device OR
                (device_id IS NULL AND hostname=$host COLLATE NOCASE)
            )
            """, ("$now", now), ("$id", agentId), ("$device", deviceId),
            ("$host", Limit(hostname, 200)));
    }

    private async Task RetireStoredDuplicatesAsync()
    {
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            await ExecuteAsync(connection, """
                UPDATE managed_agents SET revoked_at=$now
                WHERE revoked_at IS NULL AND EXISTS (
                    SELECT 1 FROM managed_agents AS newer
                    WHERE newer.agent_id<>managed_agents.agent_id AND newer.revoked_at IS NULL
                      AND (
                        (managed_agents.device_id IS NOT NULL AND newer.device_id=managed_agents.device_id) OR
                        newer.hostname=managed_agents.hostname COLLATE NOCASE
                      )
                      AND (
                        julianday(newer.last_seen)>julianday(managed_agents.last_seen) OR
                        (newer.last_seen=managed_agents.last_seen AND julianday(newer.enrolled_at)>julianday(managed_agents.enrolled_at)) OR
                        (newer.last_seen=managed_agents.last_seen AND newer.enrolled_at=managed_agents.enrolled_at AND newer.agent_id>managed_agents.agent_id)
                      )
                )
                """, ("$now", DatabaseService.UtcNow()));
        }
        finally { _gate.Release(); }
    }

    public sealed record AgentSummary(
        string AgentId, string Hostname, string? OperatingSystem, string? AgentVersion,
        string EnrolledAt, string LastSeen, string? RemoteAddress, bool Online, bool Revoked, string Group);

    private async Task<List<AgentSummary>> LoadAgentSummariesAsync()
    {
        await RetireStoredDuplicatesAsync();
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection, """
            SELECT agent_id,hostname,operating_system,agent_version,enrolled_at,last_seen,remote_address,revoked_at,group_name
            FROM managed_agents WHERE revoked_at IS NULL ORDER BY hostname COLLATE NOCASE
            """);
        var now = DateTimeOffset.UtcNow;
        return rows.Select(row =>
        {
            var seen = DateTimeOffset.TryParse(row["last_seen"]?.ToString(), out var value) ? value : DateTimeOffset.MinValue;
            var group = row["group_name"]?.ToString();
            return new AgentSummary(
                row["agent_id"]!.ToString()!, row["hostname"]!.ToString()!, row["operating_system"]?.ToString(),
                row["agent_version"]?.ToString(), row["enrolled_at"]!.ToString()!, row["last_seen"]!.ToString()!,
                row["remote_address"]?.ToString(), row["revoked_at"] is null && now - seen < TimeSpan.FromSeconds(75),
                row["revoked_at"] is not null, string.IsNullOrWhiteSpace(group) ? "Ungrouped" : group!);
        }).ToList();
    }

    public async Task<object> ListAgentsAsync()
    {
        var summaries = await LoadAgentSummariesAsync();
        return new
        {
            agents = summaries.Select(a => new
            {
                agent_id = a.AgentId, hostname = a.Hostname, operating_system = a.OperatingSystem,
                agent_version = a.AgentVersion, enrolled_at = a.EnrolledAt, last_seen = a.LastSeen,
                remote_address = a.RemoteAddress, online = a.Online, revoked = a.Revoked, group = a.Group
            }).ToArray()
        };
    }

    public async Task<bool> UpdateAgentGroupAsync(string agentId, string groupName)
    {
        var clean = Limit(groupName.Trim(), 80);
        if (string.IsNullOrWhiteSpace(clean)) clean = "Ungrouped";
        await using var connection = _database.Open();
        var changed = await ExecuteAsync(connection, "UPDATE managed_agents SET group_name=$group WHERE agent_id=$id AND revoked_at IS NULL",
            ("$group", clean), ("$id", agentId));
        return changed > 0;
    }

    public async Task<(bool Ok, string? Error)> RemoveAgentAsync(string agentId)
    {
        if (agentId.Length != 32 || agentId.Any(c => !Uri.IsHexDigit(c)))
            return (false, "Invalid endpoint identifier.");
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            var now = DatabaseService.UtcNow();
            var changed = await ExecuteAsync(connection,
                "UPDATE managed_agents SET revoked_at=$now WHERE agent_id=$id AND revoked_at IS NULL",
                ("$now", now), ("$id", agentId));
            if (changed == 0) return (false, "Endpoint not found or already removed.");
            await ExecuteAsync(connection, """
                UPDATE agent_commands SET status='expired',completed_at=$now,error='Endpoint removed from controller.'
                WHERE agent_id=$id AND status IN ('pending','delivered','running')
                """, ("$now", now), ("$id", agentId));
            return (true, null);
        }
        finally { _gate.Release(); }
    }

    public async Task<object> GetGroupsSummaryAsync()
    {
        var summaries = (await LoadAgentSummariesAsync()).Where(a => !a.Revoked);
        var groups = summaries
            .GroupBy(a => a.Group, StringComparer.OrdinalIgnoreCase)
            .Select(g => new
            {
                name = g.Key,
                device_count = g.Count(),
                online_count = g.Count(x => x.Online)
            })
            .OrderBy(g => g.name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return new { groups };
    }

    public async Task<(bool Ok, string? Error, string? CommandId)> QueueCommandAsync(string agentId, QueueAgentCommandRequest request)
    {
        var kind = (request.Kind ?? "").Trim().ToLowerInvariant();
        var key = (request.ActionKey ?? "").Trim();
        var payload = request.Payload?.DeepClone() as JsonObject;
        if (kind == "remediation") key = EndpointService.NormalizeRemediationKey(key);
        if (!CommandKinds.Contains(kind)) return (false, "Unsupported command kind.", null);
        if (kind == "response_action" && key == "install_catalog_app")
        {
            if (!long.TryParse(payload?["catalog_id"]?.ToString(), out var catalogId))
                return (false, "Choose an application from the curated catalog.", null);
            var package = await _packages.ResolveAsync(catalogId);
            if (package is null) return (false, "The curated application was not found.", null);
            payload = new JsonObject { ["winget_id"] = package };
        }
        if (payload?.ToJsonString(JsonDefaults.Options).Length > 32_000)
            return (false, "The agent command payload is too large.", null);
        if (!IsAllowed(kind, key, payload)) return (false, "The requested action is not in the approved agent catalog.", null);
        await using var connection = _database.Open();
        if (await DatabaseService.ScalarAsync(connection, "SELECT 1 FROM managed_agents WHERE agent_id=$id AND revoked_at IS NULL", ("$id", agentId)) is null)
            return (false, "Managed agent not found.", null);
        var commandId = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        await ExecuteAsync(connection, """
            INSERT INTO agent_commands(command_id,agent_id,kind,action_key,payload_json,status,created_at,expires_at)
            VALUES($command,$agent,$kind,$key,$payload,'pending',$created,$expires)
            """, ("$command", commandId), ("$agent", agentId), ("$kind", kind), ("$key", key),
            ("$payload", payload?.ToJsonString(JsonDefaults.Options)), ("$created", now.ToString("O")),
            ("$expires", now.AddMinutes(15).ToString("O")));
        _resultSignals[commandId] = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        SignalCommand(agentId);
        return (true, null, commandId);
    }

    public async Task<(bool Ok, string? Error, AgentCommandView? Result)> QueueCommandAndWaitAsync(string agentId, QueueAgentCommandRequest request, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var (ok, error, commandId) = await QueueCommandAsync(agentId, request);
        if (!ok || commandId is null) return (false, error, null);

        var signal = _resultSignals.GetOrAdd(commandId, _ => new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously));
        try
        {
            await signal.Task.WaitAsync(timeout, cancellationToken);
        }
        catch (TimeoutException) { return (false, "Timed out waiting for the endpoint to respond.", null); }
        var command = await GetCommandAsync(commandId);
        return command is null ? (false, "The endpoint command result could not be found.", null) : (true, null, command);
    }

    public async Task<RemoteAgentCommand?> WaitForCommandAsync(string agentId, CancellationToken cancellationToken)
    {
        var stop = DateTimeOffset.UtcNow.AddSeconds(20);
        while (!cancellationToken.IsCancellationRequested && DateTimeOffset.UtcNow < stop)
        {
            await _gate.WaitAsync(cancellationToken);
            try
            {
                await using var connection = _database.Open();
                await ExecuteAsync(connection, "UPDATE agent_commands SET status='expired' WHERE agent_id=$agent AND status='pending' AND expires_at <= $now",
                    ("$agent", agentId), ("$now", DateTimeOffset.UtcNow.ToString("O")));
                var rows = await DatabaseService.QueryAsync(connection, """
                    SELECT command_id,kind,action_key,payload_json,created_at,expires_at FROM agent_commands
                    WHERE agent_id=$agent AND status='pending' AND expires_at > $now
                    ORDER BY CASE kind
                        WHEN 'remote_control_stop' THEN 0
                        WHEN 'remote_control_start' THEN 1
                        WHEN 'remote_input' THEN 2
                        ELSE 3 END,
                        created_at LIMIT 1
                    """, ("$agent", agentId), ("$now", DateTimeOffset.UtcNow.ToString("O")));
                if (rows.Count > 0)
                {
                    var row = rows[0];
                    var id = row["command_id"]!.ToString()!;
                    await ExecuteAsync(connection, "UPDATE agent_commands SET status='delivered',delivered_at=$now WHERE command_id=$id AND status='pending'",
                        ("$now", DatabaseService.UtcNow()), ("$id", id));
                    return new RemoteAgentCommand(id, row["kind"]!.ToString()!, row["action_key"]!.ToString()!,
                        JsonDefaults.ParseOrNull(row["payload_json"]?.ToString()) as JsonObject,
                        DateTimeOffset.Parse(row["created_at"]!.ToString()!), DateTimeOffset.Parse(row["expires_at"]!.ToString()!));
                }
            }
            finally { _gate.Release(); }
            var remaining = stop - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero) break;
            var signal = _commandSignals.GetOrAdd(agentId, _ => new SemaphoreSlim(0, 1));
            try { await signal.WaitAsync(remaining, cancellationToken); }
            catch (TimeoutException) { break; }
        }
        return null;
    }

    public async Task<bool> ReportResultAsync(string agentId, string commandId, RemoteAgentCommandResult result)
    {
        result = result with { Status = result.Status ?? "failed", Output = result.Output ?? "" };
        if (result.Output.Length > 200_000) result = result with { Output = result.Output[^200_000..] };
        await using var connection = _database.Open();
        var changed = await ExecuteAsync(connection, """
            UPDATE agent_commands SET status=$status,completed_at=$now,result_json=$result,error=$error
            WHERE command_id=$command AND agent_id=$agent AND status IN ('delivered','running')
            """, ("$status", NormalizeStatus(result.Status)), ("$now", DatabaseService.UtcNow()),
            ("$result", JsonSerializer.Serialize(result, JsonDefaults.Options)), ("$error", Limit(result.Error, 2000)),
            ("$command", commandId), ("$agent", agentId));
        if (changed > 0 && _resultSignals.TryGetValue(commandId, out var signal)) signal.TrySetResult(true);
        return changed > 0;
    }

    public async Task<AgentCommandView?> GetCommandAsync(string commandId)
    {
        await using var connection = _database.Open();
        await ExecuteAsync(connection, "UPDATE agent_commands SET status='expired' WHERE command_id=$id AND status='pending' AND expires_at <= $now",
            ("$id", commandId), ("$now", DateTimeOffset.UtcNow.ToString("O")));
        var rows = await DatabaseService.QueryAsync(connection, """
            SELECT command_id,agent_id,kind,action_key,status,created_at,delivered_at,completed_at,result_json,error
            FROM agent_commands WHERE command_id=$id
            """, ("$id", commandId));
        if (rows.Count == 0) return null;
        var row = rows[0];
        var view = new AgentCommandView(
            row["command_id"]!.ToString()!, row["agent_id"]!.ToString()!, row["kind"]!.ToString()!, row["action_key"]!.ToString()!,
            row["status"]!.ToString()!, row["created_at"]!.ToString()!, row["delivered_at"]?.ToString(), row["completed_at"]?.ToString(),
            JsonDefaults.ParseOrNull(row["result_json"]?.ToString()), row["error"]?.ToString());
        if (view.Status is "completed" or "failed" or "expired") _resultSignals.TryRemove(commandId, out _);
        return view;
    }

    public async Task<string?> GetAgentHostnameAsync(string agentId)
    {
        await using var connection = _database.Open();
        return (await DatabaseService.ScalarAsync(connection,
            "SELECT hostname FROM managed_agents WHERE agent_id=$id", ("$id", agentId)))?.ToString();
    }

    private static bool IsAllowed(string kind, string key, JsonObject? payload) => kind switch
    {
        "check" => ActionCatalog.Actions.ContainsKey(key) || key is "os_updates" or "app_updates" or "defender" or "disk",
        "remediation" => EndpointService.IsKnownRemediation(key),
        "settings_get" or "settings_set" => SystemSettingsService.IsKnownPanel(key),
        "apps_list" or "endpoint_scan" or "endpoint_report" => string.IsNullOrEmpty(key) || key == kind,
        "apps_uninstall" => payload?["name"]?.ToString() is { Length: > 0 and <= 300 },
        "file_receive" => key == "file_receive" && ValidTransferId(payload?["transfer_id"]?.ToString()) &&
            payload?["destination_path"]?.ToString() is { Length: > 0 and <= 1024 } &&
            payload?["file_name"]?.ToString() is { Length: > 0 and <= 200 },
        "file_send" => key == "file_send" && ValidTransferId(payload?["transfer_id"]?.ToString()) &&
            payload?["source_path"]?.ToString() is { Length: > 0 and <= 1024 },
        "screen_capture" => key == "screen_capture" && ValidTransferId(payload?["transfer_id"]?.ToString()),
        "remote_control_start" => key == "remote_control_start" && ValidSessionToken(payload?["session_token"]?.ToString()),
        "remote_control_stop" => key == "remote_control_stop" && ValidSessionToken(payload?["session_token"]?.ToString()),
        "remote_input" => key == "remote_input" && ValidRemoteInput(payload),
        "response_action" => ResponseActionService.IsKnown(key) && ResponseActionService.IsValidPayload(key, payload),
        _ => false
    };

    private static bool ValidTransferId(string? value) => value is { Length: 32 } && value.All(Uri.IsHexDigit);
    private static bool ValidSessionToken(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static bool ValidDeviceId(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static bool ValidRemoteInput(JsonObject? payload)
    {
        if (!ValidSessionToken(payload?["session_token"]?.ToString())) return false;
        var type = payload?["type"]?.ToString();
        if (type == "key") return payload?["key"]?.ToString() is { Length: > 0 and <= 32 };
        if (type is not ("mouse_click" or "mouse_move" or "mouse_button" or "wheel")) return false;
        if (!double.TryParse(payload?["x"]?.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var x) || x is < 0 or > 1 ||
            !double.TryParse(payload?["y"]?.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var y) || y is < 0 or > 1) return false;
        if (type == "mouse_click")
            return payload?["button"]?.ToString() is "left" or "right" &&
                int.TryParse(payload?["clicks"]?.ToString(), out var clicks) && clicks is 1 or 2;
        if (type == "mouse_move") return true;
        if (type == "mouse_button")
            return payload?["button"]?.ToString() is "left" or "right" && payload?["state"]?.ToString() is "down" or "up";
        return int.TryParse(payload?["delta"]?.ToString(), out var delta) && delta is >= -1200 and <= 1200 && delta != 0;
    }

    private void SignalCommand(string agentId)
    {
        var signal = _commandSignals.GetOrAdd(agentId, _ => new SemaphoreSlim(0, 1));
        try { signal.Release(); } catch (SemaphoreFullException) { }
    }

    private static string NormalizeStatus(string value) => value.ToLowerInvariant() switch
    {
        "ok" or "completed" => "completed", "error" or "failed" => "failed", _ => "failed"
    };

    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static bool FixedEquals(string left, string right) => CryptographicOperations.FixedTimeEquals(Convert.FromHexString(left), Convert.FromHexString(right));
    private static string? Limit(string? value, int length) => value is null ? null : value.Length <= length ? value : value[..length];

    private static async Task<int> ExecuteAsync(SqliteConnection connection, string sql, params (string, object?)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return await command.ExecuteNonQueryAsync();
    }
}
