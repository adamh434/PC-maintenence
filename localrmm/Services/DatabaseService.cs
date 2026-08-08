using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class DatabaseService
{
    private static readonly HashSet<string> DiffableActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "os_updates", "os_updates_detailed", "app_updates", "app_updates_check", "apps_list",
        "startup_programs", "local_admins", "firewall_status", "bitlocker_status", "defender"
    };

    private readonly AppPaths _paths;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    public DatabaseService(AppPaths paths) => _paths = paths;

    public SqliteConnection Open()
    {
        var connection = new SqliteConnection($"Data Source={_paths.Database};Mode=ReadWriteCreate;Cache=Shared;Default Timeout=30");
        connection.Open();
        using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=30000;";
        pragma.ExecuteNonQuery();
        return connection;
    }

    public async Task InitializeAsync()
    {
        await _writeGate.WaitAsync();
        try
        {
            await using var connection = Open();
            var sql = """
                CREATE TABLE IF NOT EXISTS actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, action TEXT NOT NULL,
                    label TEXT NOT NULL, result TEXT NOT NULL, summary TEXT, items TEXT,
                    raw_output TEXT, diff TEXT, metrics TEXT
                );
                CREATE TABLE IF NOT EXISTS device_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, collected_at TEXT NOT NULL, data_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policies (
                    policy_key TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
                    severity TEXT NOT NULL, config_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_key TEXT UNIQUE NOT NULL,
                    policy_key TEXT, severity TEXT NOT NULL, title TEXT NOT NULL, details TEXT,
                    status TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT
                );
                CREATE TABLE IF NOT EXISTS remediations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, action_key TEXT NOT NULL,
                    started_at TEXT NOT NULL, finished_at TEXT, result TEXT, exit_code INTEGER,
                    output TEXT, reboot_required INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL, endpoint_name TEXT NOT NULL,
                    alert_key TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
                    details TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', occurrence_count INTEGER NOT NULL DEFAULT 1,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, acknowledged_at TEXT, resolved_at TEXT,
                    last_notified_at TEXT, metadata_json TEXT,
                    UNIQUE(endpoint_id,alert_key)
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_status_seen ON alerts(status,last_seen DESC);
                CREATE TABLE IF NOT EXISTS curated_packages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, winget_id TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS managed_credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL, endpoint_name TEXT NOT NULL,
                    username TEXT NOT NULL, protected_password TEXT NOT NULL, rotated_at TEXT NOT NULL,
                    UNIQUE(endpoint_id,username)
                );
                CREATE TABLE IF NOT EXISTS software_states (
                    app_key TEXT PRIMARY KEY, management_state TEXT NOT NULL DEFAULT 'Approved', updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS policy_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, rules_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device_policy_assignments (
                    device_id TEXT PRIMARY KEY, profile_id INTEGER NOT NULL, assigned_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT, agent_id TEXT
                );
                CREATE TABLE IF NOT EXISTS managed_agents (
                    agent_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, hostname TEXT NOT NULL,
                    operating_system TEXT, agent_version TEXT, enrolled_at TEXT NOT NULL, last_seen TEXT NOT NULL,
                    remote_address TEXT, capabilities_json TEXT, revoked_at TEXT, device_id TEXT
                );
                CREATE TABLE IF NOT EXISTS agent_commands (
                    command_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT NOT NULL, action_key TEXT NOT NULL,
                    payload_json TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    delivered_at TEXT, completed_at TEXT, result_json TEXT, error TEXT,
                    FOREIGN KEY(agent_id) REFERENCES managed_agents(agent_id)
                );
                CREATE INDEX IF NOT EXISTS idx_agent_commands_pending
                    ON agent_commands(agent_id,status,created_at);
                CREATE TABLE IF NOT EXISTS remote_transfers (
                    transfer_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, direction TEXT NOT NULL,
                    purpose TEXT NOT NULL, file_name TEXT NOT NULL, endpoint_path TEXT,
                    content_type TEXT, size_bytes INTEGER, status TEXT NOT NULL,
                    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, completed_at TEXT,
                    local_path TEXT NOT NULL,
                    FOREIGN KEY(agent_id) REFERENCES managed_agents(agent_id)
                );
                CREATE INDEX IF NOT EXISTS idx_remote_transfers_agent
                    ON remote_transfers(agent_id,status,created_at);
                """;
            await using (var command = connection.CreateCommand())
            {
                command.CommandText = sql;
                await command.ExecuteNonQueryAsync();
            }

            await EnsureColumnAsync(connection, "actions", "metrics", "TEXT");
            await EnsureColumnAsync(connection, "managed_agents", "group_name", "TEXT");
            await EnsureColumnAsync(connection, "managed_agents", "device_id", "TEXT");
            await using (var deviceIndex = connection.CreateCommand())
            {
                deviceIndex.CommandText = "CREATE INDEX IF NOT EXISTS idx_managed_agents_device ON managed_agents(device_id,last_seen)";
                await deviceIndex.ExecuteNonQueryAsync();
            }
            var defaults = new (string Key, string Severity, string Config, int Enabled)[]
            {
                ("firewall_required", "high", "{\"required\":true}", 1),
                ("defender_required", "critical", "{\"required\":true}", 1),
                ("bitlocker_required", "high", "{\"required\":true,\"label\":\"Require BitLocker\"}", 0),
                ("secure_boot_required", "medium", "{\"required\":true}", 1),
                ("rdp_allowed", "high", "{\"allowed\":false}", 1),
                ("maximum_update_age_days", "medium", "{\"days\":30}", 1),
                ("maximum_signature_age_days", "high", "{\"days\":3}", 1),
                ("minimum_free_disk_percent", "medium", "{\"percent\":15}", 1),
                ("pending_reboot", "low", "{\"allowed\":false}", 1)
            };
            foreach (var item in defaults)
            {
                await using var command = connection.CreateCommand();
                command.CommandText = "INSERT OR IGNORE INTO policies(policy_key,enabled,severity,config_json) VALUES($key,$enabled,$severity,$config)";
                command.Parameters.AddWithValue("$key", item.Key);
                command.Parameters.AddWithValue("$enabled", item.Enabled);
                command.Parameters.AddWithValue("$severity", item.Severity);
                command.Parameters.AddWithValue("$config", item.Config);
                await command.ExecuteNonQueryAsync();
            }

            var now = UtcNow();
            var rules = await QueryAsync(connection, "SELECT * FROM policies ORDER BY policy_key");
            await using (var profile = connection.CreateCommand())
            {
                profile.CommandText = "INSERT OR IGNORE INTO policy_profiles(name,created_at,updated_at,rules_json) VALUES('Default policy',$now,$now,$rules)";
                profile.Parameters.AddWithValue("$now", now);
                profile.Parameters.AddWithValue("$rules", JsonSerializer.Serialize(rules, JsonDefaults.Options));
                await profile.ExecuteNonQueryAsync();
            }
            await using (var assignment = connection.CreateCommand())
            {
                assignment.CommandText = "INSERT OR IGNORE INTO device_policy_assignments(device_id,profile_id,assigned_at) SELECT 'local',id,$now FROM policy_profiles WHERE name='Default policy'";
                assignment.Parameters.AddWithValue("$now", now);
                await assignment.ExecuteNonQueryAsync();
            }
        }
        finally { _writeGate.Release(); }
    }

    private static async Task EnsureColumnAsync(SqliteConnection connection, string table, string column, string type)
    {
        var columns = await QueryAsync(connection, $"PRAGMA table_info({table})");
        if (columns.Any(x => string.Equals(x.GetValueOrDefault("name")?.ToString(), column, StringComparison.OrdinalIgnoreCase))) return;
        await using var command = connection.CreateCommand();
        command.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {type}";
        await command.ExecuteNonQueryAsync();
    }

    public async Task<(string Result, string Summary, object? Diff)> LogActionAsync(
        string action, string label, string output, Dictionary<string, object?>? extra = null)
    {
        extra ??= new Dictionary<string, object?>();
        var result = extra.GetValueOrDefault("status")?.ToString() ?? Classify(output);
        var summary = extra.GetValueOrDefault("detail")?.ToString() ?? Summarize(output);
        var items = NormalizeItems(extra.GetValueOrDefault("items"));
        object? diff = null;
        var metrics = ComputeMetrics(action, output, extra);

        await _writeGate.WaitAsync();
        try
        {
            await using var connection = Open();
            if (DiffableActions.Contains(action) && items.Count > 0)
            {
                var previous = await ScalarAsync(connection,
                    "SELECT items FROM actions WHERE action=$action AND items IS NOT NULL ORDER BY id DESC LIMIT 1",
                    ("$action", action));
                if (previous is string priorJson && JsonDefaults.ParseOrNull(priorJson) is JsonArray prior)
                    diff = Diff(prior, JsonSerializer.SerializeToNode(items, JsonDefaults.Options)!.AsArray());
            }

            await using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO actions(ts,action,label,result,summary,items,raw_output,diff,metrics)
                VALUES($ts,$action,$label,$result,$summary,$items,$output,$diff,$metrics)
                """;
            command.Parameters.AddWithValue("$ts", UtcNow());
            command.Parameters.AddWithValue("$action", action);
            command.Parameters.AddWithValue("$label", label);
            command.Parameters.AddWithValue("$result", result);
            command.Parameters.AddWithValue("$summary", summary);
            command.Parameters.AddWithValue("$items", items.Count == 0 ? DBNull.Value : JsonSerializer.Serialize(items, JsonDefaults.Options));
            command.Parameters.AddWithValue("$output", output.Length > 100_000 ? output[^100_000..] : output);
            command.Parameters.AddWithValue("$diff", diff is null ? DBNull.Value : JsonSerializer.Serialize(diff, JsonDefaults.Options));
            command.Parameters.AddWithValue("$metrics", metrics is null ? DBNull.Value : JsonSerializer.Serialize(metrics, JsonDefaults.Options));
            await command.ExecuteNonQueryAsync();
        }
        finally { _writeGate.Release(); }
        return (result, summary, diff);
    }

    public async Task<object> GetActivityAsync(int limit)
    {
        await using var connection = Open();
        var rows = await QueryAsync(connection,
            "SELECT id,ts,action,label,result,summary,diff FROM actions ORDER BY id DESC LIMIT $limit", ("$limit", Math.Clamp(limit, 1, 100)));
        var activity = rows.Select(row => new Dictionary<string, object?>(row)
        {
            ["diff_summary"] = ParseDiffSummary(row.GetValueOrDefault("diff")?.ToString())
        }).ToList();
        foreach (var row in activity) row.Remove("diff");
        return new { activity };
    }

    public async Task<Dictionary<string, object?>?> GetActivityDetailAsync(long id)
    {
        await using var connection = Open();
        var rows = await QueryAsync(connection, "SELECT * FROM actions WHERE id=$id", ("$id", id));
        if (rows.Count == 0) return null;
        var row = rows[0];
        return new Dictionary<string, object?>
        {
            ["id"] = row["id"], ["ts"] = row["ts"], ["action"] = row["action"],
            ["label"] = row["label"], ["result"] = row["result"], ["summary"] = row["summary"],
            ["items"] = JsonDefaults.ParseOrNull(row.GetValueOrDefault("items")?.ToString()),
            ["raw_output"] = row.GetValueOrDefault("raw_output"),
            ["diff"] = JsonDefaults.ParseOrNull(row.GetValueOrDefault("diff")?.ToString())
        };
    }

    public async Task<object> GetAnalyticsAsync(int days)
    {
        days = Math.Clamp(days, 7, 90);
        var cutoff = DateTime.UtcNow.AddDays(-days).ToString("yyyy-MM-ddTHH:mm:ssZ");
        await using var connection = Open();
        var dashboard = await QueryAsync(connection,
            "SELECT ts,action,result FROM actions WHERE action IN ('os_updates','app_updates','defender','disk') AND ts >= $cutoff ORDER BY id", ("$cutoff", cutoff));
        var latest = new Dictionary<string, string>();
        var health = new List<object>();
        int? currentHealth = null;
        foreach (var row in dashboard)
        {
            latest[row["action"]!.ToString()!] = row["result"]!.ToString()!;
            var score = Math.Max(0, 100 - latest.Values.Count(x => x == "error") * 30 - latest.Values.Count(x => x == "warn") * 15);
            health.Add(new { date = row["ts"], score });
            currentHealth = score;
        }

        async Task<List<object>> Trend(string action, string key)
        {
            var result = new List<object>();
            var rows = await QueryAsync(connection,
                "SELECT ts,metrics FROM actions WHERE action=$action AND metrics IS NOT NULL AND ts >= $cutoff ORDER BY id",
                ("$action", action), ("$cutoff", cutoff));
            foreach (var row in rows)
            {
                if (JsonDefaults.ParseOrNull(row["metrics"]?.ToString()) is JsonObject metrics && metrics[key] is JsonNode value)
                    result.Add(new { ts = row["ts"], value });
            }
            return result;
        }

        var diskRow = (await QueryAsync(connection,
            "SELECT ts,metrics FROM actions WHERE action='disk_usage_breakdown' AND metrics IS NOT NULL ORDER BY id DESC LIMIT 1")).FirstOrDefault();
        JsonObject? diskUsage = JsonDefaults.ParseOrNull(diskRow?.GetValueOrDefault("metrics")?.ToString()) as JsonObject;
        if (diskUsage is not null) diskUsage["ts"] = diskRow!["ts"]?.ToString();

        var resources = new
        {
            cpu = await Trend("resource_usage", "cpu_percent"),
            mem = await Trend("resource_usage", "mem_percent"),
            disk = await Trend("resource_usage", "disk_percent")
        };
        var smart = new List<object>();
        var smartRow = (await QueryAsync(connection,
            "SELECT items FROM actions WHERE action='disk_health' AND items IS NOT NULL ORDER BY id DESC LIMIT 1")).FirstOrDefault();
        if (JsonDefaults.ParseOrNull(smartRow?.GetValueOrDefault("items")?.ToString()) is JsonArray smartItems)
            smart.AddRange(smartItems.Where(x => x?.ToJsonString().Contains("SMART", StringComparison.OrdinalIgnoreCase) == true).Select(x => (object)x!));

        var updateAge = await LatestMetricAsync(connection, "os_update_age", "days_since_os_update");
        var lastApp = await ScalarAsync(connection,
            "SELECT ts FROM actions WHERE action='app_updates_all' AND result='ok' ORDER BY id DESC LIMIT 1");
        int? appDays = DateTime.TryParse(lastApp?.ToString(), out var appTime) ? (DateTime.UtcNow - appTime.ToUniversalTime()).Days : null;

        var digest = new List<object>();
        var seen = new HashSet<string>();
        var digestRows = await QueryAsync(connection,
            "SELECT action,label,ts,diff FROM actions WHERE diff IS NOT NULL AND ts >= $cutoff ORDER BY id DESC",
            ("$cutoff", DateTime.UtcNow.AddDays(-7).ToString("yyyy-MM-ddTHH:mm:ssZ")));
        foreach (var row in digestRows)
        {
            var action = row["action"]!.ToString()!;
            if (seen.Contains(action) || JsonDefaults.ParseOrNull(row["diff"]?.ToString()) is not JsonObject change) continue;
            var summary = change["summary"]?.ToString();
            if (string.IsNullOrWhiteSpace(summary) || summary == "No changes since last check.") continue;
            seen.Add(action);
            digest.Add(new { label = row["label"], summary, ts = row["ts"] });
        }

        return new
        {
            health_score = new { current = currentHealth, history = health },
            disk_usage = diskUsage,
            defender_sig_age_trend = await Trend("defender_sig_age", "age_days"),
            uptime_trend = await Trend("uptime", "uptime_days"),
            os_update_age_trend = await Trend("os_update_age", "days_since_os_update"),
            resource_trend = resources,
            smart_summary = smart,
            update_compliance = new { days_since_os_update = updateAge, days_since_app_update_run = appDays },
            digest,
            days
        };
    }

    public async Task PurgeAsync(AppSettings settings)
    {
        if (settings.HistoryRetentionNever) return;
        var cutoff = settings.HistoryRetentionUnit switch
        {
            "months" => DateTime.UtcNow.AddMonths(-settings.HistoryRetentionValue),
            "years" => DateTime.UtcNow.AddYears(-settings.HistoryRetentionValue),
            _ => DateTime.UtcNow.AddDays(-settings.HistoryRetentionValue)
        };
        await using var connection = Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM actions WHERE ts < $cutoff";
        command.Parameters.AddWithValue("$cutoff", cutoff.ToString("yyyy-MM-ddTHH:mm:ssZ"));
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<object?> LatestMetricAsync(SqliteConnection connection, string action, string key)
    {
        var raw = await ScalarAsync(connection,
            "SELECT metrics FROM actions WHERE action=$action AND metrics IS NOT NULL ORDER BY id DESC LIMIT 1", ("$action", action));
        return JsonDefaults.ParseOrNull(raw?.ToString()) is JsonObject data ? data[key] : null;
    }

    public static async Task<List<Dictionary<string, object?>>> QueryAsync(SqliteConnection connection, string sql, params (string, object?)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<Dictionary<string, object?>>();
        while (await reader.ReadAsync())
        {
            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < reader.FieldCount; i++) row[reader.GetName(i)] = reader.IsDBNull(i) ? null : reader.GetValue(i);
            rows.Add(row);
        }
        return rows;
    }

    public static async Task<object?> ScalarAsync(SqliteConnection connection, string sql, params (string, object?)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return await command.ExecuteScalarAsync();
    }

    public static string UtcNow() => DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static string Classify(string output)
    {
        if (Regex.IsMatch(output, @"\[Error\]|not recognized|access.+denied|failed", RegexOptions.IgnoreCase)) return "error";
        if (Regex.IsMatch(output, @"warning|pending|disabled|outdated|low disk", RegexOptions.IgnoreCase)) return "warn";
        return "ok";
    }

    private static string Summarize(string output)
    {
        var line = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
        if (line is null) return "Completed.";
        return line.Length <= 180 ? line.Trim() : line[..177].Trim() + "...";
    }

    private static List<object?> NormalizeItems(object? value)
    {
        if (value is null) return [];
        if (value is JsonArray array) return array.Select(x => (object?)x).ToList();
        if (value is IEnumerable<object?> sequence) return sequence.Where(x => x is not null).ToList();
        return [value];
    }

    private static object Diff(JsonArray oldItems, JsonArray newItems)
    {
        string Key(JsonNode? x) => x is JsonObject o ? o["text"]?.ToString() ?? x!.ToJsonString() : x?.ToString() ?? "";
        var oldSet = oldItems.Select(Key).Where(x => x.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var newSet = newItems.Select(Key).Where(x => x.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var added = newSet.Except(oldSet, StringComparer.OrdinalIgnoreCase).ToArray();
        var resolved = oldSet.Except(newSet, StringComparer.OrdinalIgnoreCase).ToArray();
        var summary = added.Length == 0 && resolved.Length == 0
            ? "No changes since last check."
            : string.Join(" and ", new[] { added.Length > 0 ? $"{added.Length} new" : null, resolved.Length > 0 ? $"{resolved.Length} resolved" : null }.Where(x => x is not null)) + " since last check.";
        return new { added, resolved, summary };
    }

    private static string? ParseDiffSummary(string? raw) =>
        JsonDefaults.ParseOrNull(raw) is JsonObject value ? value["summary"]?.ToString() : null;

    private static Dictionary<string, object?>? ComputeMetrics(string action, string output, Dictionary<string, object?> extra)
    {
        var result = new Dictionary<string, object?>();
        double? Match(string pattern)
        {
            var match = Regex.Match(output, pattern, RegexOptions.IgnoreCase);
            return match.Success && double.TryParse(match.Groups[1].Value, NumberStyles.Any, CultureInfo.InvariantCulture, out var n) ? n : null;
        }
        switch (action)
        {
            case "defender_sig_age": result["age_days"] = Match(@"(?:AgeDays|SignatureAge)\s*[:=]\s*([0-9.]+)"); break;
            case "uptime": result["uptime_days"] = Match(@"UptimeDays\s*[:=]\s*([0-9.]+)"); break;
            case "os_update_age": result["days_since_os_update"] = Match(@"DaysSince\s*[:=]\s*([0-9.]+)"); break;
            case "resource_usage":
                result["cpu_percent"] = Match(@"CPUPercent\s*[:=]\s*([0-9.]+)");
                result["mem_percent"] = Match(@"MemoryPercent\s*[:=]\s*([0-9.]+)");
                result["disk_percent"] = Match(@"DiskActivePercent\s*[:=]\s*([0-9.]+)");
                break;
            case "disk_usage_breakdown":
                foreach (var (name, pattern) in new Dictionary<string, string>
                {
                    ["total"] = @"TotalBytes\s*[:=]\s*([0-9.]+)", ["free"] = @"FreeBytes\s*[:=]\s*([0-9.]+)",
                    ["os"] = @"OSBytes\s*[:=]\s*([0-9.]+)", ["apps"] = @"AppsBytes\s*[:=]\s*([0-9.]+)",
                    ["user_files"] = @"UserBytes\s*[:=]\s*([0-9.]+)", ["other"] = @"OtherBytes\s*[:=]\s*([0-9.]+)"
                }) result[name] = Match(pattern);
                result["drive"] = Regex.Match(output, @"Drive\s*[:=]\s*(\S+)", RegexOptions.IgnoreCase).Groups[1].Value;
                break;
        }
        return result.Count == 0 || result.Values.All(x => x is null) ? null : result;
    }
}
