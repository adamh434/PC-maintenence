using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class EndpointService
{
    private readonly DatabaseService _database;
    private readonly ProcessRunner _runner;
    private readonly AppPaths _paths;

    private static readonly IReadOnlyDictionary<string, (string File, string[] Args, bool Reboot)> Remediations =
        new Dictionary<string, (string, string[], bool)>(StringComparer.OrdinalIgnoreCase)
        {
            ["enable_firewall"] = ("powershell.exe", ["-NoProfile", "-Command", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"], false),
            ["disable_rdp"] = ("powershell.exe", ["-NoProfile", "-Command", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1"], false),
            ["update_defender"] = ("powershell.exe", ["-NoProfile", "-Command", "Update-MpSignature"], false),
            ["defender_quick_scan"] = ("", [], false),
            ["enable_uac"] = ("powershell.exe", ["-NoProfile", "-Command", "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1"], true),
            ["repair_windows"] = ("powershell.exe", ["-NoProfile", "-Command", "DISM /Online /Cleanup-Image /RestoreHealth; sfc /scannow"], true),
            ["flush_dns"] = ("ipconfig.exe", ["/flushdns"], false),
            ["clear_temp"] = ("", [], false),
            ["restart_spooler"] = ("powershell.exe", ["-NoProfile", "-Command", "Restart-Service Spooler"], false),
            ["isolate_endpoint"] = ("", [], false),
            ["restore_network"] = ("", [], false)
        };

    // Quarantine group name tagging the firewall rules created below, so
    // restore_network can find and remove exactly (and only) what isolate
    // added, regardless of how many times isolate has been re-run.
    private const string QuarantineGroup = "LocalRmmQuarantine";

    public static IReadOnlyCollection<string> RemediationKeys => Remediations.Keys.ToArray();
    public static bool IsKnownRemediation(string key) => Remediations.ContainsKey(NormalizeRemediationKey(key));

    public static string NormalizeRemediationKey(string key)
    {
        var normalized = System.Text.RegularExpressions.Regex.Replace(key.Trim().ToLowerInvariant(), "[^a-z0-9]+", "_").Trim('_');
        if (normalized.StartsWith("remediation_", StringComparison.Ordinal)) normalized = normalized[12..];
        return normalized switch
        {
            "isolate" or "quarantine" or "quarantine_endpoint" or "endpoint_isolation" or
                "network_isolation" or "network_isolation_quarantine_endpoint" => "isolate_endpoint",
            "unisolate" or "unisolate_endpoint" or "remove_isolation" or "restore_endpoint_network" or
                "network_isolation_restore_network" => "restore_network",
            _ => normalized
        };
    }

    public EndpointService(DatabaseService database, ProcessRunner runner, AppPaths paths)
    {
        _database = database;
        _runner = runner;
        _paths = paths;
    }

    public async Task<JsonObject> PowerShellJsonAsync(string script, int timeoutSeconds = 60, CancellationToken cancellationToken = default)
    {
        var wrapped = $"& {{ {script} }} | ConvertTo-Json -Depth 8 -Compress";
        var result = await _runner.PowerShellAsync(wrapped, timeoutSeconds, cancellationToken);
        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.Output)) return new JsonObject();
        try
        {
            var value = JsonNode.Parse(result.Output);
            return value as JsonObject ?? new JsonObject { ["items"] = value };
        }
        catch { return new JsonObject(); }
    }

    private async Task<JsonNode?> StateAsync(string script, CancellationToken token)
    {
        var result = await _runner.PowerShellAsync($"& {{ {script} }} | ConvertTo-Json -Depth 8 -Compress", 75, token);
        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.Output)) return null;
        try { return JsonNode.Parse(result.Output); } catch { return null; }
    }

    public async Task<JsonObject> CollectDeviceSnapshotAsync(CancellationToken cancellationToken = default)
    {
        var data = new JsonObject
        {
            ["hostname"] = Environment.MachineName,
            ["platform"] = Environment.OSVersion.VersionString,
            ["os"] = "Windows",
            ["os_release"] = Environment.OSVersion.Version.Major.ToString(),
            ["os_version"] = Environment.OSVersion.Version.ToString(),
            ["architecture"] = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
            ["processor"] = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? "Unknown",
            ["current_user"] = Environment.UserName,
            ["collected_at"] = DatabaseService.UtcNow()
        };

        var hardware = await PowerShellJsonAsync("""
            $cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS; $os=Get-CimInstance Win32_OperatingSystem;
            $cpu=Get-CimInstance Win32_Processor|Select-Object -First 1; $gpu=Get-CimInstance Win32_VideoController|Select-Object -First 1;
            $net=Get-CimInstance Win32_NetworkAdapterConfiguration|Where-Object IPEnabled|Select-Object -First 1;
            $serial=$bios.SerialNumber; if($serial-match'(?i)to be filled|default string|system serial|^0+$|^$'){$serial=(Get-CimInstance Win32_ComputerSystemProduct).IdentifyingNumber}
            [pscustomobject]@{Manufacturer=$cs.Manufacturer;Model=$cs.Model;SerialNumber=$serial;Domain=$cs.Domain;CurrentUser=$cs.UserName;
              TotalRAMGB=[math]::Round($cs.TotalPhysicalMemory/1GB,1);WindowsEdition=$os.Caption;WindowsBuild=$os.BuildNumber;
              LastBoot=$os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ');CPU=$cpu.Name;GPU=$gpu.Name;
              IPAddress=($net.IPAddress|Select-Object -First 1);MACAddress=$net.MACAddress}
            """, 75, cancellationToken);
        foreach (var property in hardware) if (property.Value is not null) data[property.Key] = property.Value.DeepClone();

        await using var connection = _database.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO device_snapshots(collected_at,data_json) VALUES($at,$data)";
        command.Parameters.AddWithValue("$at", data["collected_at"]!.ToString());
        command.Parameters.AddWithValue("$data", data.ToJsonString(JsonDefaults.Options));
        await command.ExecuteNonQueryAsync(cancellationToken);
        return data;
    }

    public async Task<JsonObject> CollectStateAsync(CancellationToken cancellationToken = default)
    {
        var state = new JsonObject
        {
            ["collected_at"] = DatabaseService.UtcNow(),
            ["device"] = await CollectDeviceSnapshotAsync(cancellationToken)
        };
        if (!OperatingSystem.IsWindows())
        {
            state["collection_status"] = "unknown";
            state["collection_error"] = "Windows-only checks are unavailable on this host.";
            return state;
        }

        var checks = new Dictionary<string, string>
        {
            ["firewall"] = "Get-NetFirewallProfile|Select-Object Name,Enabled",
            ["defender"] = "Get-MpComputerStatus|Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge",
            ["bitlocker"] = "Get-BitLockerVolume|Select-Object MountPoint,ProtectionStatus,VolumeStatus",
            ["secure_boot"] = "[pscustomobject]@{Enabled=(Confirm-SecureBootUEFI -ErrorAction SilentlyContinue)}",
            ["rdp"] = "$v=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections;[pscustomobject]@{Enabled=($v-eq 0)}",
            ["last_update"] = "$h=Get-HotFix|Sort-Object InstalledOn -Descending|Select-Object -First 1;$i=$null;if($h.InstalledOn){$i=$h.InstalledOn.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}[pscustomobject]@{InstalledOn=$i;HotFixID=$h.HotFixID}",
            ["disks"] = "Get-CimInstance Win32_LogicalDisk -Filter \"DriveType=3\"|Select-Object DeviceID,@{n='FreePercent';e={[math]::Round(100*$_.FreeSpace/$_.Size,1)}}",
            ["pending_reboot"] = "$r=(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')-or(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')-or($null-ne(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue));[pscustomobject]@{Required=[bool]$r}",
            ["local_accounts"] = "Get-LocalUser|Select-Object Name,Enabled,PasswordRequired,PasswordExpires,LastLogon",
            ["local_admins"] = "Get-LocalGroupMember -Group Administrators|Select-Object Name,ObjectClass,PrincipalSource",
            ["startup"] = "Get-CimInstance Win32_StartupCommand|Select-Object Name,Command,Location,User",
            ["listening_ports"] = "Get-NetTCPConnection -State Listen|Select-Object LocalAddress,LocalPort,OwningProcess"
        };
        foreach (var (key, script) in checks) state[key] = await StateAsync(script, cancellationToken);
        state["collection_status"] = "ok";
        return state;
    }

    public async Task<List<Dictionary<string, object?>>> EvaluatePoliciesAsync(JsonObject state, CancellationToken cancellationToken = default)
    {
        await using var connection = _database.Open();
        var now = DatabaseService.UtcNow();
        await ExecuteAsync(connection, "UPDATE findings SET status='Resolved',last_seen=$now,resolved_at=$now WHERE policy_key IN (SELECT policy_key FROM policies WHERE enabled=0) AND status!='Resolved'", ("$now", now));
        var policies = await DatabaseService.QueryAsync(connection, "SELECT * FROM policies WHERE enabled=1");
        var results = new List<Dictionary<string, object?>>();
        foreach (var row in policies)
        {
            var key = row["policy_key"]!.ToString()!;
            var severity = row["severity"]!.ToString()!;
            var config = JsonDefaults.ParseOrNull(row["config_json"]?.ToString()) as JsonObject ?? new JsonObject();
            var title = string.Join(' ', key.Split('_').Select(x => char.ToUpperInvariant(x[0]) + x[1..]));
            var (status, details) = EvaluateRule(key, config, state);
            var findingKey = "policy:" + key;
            if (status == "noncompliant")
            {
                await ExecuteAsync(connection, """
                    INSERT INTO findings(finding_key,policy_key,severity,title,details,status,first_seen,last_seen)
                    VALUES($finding,$key,$severity,$title,$details,'Open',$now,$now)
                    ON CONFLICT(finding_key) DO UPDATE SET severity=excluded.severity,title=excluded.title,details=excluded.details,status='Open',last_seen=excluded.last_seen,resolved_at=NULL
                    """, ("$finding", findingKey), ("$key", key), ("$severity", severity), ("$title", title), ("$details", details), ("$now", now));
            }
            else if (status == "compliant")
                await ExecuteAsync(connection, "UPDATE findings SET status='Resolved',last_seen=$now,resolved_at=$now WHERE finding_key=$finding AND status!='Resolved'", ("$now", now), ("$finding", findingKey));
            results.Add(new Dictionary<string, object?> { ["policy_key"] = key, ["severity"] = severity, ["status"] = status, ["title"] = title, ["details"] = details });
        }
        return results;
    }

    private static (string Status, string Details) EvaluateRule(string key, JsonObject config, JsonObject state)
    {
        var nodes = AsArray(state[key switch
        {
            "firewall_required" => "firewall", "bitlocker_required" => "bitlocker", "minimum_free_disk_percent" => "disks", _ => key
        }]);
        return key switch
        {
            "firewall_required" => nodes.Count > 0 && nodes.All(x => Bool(x?["Enabled"])) ? ("compliant", "All firewall profiles enabled.") : ("noncompliant", "One or more firewall profiles are disabled."),
            "defender_required" => Bool(state["defender"]?["AntivirusEnabled"]) && Bool(state["defender"]?["RealTimeProtectionEnabled"]) ? ("compliant", "Defender protection is active.") : ("noncompliant", "Defender antivirus or real-time protection is disabled."),
            "bitlocker_required" => nodes.Count > 0 && nodes.All(x => new[] { "On", "1" }.Contains(x?["ProtectionStatus"]?.ToString(), StringComparer.OrdinalIgnoreCase)) ? ("compliant", "BitLocker protection is active.") : ("noncompliant", "One or more volumes are not protected by BitLocker."),
            "secure_boot_required" => Bool(state["secure_boot"]?["Enabled"]) ? ("compliant", "Secure Boot is enabled.") : ("noncompliant", "Secure Boot is disabled or unavailable."),
            "rdp_allowed" => !Bool(state["rdp"]?["Enabled"]) ? ("compliant", "Remote Desktop is disabled.") : ("noncompliant", "Remote Desktop is enabled."),
            "maximum_signature_age_days" => Number(state["defender"]?["AntivirusSignatureAge"]) <= Number(config["days"], 3) ? ("compliant", $"Defender signature age: {Number(state["defender"]?["AntivirusSignatureAge"])} day(s).") : ("noncompliant", $"Defender signatures exceed {Number(config["days"], 3)} days."),
            "minimum_free_disk_percent" => nodes.Count == 0 ? ("unknown", "Disk state unavailable.") : nodes.Any(x => Number(x?["FreePercent"], 100) < Number(config["percent"], 15)) ? ("noncompliant", "One or more fixed disks are below the free-space threshold.") : ("compliant", "All fixed disks meet the free-space threshold."),
            "pending_reboot" => Bool(state["pending_reboot"]?["Required"]) ? ("noncompliant", "A restart is required.") : ("compliant", "No pending restart detected."),
            "maximum_update_age_days" => UpdateAge(state["last_update"]?["InstalledOn"]?.ToString(), Number(config["days"], 30)),
            _ => ("unknown", "Could not collect the required state.")
        };
    }

    private static (string, string) UpdateAge(string? raw, double maximum)
    {
        if (!DateTime.TryParse(raw, out var installed)) return ("unknown", "Last update date unavailable.");
        var age = (DateTime.UtcNow - installed.ToUniversalTime()).Days;
        return age <= maximum ? ("compliant", $"Last installed Windows update was {age} day(s) ago.") : ("noncompliant", $"Last installed Windows update was {age} day(s) ago.");
    }

    public async Task<object> OverviewAsync()
    {
        await using var connection = _database.Open();
        var latest = (await DatabaseService.QueryAsync(connection, "SELECT data_json FROM device_snapshots ORDER BY id DESC LIMIT 1")).FirstOrDefault();
        var findings = await DatabaseService.QueryAsync(connection, "SELECT * FROM findings ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,last_seen DESC");
        var policies = await DatabaseService.QueryAsync(connection, "SELECT * FROM policies ORDER BY policy_key");
        var remediations = await DatabaseService.QueryAsync(connection, "SELECT * FROM remediations ORDER BY id DESC LIMIT 20");
        return new { device = JsonDefaults.ParseOrNull(latest?.GetValueOrDefault("data_json")?.ToString()), findings, policies, remediations };
    }

    public async Task<object> ProfilesAsync()
    {
        await using var connection = _database.Open();
        var profiles = await DatabaseService.QueryAsync(connection, "SELECT id,name,created_at,updated_at,rules_json FROM policy_profiles ORDER BY name");
        foreach (var profile in profiles)
        {
            profile["rules"] = JsonDefaults.ParseOrNull(profile["rules_json"]?.ToString());
            profile.Remove("rules_json");
        }
        var assigned = await DatabaseService.ScalarAsync(connection, "SELECT profile_id FROM device_policy_assignments WHERE device_id='local'");
        return new { profiles, assigned_profile_id = assigned };
    }

    public async Task<(int Status, object Body)> CreateProfileAsync(JsonElement data)
    {
        var name = data.TryGetProperty("name", out var n) ? (n.GetString() ?? "").Trim() : "";
        if (name.Length == 0) return (400, new { error = "Policy name is required" });
        if (name.Length > 80) name = name[..80];
        await using var connection = _database.Open();
        var rules = await DatabaseService.QueryAsync(connection, "SELECT * FROM policies ORDER BY policy_key");
        try
        {
            await ExecuteAsync(connection, "INSERT INTO policy_profiles(name,created_at,updated_at,rules_json) VALUES($name,$now,$now,$rules)",
                ("$name", name), ("$now", DatabaseService.UtcNow()), ("$rules", JsonSerializer.Serialize(rules, JsonDefaults.Options)));
        }
        catch (SqliteException e) when (e.SqliteErrorCode == 19) { return (409, new { error = "A policy with that name already exists" }); }
        var id = await DatabaseService.ScalarAsync(connection, "SELECT last_insert_rowid()");
        return (200, new { id, name, rules });
    }

    public async Task<(int Status, object Body)> UpdateProfileAsync(long id, JsonElement data)
    {
        if (!data.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array) return (400, new { error = "Rules must be a list" });
        await using var connection = _database.Open();
        if (await DatabaseService.ScalarAsync(connection, "SELECT 1 FROM policy_profiles WHERE id=$id", ("$id", id)) is null) return (404, new { error = "Unknown policy profile" });
        await ExecuteAsync(connection, "UPDATE policy_profiles SET rules_json=$rules,updated_at=$now WHERE id=$id", ("$rules", rules.GetRawText()), ("$now", DatabaseService.UtcNow()), ("$id", id));
        if (await DatabaseService.ScalarAsync(connection, "SELECT 1 FROM device_policy_assignments WHERE device_id='local' AND profile_id=$id", ("$id", id)) is not null)
            await ApplyRulesAsync(connection, rules);
        return (200, new { ok = true });
    }

    public async Task<(int Status, object Body)> DeleteProfileAsync(long id)
    {
        await using var connection = _database.Open();
        var name = await DatabaseService.ScalarAsync(connection, "SELECT name FROM policy_profiles WHERE id=$id", ("$id", id));
        if (name is null) return (404, new { error = "Unknown policy profile" });
        await ExecuteAsync(connection, "DELETE FROM device_policy_assignments WHERE profile_id=$id; DELETE FROM policy_profiles WHERE id=$id", ("$id", id));
        return (200, new { ok = true, name });
    }

    public async Task<(int Status, object Body)> AssignProfileAsync(JsonElement data)
    {
        var id = data.TryGetProperty("profile_id", out var p) && p.TryGetInt64(out var n) ? n : 0;
        await using var connection = _database.Open();
        var rules = await DatabaseService.ScalarAsync(connection, "SELECT rules_json FROM policy_profiles WHERE id=$id", ("$id", id));
        if (rules is null) return (404, new { error = "Unknown policy profile" });
        await ExecuteAsync(connection, "INSERT INTO device_policy_assignments(device_id,profile_id,assigned_at) VALUES('local',$id,$now) ON CONFLICT(device_id) DO UPDATE SET profile_id=excluded.profile_id,assigned_at=excluded.assigned_at", ("$id", id), ("$now", DatabaseService.UtcNow()));
        using var document = JsonDocument.Parse(rules.ToString()!);
        await ApplyRulesAsync(connection, document.RootElement);
        return (200, new { ok = true });
    }

    public async Task<(int Status, object Body)> UpdatePolicyAsync(JsonElement data)
    {
        var key = data.TryGetProperty("policy_key", out var keyNode) ? keyNode.GetString() ?? "" : "";
        if (!System.Text.RegularExpressions.Regex.IsMatch(key, "^[a-z0-9_]{2,64}$")) return (400, new { error = "Invalid policy key" });
        await using var connection = _database.Open();
        var row = (await DatabaseService.QueryAsync(connection, "SELECT * FROM policies WHERE policy_key=$key", ("$key", key))).FirstOrDefault();
        if (row is null) return (404, new { error = "Unknown policy" });
        var enabled = data.TryGetProperty("enabled", out var e) ? e.GetBoolean() : Convert.ToInt32(row["enabled"]) != 0;
        var severity = data.TryGetProperty("severity", out var s) ? s.GetString() ?? "medium" : row["severity"]!.ToString()!;
        if (!new[] { "low", "medium", "high", "critical" }.Contains(severity)) return (400, new { error = "Invalid severity" });
        var config = data.TryGetProperty("config", out var c) ? c.GetRawText() : row["config_json"]?.ToString() ?? "{}";
        await ExecuteAsync(connection, "UPDATE policies SET enabled=$enabled,severity=$severity,config_json=$config WHERE policy_key=$key",
            ("$enabled", enabled ? 1 : 0), ("$severity", severity), ("$config", config), ("$key", key));
        if (!enabled) await ExecuteAsync(connection, "UPDATE findings SET status='Resolved',last_seen=$now,resolved_at=$now WHERE finding_key=$finding AND status!='Resolved'",
            ("$now", DatabaseService.UtcNow()), ("$finding", "policy:" + key));
        return (200, new { ok = true, enabled });
    }

    public async Task<(int Status, object Body)> SetFindingStatusAsync(long id, JsonElement data)
    {
        var status = data.TryGetProperty("status", out var s) ? s.GetString() : null;
        if (!new[] { "Open", "Acknowledged", "Ignored", "Resolved" }.Contains(status)) return (400, new { error = "Invalid status" });
        await using var connection = _database.Open();
        await ExecuteAsync(connection, "UPDATE findings SET status=$status WHERE id=$id", ("$status", status), ("$id", id));
        return (200, new { ok = true });
    }

    public async Task<object> RemediateAsync(string actionKey, long? findingId, CancellationToken cancellationToken = default)
    {
        actionKey = NormalizeRemediationKey(actionKey);
        if (!Remediations.TryGetValue(actionKey, out var remediation)) throw new ArgumentException("Unknown remediation");
        await using var connection = _database.Open();
        await ExecuteAsync(connection, "INSERT INTO remediations(finding_id,action_key,started_at,reboot_required) VALUES($finding,$action,$start,$reboot)",
            ("$finding", findingId), ("$action", actionKey), ("$start", DatabaseService.UtcNow()), ("$reboot", remediation.Reboot ? 1 : 0));
        var id = Convert.ToInt64(await DatabaseService.ScalarAsync(connection, "SELECT last_insert_rowid()"));
        ProcessResult result = actionKey switch
        {
            "clear_temp" => ClearTemp(),
            "defender_quick_scan" => await _runner.PowerShellAsync(ActionCatalog.DefenderQuickScanScript, 900, cancellationToken),
            "isolate_endpoint" => await RunQuarantineScriptAsync(isolate: true, cancellationToken),
            "restore_network" => await RunQuarantineScriptAsync(isolate: false, cancellationToken),
            _ => await _runner.RunAsync(remediation.File, remediation.Args, 900, cancellationToken)
        };
        var status = result.ExitCode == 0 ? "ok" : "error";
        var output = result.Output.Length > 12_000 ? result.Output[^12_000..] : result.Output;
        await ExecuteAsync(connection, "UPDATE remediations SET finished_at=$done,result=$result,exit_code=$code,output=$output WHERE id=$id",
            ("$done", DatabaseService.UtcNow()), ("$result", status), ("$code", result.ExitCode), ("$output", output), ("$id", id));
        return new { id, result = status, exit_code = result.ExitCode, output = result.Output, reboot_required = remediation.Reboot };
    }

    public object ScriptCatalog() => Remediations.Select(x => new
    {
        key = x.Key,
        label = x.Key switch
        {
            "enable_firewall" => "Firewall: Enable All Profiles",
            "isolate_endpoint" => "Network Isolation: Quarantine Endpoint",
            "restore_network" => "Network Isolation: Restore Network",
            _ => x.Key.Replace('_', ' ')
        },
        description = x.Key switch
        {
            "enable_firewall" => "Turns on Windows Firewall for the Domain, Private, and Public profiles.",
            "isolate_endpoint" => "Locks the firewall down to this agent's connection to the controller only, blocking all other inbound and outbound traffic. Use on a suspected-compromised endpoint.",
            "restore_network" => "Removes quarantine mode and restores normal firewall rules.",
            _ => x.Key.Replace('_', ' ')
        },
        requires_admin = x.Key is not ("flush_dns" or "clear_temp"),
        reboot_possible = x.Value.Reboot
    });

    public async Task<EndpointReport> ReportAsync(CancellationToken cancellationToken = default)
    {
        var state = await CollectStateAsync(cancellationToken);
        var policies = await EvaluatePoliciesAsync(state, cancellationToken);
        await using var connection = _database.Open();
        var findings = await DatabaseService.QueryAsync(connection, "SELECT * FROM findings ORDER BY last_seen DESC");
        var remediations = await DatabaseService.QueryAsync(connection, "SELECT * FROM remediations ORDER BY id DESC LIMIT 100");
        return new EndpointReport(DatabaseService.UtcNow(), state, policies, findings, remediations);
    }

    public async Task<string> CreateSupportBundleAsync(CancellationToken cancellationToken = default)
    {
        var state = await CollectStateAsync(cancellationToken);
        var policies = await EvaluatePoliciesAsync(state, cancellationToken);
        var path = Path.Combine(Path.GetTempPath(), $"endpoint-support-{Guid.NewGuid():N}.zip");
        using var archive = ZipFile.Open(path, ZipArchiveMode.Create);
        WriteEntry(archive, "endpoint-state.json", state.ToJsonString(JsonDefaults.Pretty));
        WriteEntry(archive, "compliance.json", JsonSerializer.Serialize(policies, JsonDefaults.Pretty));
        if (File.Exists(_paths.Database)) archive.CreateEntryFromFile(_paths.Database, "history.db", CompressionLevel.Fastest);
        foreach (var log in Directory.EnumerateFiles(_paths.Logs).OrderByDescending(File.GetLastWriteTimeUtc).Take(20))
            archive.CreateEntryFromFile(log, "logs/" + Path.GetFileName(log), CompressionLevel.Fastest);
        return path;
    }

    private static void WriteEntry(ZipArchive archive, string name, string value)
    {
        var entry = archive.CreateEntry(name, CompressionLevel.Fastest);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(value);
    }

    // Network isolation / quarantine: locks the endpoint down to
    // controller-only traffic instead of allow-listing the controller's
    // address (which would need a DNS lookup that quarantine itself could
    // then block). Windows Firewall always exempts loopback traffic, so the
    // local named pipe/dashboard on this machine is unaffected either way.
    // Scoping the allow rule to this running process's own executable means
    // the only network traffic ever permitted through is whatever this
    // agent initiates or receives — i.e. its polling connection to the
    // controller — with no dependency on the controller's current address.
    private async Task<ProcessResult> RunQuarantineScriptAsync(bool isolate, CancellationToken cancellationToken)
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
            return new ProcessResult(-1, "[Error] Could not determine this agent's executable path.");
        var statePath = Path.Combine(_paths.Root, "firewall-quarantine-state.json");

        var scriptTemplate = isolate
            ? """
               $ErrorActionPreference='Stop'
               $exe='__LOCALRMM_EXE_PATH__'
               $statePath='__LOCALRMM_STATE_PATH__'
               if(!(Test-Path -LiteralPath $statePath)){
                 Get-NetFirewallProfile | Select-Object Name,
                   @{n='Enabled';e={[string]$_.Enabled}},
                   @{n='DefaultInboundAction';e={[string]$_.DefaultInboundAction}},
                   @{n='DefaultOutboundAction';e={[string]$_.DefaultOutboundAction}} |
                   ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $statePath -Encoding UTF8
               }
               Remove-NetFirewallRule -Group '__LOCALRMM_QUARANTINE_GROUP__' -ErrorAction SilentlyContinue
               New-NetFirewallRule -DisplayName 'LocalRmm Quarantine - Allow Controller (Out)' -Group '__LOCALRMM_QUARANTINE_GROUP__' -Direction Outbound -Action Allow -Program $exe -Profile Any | Out-Null
               New-NetFirewallRule -DisplayName 'LocalRmm Quarantine - Allow Controller (In)' -Group '__LOCALRMM_QUARANTINE_GROUP__' -Direction Inbound -Action Allow -Program $exe -Profile Any | Out-Null
               Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Block -Enabled True
               'Endpoint isolated: all network traffic is blocked except this agent''s connection to the controller.'
               """
            : """
               $ErrorActionPreference='Stop'
               $statePath='__LOCALRMM_STATE_PATH__'
               $restored=$false
               if(Test-Path -LiteralPath $statePath){
                 $saved=@(Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json)
                 foreach($profile in $saved){
                   Set-NetFirewallProfile -Profile $profile.Name -Enabled $profile.Enabled `
                     -DefaultInboundAction $profile.DefaultInboundAction -DefaultOutboundAction $profile.DefaultOutboundAction
                 }
                 Remove-Item -LiteralPath $statePath -Force
                 $restored=$true
               }
               if(!$restored){
                 # Safe fallback for endpoints isolated by older agent builds: Windows'
                 # normal secure posture is inbound blocked and outbound allowed.
                 Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow -Enabled True
               }
               Remove-NetFirewallRule -Group '__LOCALRMM_QUARANTINE_GROUP__' -ErrorAction SilentlyContinue
               if($restored){'Network isolation removed: the previous firewall profile settings were restored.'}
               else{'Network isolation removed: safe firewall defaults restored (inbound blocked, outbound allowed).'}
               """;
        var script = scriptTemplate
            .Replace("__LOCALRMM_EXE_PATH__", PsQuote(exePath), StringComparison.Ordinal)
            .Replace("__LOCALRMM_STATE_PATH__", PsQuote(statePath), StringComparison.Ordinal)
            .Replace("__LOCALRMM_QUARANTINE_GROUP__", QuarantineGroup, StringComparison.Ordinal);
        return await _runner.PowerShellAsync(script, 60, cancellationToken);
    }

    private static string PsQuote(string value) => value.Replace("'", "''");

    private static ProcessResult ClearTemp()
    {
        var removed = 0; var skipped = 0; var errors = new List<string>(); var directory = Path.GetTempPath();
        foreach (var entry in Directory.EnumerateFileSystemEntries(directory).ToArray())
        {
            try
            {
                if (Directory.Exists(entry)) Directory.Delete(entry, true); else File.Delete(entry);
                removed++;
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception e) { skipped++; if (errors.Count < 5) errors.Add($"{Path.GetFileName(entry)}: {e.Message}"); }
        }
        var output = $"Temp folder: {directory}{Environment.NewLine}Removed {removed} item(s); skipped {skipped} item(s).";
        if (errors.Count > 0) output += Environment.NewLine + "Skipped items (usually files currently in use):" + Environment.NewLine + string.Join(Environment.NewLine, errors.Select(x => "- " + x));
        return new ProcessResult(0, output);
    }

    private static async Task ApplyRulesAsync(SqliteConnection connection, JsonElement rules)
    {
        foreach (var rule in rules.EnumerateArray())
        {
            var key = rule.TryGetProperty("policy_key", out var k) ? k.GetString() : null;
            if (string.IsNullOrWhiteSpace(key)) continue;
            var enabled = rule.TryGetProperty("enabled", out var e) && (e.ValueKind == JsonValueKind.True || e.ValueKind == JsonValueKind.Number && e.GetInt32() != 0);
            var severity = rule.TryGetProperty("severity", out var s) ? s.GetString() ?? "medium" : "medium";
            if (!new[] { "low", "medium", "high", "critical" }.Contains(severity)) severity = "medium";
            var config = rule.TryGetProperty("config_json", out var c) ? c.ValueKind == JsonValueKind.String ? c.GetString() ?? "{}" : c.GetRawText() : "{}";
            await ExecuteAsync(connection, "UPDATE policies SET enabled=$enabled,severity=$severity,config_json=$config WHERE policy_key=$key",
                ("$enabled", enabled ? 1 : 0), ("$severity", severity), ("$config", config), ("$key", key));
            if (!enabled) await ExecuteAsync(connection, "UPDATE findings SET status='Resolved',last_seen=$now,resolved_at=$now WHERE finding_key=$finding AND status!='Resolved'", ("$now", DatabaseService.UtcNow()), ("$finding", "policy:" + key));
        }
    }

    public static async Task ExecuteAsync(SqliteConnection connection, string sql, params (string, object?)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        await command.ExecuteNonQueryAsync();
    }

    private static JsonArray AsArray(JsonNode? node) => node switch { JsonArray array => array, null => [], _ => [node] };
    private static bool Bool(JsonNode? node) => bool.TryParse(node?.ToString(), out var value) ? value : node?.ToString() == "1";
    private static double Number(JsonNode? node, double fallback = 0) => double.TryParse(node?.ToString(), out var value) ? value : fallback;
}
