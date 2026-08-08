using System.Text.RegularExpressions;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class CheckService
{
    private readonly ProcessRunner _runner;
    private readonly SettingsService _settings;
    private readonly NativeWindowsCheckService _native;

    public CheckService(ProcessRunner runner, SettingsService settings, NativeWindowsCheckService native)
    {
        _runner = runner;
        _settings = settings;
        _native = native;
    }

    public async Task<ActionResult> RunAsync(string key, CancellationToken cancellationToken = default)
    {
        if (key == "disk") return await DiskSpaceAsync(cancellationToken);
        if (key == "os_updates") key = "os_updates_detailed";
        if (key == "app_updates") key = "app_updates_check";
        if (key == "defender") key = "defender_status";
        if (_native.CanHandle(key)) return await _native.RunAsync(key, cancellationToken);
        if (!ActionCatalog.Actions.TryGetValue(key, out var definition))
            throw new ArgumentException("Unknown action.", nameof(key));

        ProcessResult process;
        if (definition.IsPowerShell)
            process = await _runner.PowerShellAsync(definition.Command, definition.TimeoutSeconds, cancellationToken);
        else
        {
            var split = definition.Command.Split('|', 2);
            var args = split.Length == 2 ? SplitArguments(split[1]) : Array.Empty<string>();
            process = split[0].Equals("winget", StringComparison.OrdinalIgnoreCase)
                ? await _runner.RunWingetAsync(args, definition.TimeoutSeconds, cancellationToken)
                : await _runner.RunAsync(split[0], args, definition.TimeoutSeconds, cancellationToken);
        }
        var items = ParseItems(process.Output, definition.Parser);
        var (status, detail) = Classify(definition.Classifier, process.Output, process.ExitCode);
        return new ActionResult
        {
            Output = process.Output,
            Extra = new Dictionary<string, object?>
            {
                ["status"] = status, ["detail"] = detail, ["items"] = items
            }
        };
    }

    public async Task<ActionResult> DiskSpaceAsync(CancellationToken cancellationToken = default)
    {
        var settings = await _settings.LoadAsync(cancellationToken);
        var items = new List<object>();
        var lines = new List<string>();
        var low = false;
        foreach (var drive in DriveInfo.GetDrives().Where(x => x.DriveType == DriveType.Fixed && x.IsReady))
        {
            var percent = drive.TotalSize == 0 ? 0 : 100.0 * drive.AvailableFreeSpace / drive.TotalSize;
            var status = percent < settings.DiskThresholdPercent ? "warn" : "ok";
            low |= status == "warn";
            var text = $"Drive {drive.Name.TrimEnd('\\')} — {percent:F1}% free ({drive.AvailableFreeSpace / 1_073_741_824d:F1} GB of {drive.TotalSize / 1_073_741_824d:F1} GB)";
            lines.Add(text);
            items.Add(new { text, status });
        }
        if (lines.Count == 0) lines.Add("No fixed drives were found.");
        return new ActionResult
        {
            Output = string.Join(Environment.NewLine, lines),
            Extra = new Dictionary<string, object?>
            {
                ["status"] = low ? "warn" : "ok", ["detail"] = low ? "Low on one or more drives" : "OK", ["items"] = items
            }
        };
    }

    public async Task<(string Output, List<Dictionary<string, string>> Apps)> ListAppsAsync(CancellationToken cancellationToken = default)
    {
        var result = await _runner.RunWingetAsync(["list", "--accept-source-agreements"], 180, cancellationToken);
        var apps = new List<Dictionary<string, string>>();
        foreach (var line in result.Output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Name ") || line.All(c => c == '-' || char.IsWhiteSpace(c))) continue;
            var columns = Regex.Split(line.TrimEnd(), @"\s{2,}");
            if (columns.Length < 2) continue;
            apps.Add(new Dictionary<string, string> { ["name"] = columns[0], ["id"] = columns[1] });
        }
        return (result.Output, apps);
    }

    public static List<object> ParseItems(string output, string parser)
    {
        var lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim()).Where(x => x.Length > 0 && !Regex.IsMatch(x, @"^-{3,}$")).ToList();
        if (parser == "records")
        {
            return output.Split(["\r\n\r\n", "\n\n"], StringSplitOptions.RemoveEmptyEntries)
                .Select(x => (object)new { text = Regex.Replace(x.Trim(), @"\s*\r?\n\s*", " · ") }).ToList();
        }
        return lines.Select(x => (object)new { text = x }).ToList();
    }

    private static (string Status, string Detail) Classify(string? classifier, string output, int exitCode)
    {
        if (exitCode != 0 || output.Contains("[Error]", StringComparison.OrdinalIgnoreCase)) return ("error", "Command failed — see full output");
        bool Has(string value) => output.Contains(value, StringComparison.OrdinalIgnoreCase);
        return classifier switch
        {
            "updates" => Has("No pending OS updates") ? ("ok", "Up to date") : ("warn", "Updates pending"),
            "app_updates" => Has("No installed package found matching input criteria") || Has("No applicable upgrade found") || Has("No available upgrade found")
                ? ("ok", "Applications are current") : ("warn", "Application updates available"),
            "defender" => Has("RealTimeProtectionEnabled : True") || Has("RealTimeProtectionEnabled=True") ? ("ok", "Enabled") : ("error", "Protection may be disabled"),
            "defender_scan" => Has("no threats found") ? ("ok", "No threats found") : Has("threat detection(s) found") ? ("warn", FirstLine(output)) : ("ok", "Scan completed"),
            "signature" => Number(output, @"AgeDays\s*[=:]\s*(\d+)") is var age && age >= 7 ? ("error", $"Signatures are {age} days old") : age >= 3 ? ("warn", $"Signatures are {age} days old") : ("ok", "Signatures current"),
            "firewall" => Has("False") ? ("error", "One or more profiles disabled") : ("ok", "All profiles enabled"),
            "isolation" => Has("Isolated=True") ? ("warn", "Endpoint is network-isolated (quarantine mode)") : ("ok", "Not isolated"),
            "secureboot" => Has("SecureBoot=False") || Has("TpmReady=False") ? ("warn", "Secure Boot or TPM is unavailable") : ("ok", "Ready"),
            "uac" => Has("EnableLUA=0") ? ("error", "UAC is disabled") : ("ok", "UAC enabled"),
            "rdp" => Has("RDPEnabled=True") ? ("warn", "Remote Desktop enabled") : ("ok", "Remote Desktop disabled"),
            "wu" => Has("StartType=Disabled") ? ("error", "Windows Update service disabled") : ("ok", "Service configured"),
            "reboot" => Has("Required=True") ? ("warn", "Restart required") : ("ok", "No restart pending"),
            "smb1" => Has("Enabled") ? ("error", "SMBv1 enabled") : ("ok", "SMBv1 disabled"),
            "remote" => string.IsNullOrWhiteSpace(output) ? ("ok", "No known tools running") : ("warn", "Remote-access process detected"),
            "events" or "crash" => string.IsNullOrWhiteSpace(output) ? ("ok", "No recent events") : ("warn", "Recent errors found"),
            "uptime" => Number(output, @"UptimeDays\s*[=:]\s*([0-9.]+)") is var uptime && uptime >= 30 ? ("warn", $"Uptime is {uptime:F1} days") : ("ok", "Uptime normal"),
            "updateage" => Number(output, @"DaysSince\s*[=:]\s*(\d+)") is var days && days >= 90 ? ("error", $"Last update was {days:F0} days ago") : days >= 30 ? ("warn", $"Last update was {days:F0} days ago") : ("ok", "Recently updated"),
            "win11" => Has("=False") ? ("warn", "One or more requirements not met") : ("ok", "Requirements appear satisfied"),
            _ => Regex.IsMatch(output, @"warning|disabled|unhealthy|pending", RegexOptions.IgnoreCase) ? ("warn", FirstLine(output)) : ("ok", FirstLine(output))
        };
    }

    private static double Number(string output, string pattern) =>
        double.TryParse(Regex.Match(output, pattern, RegexOptions.IgnoreCase).Groups[1].Value, out var value) ? value : 0;

    private static string FirstLine(string output) =>
        output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "Completed.";

    private static string[] SplitArguments(string value) =>
        value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
