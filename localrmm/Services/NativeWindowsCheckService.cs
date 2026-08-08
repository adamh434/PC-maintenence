using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices.AccountManagement;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Win32;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class NativeWindowsCheckService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(12) };

    private static readonly HashSet<string> Supported = new(StringComparer.OrdinalIgnoreCase)
    {
        "os_updates_detailed", "startup_programs", "running_services", "top_processes", "disk_usage_breakdown",
        "defender_status", "defender_sig_age", "firewall_status", "bitlocker_status", "secureboot_tpm",
        "uac_status", "rdp_status", "wu_service", "pending_reboot_check", "network_ports", "event_log_errors",
        "local_admins", "uptime", "os_update_age", "resource_usage", "hwid_info", "cpu_info", "ram_info",
        "gpu_info", "bios_info", "battery_health", "usb_devices", "network_adapters", "ip_config", "public_ip",
        "proxy_config", "domain_status", "local_accounts_audit", "installed_av_products", "network_shares",
        "remote_access_tools", "browser_versions", "crash_history", "page_file_info", "printers_info", "win11_readiness"
    };

    public bool CanHandle(string key) => OperatingSystem.IsWindows() && Supported.Contains(key);

    public async Task<ActionResult> RunAsync(string key, CancellationToken token = default)
    {
        try { return await RunCoreAsync(key, token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception exception) { return Failure(exception); }
    }

    private static Task<ActionResult> RunCoreAsync(string key, CancellationToken token) => key switch
    {
        "os_updates_detailed" => OsUpdatesAsync(token),
        "startup_programs" => Task.FromResult(StartupPrograms()),
        "running_services" => Task.FromResult(RunningServices()),
        "top_processes" => Task.FromResult(TopProcesses()),
        "disk_usage_breakdown" => DiskUsageAsync(token),
        "defender_status" => Task.FromResult(DefenderStatus()),
        "defender_sig_age" => Task.FromResult(DefenderSignatureAge()),
        "firewall_status" => Task.FromResult(FirewallStatus()),
        "bitlocker_status" => Task.FromResult(BitLockerStatus()),
        "secureboot_tpm" => Task.FromResult(SecureBootAndTpm()),
        "uac_status" => Task.FromResult(UacStatus()),
        "rdp_status" => Task.FromResult(RdpStatus()),
        "wu_service" => Task.FromResult(WindowsUpdateService()),
        "pending_reboot_check" => Task.FromResult(PendingReboot()),
        "network_ports" => Task.FromResult(NetworkPorts()),
        "event_log_errors" => Task.FromResult(ReadEvents(false)),
        "local_admins" => Task.FromResult(LocalAdministrators()),
        "uptime" => Task.FromResult(Uptime()),
        "os_update_age" => Task.FromResult(OsUpdateAge()),
        "resource_usage" => ResourceUsageAsync(token),
        "hwid_info" => Task.FromResult(HardwareIdentity()),
        "cpu_info" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,VirtualizationFirmwareEnabled FROM Win32_Processor", ["Name", "Manufacturer", "NumberOfCores", "NumberOfLogicalProcessors", "MaxClockSpeed", "VirtualizationFirmwareEnabled"])),
        "ram_info" => Task.FromResult(RamInfo()),
        "gpu_info" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Name,DriverVersion,AdapterRAM,VideoProcessor FROM Win32_VideoController", ["Name", "DriverVersion", "AdapterRAM", "VideoProcessor"])),
        "bios_info" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber FROM Win32_BIOS", ["Manufacturer", "SMBIOSBIOSVersion", "ReleaseDate", "SerialNumber"])),
        "battery_health" => Task.FromResult(BatteryInfo()),
        "usb_devices" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Status,PNPClass,Name,DeviceID FROM Win32_PnPEntity WHERE PNPDeviceID LIKE 'USB%'", ["Status", "PNPClass", "Name", "DeviceID"])),
        "network_adapters" => Task.FromResult(NetworkAdapters()),
        "ip_config" => Task.FromResult(IpConfiguration()),
        "public_ip" => PublicIpAsync(token),
        "proxy_config" => Task.FromResult(ProxyConfiguration()),
        "domain_status" => Task.FromResult(DomainStatus()),
        "local_accounts_audit" => Task.FromResult(LocalAccounts()),
        "installed_av_products" => Task.FromResult(WmiResult("root\\SecurityCenter2", "SELECT displayName,pathToSignedProductExe,productState FROM AntivirusProduct", ["displayName", "pathToSignedProductExe", "productState"])),
        "network_shares" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Name,Path,Description,Type FROM Win32_Share", ["Name", "Path", "Description", "Type"])),
        "remote_access_tools" => Task.FromResult(RemoteAccessTools()),
        "browser_versions" => Task.FromResult(BrowserVersions()),
        "crash_history" => Task.FromResult(ReadEvents(true)),
        "page_file_info" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile FROM Win32_PageFileUsage", ["Name", "AllocatedBaseSize", "CurrentUsage", "PeakUsage", "TempPageFile"])),
        "printers_info" => Task.FromResult(WmiResult("root\\CIMV2", "SELECT Name,DriverName,PortName,PrinterStatus,Default,Shared FROM Win32_Printer", ["Name", "DriverName", "PortName", "PrinterStatus", "Default", "Shared"])),
        "win11_readiness" => Task.FromResult(Windows11Readiness()),
        _ => throw new ArgumentException("The native check is not supported.", nameof(key))
    };

    private static ActionResult Result(IEnumerable<string> lines, string status = "ok", string? detail = null)
    {
        var values = lines.Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        if (values.Count == 0) values.Add("No data returned.");
        return new ActionResult
        {
            Output = string.Join(Environment.NewLine, values),
            Extra = new Dictionary<string, object?>
            {
                ["status"] = status,
                ["detail"] = detail ?? values[0],
                ["items"] = values.Select(x => new { text = x }).ToArray(),
                ["collector"] = "native"
            }
        };
    }

    private static ActionResult Failure(Exception exception) => Result([$"[Error] {exception.Message}"], "error", exception.Message);

    private static async Task<ActionResult> OsUpdatesAsync(CancellationToken token)
    {
        try
        {
            return await Task.Run(() =>
            {
                Type? sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                if (sessionType is null) return Result(["[Error] Windows Update Agent is unavailable."], "error");
                object? sessionObject = null;
                object? searcherObject = null;
                object? resultObject = null;
                try
                {
                    sessionObject = Activator.CreateInstance(sessionType);
                    dynamic session = sessionObject!;
                    searcherObject = session.CreateUpdateSearcher();
                    dynamic searcher = searcherObject;
                    resultObject = searcher.Search("IsInstalled=0 and IsHidden=0");
                    dynamic search = resultObject;
                    var lines = new List<string>();
                    for (var i = 0; i < (int)search.Updates.Count; i++) lines.Add((string)search.Updates.Item(i).Title);
                    return lines.Count == 0 ? Result(["No pending OS updates found."], "ok", "Up to date") : Result(lines, "warn", $"{lines.Count} update(s) pending");
                }
                finally
                {
                    ReleaseCom(resultObject); ReleaseCom(searcherObject); ReleaseCom(sessionObject);
                }
            }, token);
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult RunningServices()
    {
        try
        {
            var controllers = System.ServiceProcess.ServiceController.GetServices();
            var lines = controllers
                .OrderBy(x => x.Status).ThenBy(x => x.DisplayName)
                .Select(x => $"{x.Status,-12} {x.ServiceName} · {x.DisplayName}").ToList();
            foreach (var controller in controllers) controller.Dispose();
            return Result(lines, "ok", $"{lines.Count} services found");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult TopProcesses()
    {
        try
        {
            var rows = new List<(string Name, int Id, double Cpu, double Memory)>();
            foreach (var process in Process.GetProcesses())
            {
                using (process)
                {
                    try { rows.Add((process.ProcessName, process.Id, process.TotalProcessorTime.TotalSeconds, process.WorkingSet64 / 1_048_576d)); }
                    catch { }
                }
            }
            var lines = rows.OrderByDescending(x => x.Cpu).Take(20).Select(x => $"{x.Name} · PID {x.Id} · CPU {x.Cpu:F1}s · RAM {x.Memory:F1} MB");
            return Result(lines, "ok", "Top processes collected");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult StartupPrograms()
    {
        try
        {
            var lines = new List<string>();
            ReadRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Machine", lines);
            ReadRunKey(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Machine (32-bit)", lines);
            ReadLoadedUserRunKeys(lines);
            return Result(lines, "ok", $"{lines.Count} startup entries found");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static void ReadRunKey(RegistryKey hive, string path, string location, List<string> output)
    {
        using var key = hive.OpenSubKey(path);
        if (key is null) return;
        foreach (var name in key.GetValueNames()) output.Add($"{name} · {location} · {key.GetValue(name)}");
    }

    private static void ReadLoadedUserRunKeys(List<string> output)
    {
        foreach (var sid in Registry.Users.GetSubKeyNames().Where(IsUserSid))
            ReadRunKey(Registry.Users, $@"{sid}\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", $"User {sid}", output);

        if (!WindowsServiceHelpers.IsWindowsService())
            ReadRunKey(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Current user", output);
    }

    private static bool IsUserSid(string value) =>
        value.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) &&
        !value.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase);

    private static async Task<ActionResult> DiskUsageAsync(CancellationToken token)
    {
        try
        {
            return await Task.Run(() =>
            {
                var root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!;
                var drive = new DriveInfo(root);
                long os = FolderBytes(Environment.GetFolderPath(Environment.SpecialFolder.Windows), token);
                long apps = FolderBytes(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), token) + FolderBytes(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), token);
                long users = FolderBytes(Path.Combine(root, "Users"), token);
                long used = drive.TotalSize - drive.AvailableFreeSpace;
                long other = Math.Max(0, used - os - apps - users);
                return Result([
                    $"Drive={drive.Name.TrimEnd('\\')}", $"TotalBytes={drive.TotalSize}", $"FreeBytes={drive.AvailableFreeSpace}",
                    $"OSBytes={os}", $"AppsBytes={apps}", $"UserBytes={users}", $"OtherBytes={other}"
                ], "ok", "Disk usage breakdown collected");
            }, token);
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static long FolderBytes(string? root, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) return 0;
        long total = 0;
        var pending = new Stack<string>(); pending.Push(root);
        while (pending.Count > 0)
        {
            token.ThrowIfCancellationRequested();
            var current = pending.Pop();
            try
            {
                foreach (var file in Directory.EnumerateFiles(current)) try { total += new FileInfo(file).Length; } catch { }
                foreach (var directory in Directory.EnumerateDirectories(current))
                {
                    try { if ((new DirectoryInfo(directory).Attributes & FileAttributes.ReparsePoint) == 0) pending.Push(directory); } catch { }
                }
            }
            catch { }
        }
        return total;
    }

    private static ActionResult UacStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            var enabled = Convert.ToInt32(key?.GetValue("EnableLUA", 0)) != 0;
            var consent = Convert.ToInt32(key?.GetValue("ConsentPromptBehaviorAdmin", -1));
            var secure = Convert.ToInt32(key?.GetValue("PromptOnSecureDesktop", 0)) != 0;
            return Result([$"EnableLUA={(enabled ? 1 : 0)}", $"ConsentPromptBehaviorAdmin={consent}", $"PromptOnSecureDesktop={(secure ? 1 : 0)}"], enabled ? "ok" : "error", enabled ? "UAC enabled" : "UAC disabled");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult RdpStatus()
    {
        try
        {
            using var terminal = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server");
            using var rdp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            var enabled = Convert.ToInt32(terminal?.GetValue("fDenyTSConnections", 1)) == 0;
            var nla = Convert.ToInt32(rdp?.GetValue("UserAuthentication", 0)) != 0;
            return Result([$"RDPEnabled={enabled}", $"NLAEnabled={nla}"], enabled ? "warn" : "ok", enabled ? "Remote Desktop enabled" : "Remote Desktop disabled");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult PendingReboot()
    {
        try
        {
            using var cbsKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            using var updateKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            var cbs = cbsKey is not null;
            var update = updateKey is not null;
            using var manager = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
            var pendingFiles = manager?.GetValue("PendingFileRenameOperations") as string[] ?? [];
            var fileRename = pendingFiles.Any(value =>
                !string.IsNullOrWhiteSpace(value) &&
                !value.Contains("gamingservicesproxy_11.dll.0", StringComparison.OrdinalIgnoreCase));
            var required = cbs || update || fileRename;
            return Result([$"CBS={cbs}", $"WindowsUpdate={update}", $"PendingFileRename={fileRename}", $"Required={required}"], required ? "warn" : "ok", required ? "Restart required" : "No restart pending");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult ProxyConfiguration()
    {
        try
        {
            var lines = new List<string>();
            foreach (var sid in Registry.Users.GetSubKeyNames().Where(IsUserSid))
                ReadProxyKey(Registry.Users, $@"{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings", sid, lines);
            if (!WindowsServiceHelpers.IsWindowsService())
                ReadProxyKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "Current user", lines);
            var enabled = lines.Any(x => x.Contains("ProxyEnabled=True", StringComparison.OrdinalIgnoreCase));
            return Result(lines, "ok", enabled ? "Proxy enabled for one or more loaded users" : "No manual proxy enabled");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static void ReadProxyKey(RegistryKey hive, string path, string owner, List<string> output)
    {
        using var key = hive.OpenSubKey(path);
        if (key is null) return;
        var enabled = Convert.ToInt32(key.GetValue("ProxyEnable", 0)) != 0;
        output.Add($"{owner} · ProxyEnabled={enabled} · ProxyServer={key.GetValue("ProxyServer")} · AutoConfigURL={key.GetValue("AutoConfigURL")}");
    }

    private static ActionResult WindowsUpdateService()
    {
        try
        {
            using var service = new System.ServiceProcess.ServiceController("wuauserv");
            var mode = WmiRows("root\\CIMV2", "SELECT StartMode FROM Win32_Service WHERE Name='wuauserv'", ["StartMode"]).FirstOrDefault()?.GetValueOrDefault("StartMode")?.ToString() ?? "Unknown";
            var disabled = mode.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
            return Result([$"Status={service.Status}", $"StartType={mode}"], disabled ? "error" : "ok", disabled ? "Windows Update service disabled" : "Service configured");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult FirewallStatus()
    {
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2") ?? throw new InvalidOperationException("Windows Firewall policy COM interface is unavailable.");
            var policy = Activator.CreateInstance(type) ?? throw new InvalidOperationException("Could not open Windows Firewall policy.");
            try
            {
                var lines = new List<string>(); var all = true;
                foreach (var (name, profile) in new[] { ("Domain", 1), ("Private", 2), ("Public", 4) })
                {
                    var enabled = Convert.ToBoolean(type.InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy, [profile]));
                    all &= enabled; lines.Add($"{name}={enabled}");
                }
                return Result(lines, all ? "ok" : "error", all ? "All profiles enabled" : "One or more profiles disabled");
            }
            finally { ReleaseCom(policy); }
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult DefenderStatus()
    {
        var rows = WmiRows("root\\Microsoft\\Windows\\Defender", "SELECT AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,AMServiceEnabled,AntivirusSignatureLastUpdated FROM MSFT_MpComputerStatus", ["AntivirusEnabled", "RealTimeProtectionEnabled", "AntispywareEnabled", "AMServiceEnabled", "AntivirusSignatureLastUpdated"]);
        if (rows.Count == 0) return Result(["[Error] Defender status was unavailable."], "error");
        var row = rows[0]; var enabled = IsTrue(row.GetValueOrDefault("AntivirusEnabled")) && IsTrue(row.GetValueOrDefault("RealTimeProtectionEnabled"));
        return RowsResult(rows, enabled ? "ok" : "error", enabled ? "Enabled" : "Protection may be disabled");
    }

    private static ActionResult DefenderSignatureAge()
    {
        var rows = WmiRows("root\\Microsoft\\Windows\\Defender", "SELECT AntivirusSignatureAge,AntivirusSignatureLastUpdated FROM MSFT_MpComputerStatus", ["AntivirusSignatureAge", "AntivirusSignatureLastUpdated"]);
        if (rows.Count == 0) return Result(["[Error] Defender signature age was unavailable."], "error");
        var age = Convert.ToInt32(rows[0].GetValueOrDefault("AntivirusSignatureAge") ?? -1);
        return Result([$"SignatureLastUpdated={FormatValue(rows[0].GetValueOrDefault("AntivirusSignatureLastUpdated"))}", $"SignatureAge={age}", $"AgeDays={age}"], age >= 7 ? "error" : age >= 3 ? "warn" : "ok", age < 0 ? "Signature age unavailable" : $"Signatures are {age} day(s) old");
    }

    private static ActionResult BitLockerStatus()
    {
        var rows = WmiRows("root\\CIMV2\\Security\\MicrosoftVolumeEncryption", "SELECT DriveLetter,ProtectionStatus,ConversionStatus,EncryptionPercentage FROM Win32_EncryptableVolume", ["DriveLetter", "ProtectionStatus", "ConversionStatus", "EncryptionPercentage"]);
        if (rows.Count == 0) return Result(["BitLocker state is unavailable on this computer."], "warn");
        var protectedAll = rows.All(x => Convert.ToInt32(x.GetValueOrDefault("ProtectionStatus") ?? 0) == 1);
        return RowsResult(rows, protectedAll ? "ok" : "warn", protectedAll ? "All reported volumes protected" : "One or more volumes are not protected");
    }

    private static ActionResult SecureBootAndTpm()
    {
        try
        {
            using var secureKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            var secureBoot = Convert.ToInt32(secureKey?.GetValue("UEFISecureBootEnabled", 0)) == 1;
            var tpm = WmiRows("root\\CIMV2\\Security\\MicrosoftTpm", "SELECT IsEnabled_InitialValue,IsActivated_InitialValue,SpecVersion FROM Win32_Tpm", ["IsEnabled_InitialValue", "IsActivated_InitialValue", "SpecVersion"]);
            var ready = tpm.Count > 0 && IsTrue(tpm[0].GetValueOrDefault("IsEnabled_InitialValue")) && IsTrue(tpm[0].GetValueOrDefault("IsActivated_InitialValue"));
            return Result([$"SecureBoot={secureBoot}", $"TpmPresent={tpm.Count > 0}", $"TpmReady={ready}", $"TpmSpecVersion={tpm.FirstOrDefault()?.GetValueOrDefault("SpecVersion")}"], secureBoot && ready ? "ok" : "warn", secureBoot && ready ? "Secure Boot and TPM ready" : "Secure Boot or TPM unavailable");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult NetworkPorts()
    {
        try
        {
            var properties = IPGlobalProperties.GetIPGlobalProperties();
            var lines = properties.GetActiveTcpListeners().OrderBy(x => x.Port).Select(x => $"TCP {x.Address}:{x.Port} · Listening").ToList();
            lines.AddRange(properties.GetActiveUdpListeners().OrderBy(x => x.Port).Select(x => $"UDP {x.Address}:{x.Port} · Listening"));
            return Result(lines, "ok", $"{lines.Count} listening endpoints");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult NetworkAdapters()
    {
        try
        {
            var lines = NetworkInterface.GetAllNetworkInterfaces().Select(x => $"{x.Name} · {x.Description} · {x.OperationalStatus} · {x.GetPhysicalAddress()} · {x.Speed / 1_000_000d:F0} Mbps");
            return Result(lines, "ok", "Network adapters collected");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult IpConfiguration()
    {
        try
        {
            var lines = new List<string>();
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                var properties = adapter.GetIPProperties();
                var ipv4 = properties.UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork).Select(x => x.Address.ToString());
                var gateways = properties.GatewayAddresses.Select(x => x.Address.ToString());
                var dns = properties.DnsAddresses.Select(x => x.ToString());
                lines.Add($"{adapter.Name} · IPv4 {string.Join(", ", ipv4)} · Gateway {string.Join(", ", gateways)} · DNS {string.Join(", ", dns)}");
            }
            return Result(lines, "ok", "IP configuration collected");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static async Task<ActionResult> PublicIpAsync(CancellationToken token)
    {
        try
        {
            var value = (await Http.GetStringAsync("https://api.ipify.org", token)).Trim();
            return Result([$"PublicIP={value}"], "ok", value);
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult DomainStatus()
    {
        try
        {
            var rows = WmiRows("root\\CIMV2", "SELECT PartOfDomain,Domain,Workgroup FROM Win32_ComputerSystem", ["PartOfDomain", "Domain", "Workgroup"]);
            return rows.Count == 0 ? Result(["Domain state unavailable."], "warn") : RowsResult(rows, "ok", IsTrue(rows[0].GetValueOrDefault("PartOfDomain")) ? "Domain joined" : "Workgroup computer");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult LocalAccounts()
    {
        try
        {
            using var context = new PrincipalContext(ContextType.Machine);
            using var template = new UserPrincipal(context);
            using var searcher = new PrincipalSearcher(template);
            var results = searcher.FindAll();
            var lines = new List<string>();
            foreach (var principal in results)
            {
                using (principal)
                {
                    if (principal is UserPrincipal user)
                        lines.Add($"{user.SamAccountName} · Enabled={user.Enabled} · PasswordNeverExpires={user.PasswordNeverExpires} · LastLogon={user.LastLogon}");
                }
            }
            return Result(lines, "ok", $"{lines.Count} local accounts");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult LocalAdministrators()
    {
        try
        {
            using var context = new PrincipalContext(ContextType.Machine);
            using var group = GroupPrincipal.FindByIdentity(context, "Administrators") ?? throw new InvalidOperationException("Local Administrators group was not found.");
            var members = group.GetMembers(true);
            var lines = new List<string>();
            foreach (var member in members)
            {
                using (member) lines.Add($"{member.SamAccountName ?? member.Name} · {member.GetType().Name}");
            }
            return Result(lines, "ok", $"{lines.Count} administrator principals");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult Uptime()
    {
        var days = TimeSpan.FromMilliseconds(Environment.TickCount64).TotalDays;
        var boot = DateTime.UtcNow.AddDays(-days);
        return Result([$"LastBoot={boot:O}", $"UptimeDays={days:F2}", $"Uptime={TimeSpan.FromDays(days)}"], days >= 30 ? "warn" : "ok", days >= 30 ? $"Uptime is {days:F1} days" : "Uptime normal");
    }

    private static ActionResult OsUpdateAge()
    {
        try
        {
            var rows = WmiRows("root\\CIMV2", "SELECT HotFixID,InstalledOn FROM Win32_QuickFixEngineering", ["HotFixID", "InstalledOn"]);
            var parsed = rows.Select(x => (Row: x, Date: ParseDate(x.GetValueOrDefault("InstalledOn")))).Where(x => x.Date is not null).OrderByDescending(x => x.Date).FirstOrDefault();
            if (parsed.Date is null) return Result(["No installed update date was available."], "warn");
            var days = (DateTime.UtcNow - parsed.Date.Value.ToUniversalTime()).Days;
            return Result([$"HotFixID={parsed.Row.GetValueOrDefault("HotFixID")}", $"LastInstalledOn={parsed.Date:O}", $"DaysSince={days}"], days >= 90 ? "error" : days >= 30 ? "warn" : "ok", $"Last update was {days} day(s) ago");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static async Task<ActionResult> ResourceUsageAsync(CancellationToken token)
    {
        try
        {
            using var cpu = new PerformanceCounter("Processor", "% Processor Time", "_Total", true);
            using var memory = new PerformanceCounter("Memory", "% Committed Bytes In Use", true);
            using var disk = new PerformanceCounter("PhysicalDisk", "% Disk Time", "_Total", true);
            _ = cpu.NextValue(); _ = memory.NextValue(); _ = disk.NextValue();
            await Task.Delay(900, token);
            var cpuValue = Math.Clamp(cpu.NextValue(), 0, 100);
            var memoryValue = Math.Clamp(memory.NextValue(), 0, 100);
            var diskValue = Math.Clamp(disk.NextValue(), 0, 100);
            return Result([$"CPUPercent={cpuValue:F1}", $"MemoryPercent={memoryValue:F1}", $"DiskActivePercent={diskValue:F1}"], "ok", $"CPU {cpuValue:F0}% · RAM {memoryValue:F0}% · Disk {diskValue:F0}%");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult HardwareIdentity()
    {
        try
        {
            var product = WmiRows("root\\CIMV2", "SELECT UUID,Vendor,Name,IdentifyingNumber FROM Win32_ComputerSystemProduct", ["UUID", "Vendor", "Name", "IdentifyingNumber"]);
            var bios = WmiRows("root\\CIMV2", "SELECT Manufacturer,SerialNumber FROM Win32_BIOS", ["Manufacturer", "SerialNumber"]);
            var board = WmiRows("root\\CIMV2", "SELECT Manufacturer,Product,SerialNumber FROM Win32_BaseBoard", ["Manufacturer", "Product", "SerialNumber"]);
            return RowsResult(product.Concat(bios).Concat(board).ToList(), "ok", "Hardware identity collected");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult RamInfo()
    {
        var rows = WmiRows("root\\CIMV2", "SELECT BankLabel,DeviceLocator,Capacity,Speed,Manufacturer,PartNumber FROM Win32_PhysicalMemory", ["BankLabel", "DeviceLocator", "Capacity", "Speed", "Manufacturer", "PartNumber"]);
        foreach (var row in rows)
            if (double.TryParse(row.GetValueOrDefault("Capacity")?.ToString(), out var bytes)) row["SizeGB"] = Math.Round(bytes / 1_073_741_824d, 1);
        return RowsResult(rows, "ok", $"{rows.Count} memory module(s)");
    }

    private static ActionResult BatteryInfo()
    {
        var rows = WmiRows("root\\CIMV2", "SELECT Name,Status,EstimatedChargeRemaining,EstimatedRunTime FROM Win32_Battery", ["Name", "Status", "EstimatedChargeRemaining", "EstimatedRunTime"]);
        return rows.Count == 0 ? Result(["No battery detected."], "ok", "Desktop or battery unavailable") : RowsResult(rows, "ok", "Battery state collected");
    }

    private static ActionResult RemoteAccessTools()
    {
        var names = new[] { "teamviewer", "anydesk", "screenconnect", "connectwise", "rustdesk", "splashtop", "logmein", "vnc" };
        var lines = Process.GetProcesses().Where(x => names.Any(name => x.ProcessName.Contains(name, StringComparison.OrdinalIgnoreCase))).Select(x =>
        {
            using (x) { try { return $"{x.ProcessName} · PID {x.Id} · {x.MainModule?.FileName}"; } catch { return $"{x.ProcessName} · PID {x.Id}"; } }
        }).ToList();
        return lines.Count == 0 ? Result(["No known third-party remote-access process is currently running."], "ok", "No known tools running") : Result(lines, "warn", "Remote-access process detected");
    }

    private static ActionResult BrowserVersions()
    {
        var candidates = new[]
        {
            ("Chrome", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Google", "Chrome", "Application", "chrome.exe")),
            ("Chrome", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Google", "Chrome", "Application", "chrome.exe")),
            ("Edge", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "Edge", "Application", "msedge.exe")),
            ("Firefox", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Mozilla Firefox", "firefox.exe"))
        };
        var lines = candidates.Where(x => File.Exists(x.Item2)).DistinctBy(x => x.Item2).Select(x => $"{x.Item1} · {FileVersionInfo.GetVersionInfo(x.Item2).ProductVersion} · {x.Item2}");
        return Result(lines, "ok", "Browser versions collected");
    }

    private static ActionResult Windows11Readiness()
    {
        try
        {
            var system = WmiRows("root\\CIMV2", "SELECT TotalPhysicalMemory FROM Win32_ComputerSystem", ["TotalPhysicalMemory"]).FirstOrDefault();
            var memory = Convert.ToDouble(system?.GetValueOrDefault("TotalPhysicalMemory") ?? 0) / 1_073_741_824d;
            var drive = new DriveInfo(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!);
            using var secureKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            var secure = Convert.ToInt32(secureKey?.GetValue("UEFISecureBootEnabled", 0)) == 1;
            var tpm = WmiRows("root\\CIMV2\\Security\\MicrosoftTpm", "SELECT SpecVersion FROM Win32_Tpm", ["SpecVersion"]);
            var tpm2 = tpm.FirstOrDefault()?.GetValueOrDefault("SpecVersion")?.ToString()?.Contains("2.0", StringComparison.OrdinalIgnoreCase) == true;
            var ready = memory >= 4 && drive.TotalSize >= 64L * 1_073_741_824 && secure && tpm2;
            return Result([$"TPM2={tpm2}", $"SecureBoot={secure}", $"RAMGB={memory:F1}", $"SystemDiskGB={drive.TotalSize / 1_073_741_824d:F1}"], ready ? "ok" : "warn", ready ? "Requirements appear satisfied" : "One or more requirements not met");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult ReadEvents(bool crashesOnly)
    {
        try
        {
            var lines = new List<string>();
            var queryText = crashesOnly ? "*[System[(EventID=41 or EventID=1000 or EventID=1001)]]" : "*[System[(Level=1 or Level=2)]]";
            foreach (var channel in new[] { "System", "Application" })
            {
                var query = new EventLogQuery(channel, PathType.LogName, queryText) { ReverseDirection = true, TolerateQueryErrors = true };
                using var reader = new EventLogReader(query);
                while (lines.Count < 20 && reader.ReadEvent() is { } record)
                {
                    using (record)
                    {
                        string message; try { message = record.FormatDescription() ?? ""; } catch { message = "Description unavailable"; }
                        lines.Add($"{record.TimeCreated:u} · {record.LogName} · {record.ProviderName} · Event {record.Id} · {message.ReplaceLineEndings(" ")}");
                    }
                }
            }
            return lines.Count == 0 ? Result(["No matching recent events found."], "ok") : Result(lines, crashesOnly ? "warn" : "warn", $"{lines.Count} recent event(s)");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static ActionResult WmiResult(string scope, string query, string[] properties)
    {
        try
        {
            var rows = WmiRows(scope, query, properties);
            return rows.Count == 0 ? Result(["No matching data was returned."], "ok") : RowsResult(rows, "ok", $"{rows.Count} record(s)");
        }
        catch (Exception exception) { return Failure(exception); }
    }

    private static List<Dictionary<string, object?>> WmiRows(string scope, string query, string[] properties)
    {
        var rows = new List<Dictionary<string, object?>>();
        var managementScope = new ManagementScope($@"\\.\{scope}");
        managementScope.Connect();
        using var searcher = new ManagementObjectSearcher(managementScope, new ObjectQuery(query));
        using var collection = searcher.Get();
        foreach (ManagementBaseObject item in collection)
        {
            using (item)
            {
                var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var property in properties)
                {
                    try { row[property] = item[property]; } catch { row[property] = null; }
                }
                rows.Add(row);
            }
        }
        return rows;
    }

    private static ActionResult RowsResult(List<Dictionary<string, object?>> rows, string status, string detail)
    {
        var lines = rows.Select(row => string.Join(" · ", row.Where(x => x.Value is not null).Select(x => $"{x.Key}={FormatValue(x.Value)}"))).ToList();
        return Result(lines, status, detail);
    }

    private static string FormatValue(object? value) => value switch
    {
        null => "",
        Array array => string.Join(", ", array.Cast<object?>().Select(FormatValue)),
        DateTime date => date.ToString("O"),
        _ => value.ToString() ?? ""
    };

    private static DateTime? ParseDate(object? value)
    {
        if (value is DateTime date) return date;
        var text = value?.ToString();
        if (string.IsNullOrWhiteSpace(text)) return null;
        if (DateTime.TryParse(text, out date)) return date;
        try { return ManagementDateTimeConverter.ToDateTime(text); } catch { return null; }
    }

    private static bool IsTrue(object? value) => value switch
    {
        bool boolean => boolean,
        byte number => number != 0,
        int number => number != 0,
        _ => bool.TryParse(value?.ToString(), out var parsed) && parsed
    };

    private static void ReleaseCom(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) try { Marshal.FinalReleaseComObject(value); } catch { }
    }
}
