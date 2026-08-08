using LocalRmm.Models;

namespace LocalRmm.Services;

public static class ActionCatalog
{
    public const string DefenderQuickScanScript = """
        $ErrorActionPreference='Stop'
        $started=Get-Date
        Start-MpScan -ScanType QuickScan
        $detections=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {
          ($_.InitialDetectionTime -and $_.InitialDetectionTime -ge $started.AddSeconds(-5)) -or
          ($_.LastThreatStatusChangeTime -and $_.LastThreatStatusChangeTime -ge $started.AddSeconds(-5))
        })
        if($detections.Count -eq 0){
          'Quick scan completed: no threats found.'
        } else {
          $names=@{}
          Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object {$names[[string]$_.ThreatID]=$_.ThreatName}
          "Quick scan completed: $($detections.Count) threat detection(s) found."
          $detections | ForEach-Object {
            $name=$names[[string]$_.ThreatID]
            if([string]::IsNullOrWhiteSpace($name)){$name="Threat ID $($_.ThreatID)"}
            $resources=if($_.Resources){$_.Resources -join ', '}else{'Resource unavailable'}
            "Found: $name; ActionSuccess=$($_.ActionSuccess); Resource=$resources"
          }
        }
        """;

    private static ActionDefinition Ps(string key, string label, string script, string parser = "lines", string? classifier = null, int timeout = 120) =>
        new(key, label, script, true, timeout, parser, classifier);
    private static ActionDefinition Exe(string key, string label, string command, int timeout = 120, string? classifier = null) =>
        new(key, label, command, false, timeout, "lines", classifier);

    public static readonly IReadOnlyDictionary<string, ActionDefinition> Actions = new Dictionary<string, ActionDefinition>(StringComparer.OrdinalIgnoreCase)
    {
        ["os_updates_detailed"] = Ps("os_updates_detailed", "Scan for OS Updates (detailed)", """
            $ErrorActionPreference='Stop';
            try { $s=New-Object -ComObject Microsoft.Update.Session; $q=$s.CreateUpdateSearcher(); $r=$q.Search("IsInstalled=0 and IsHidden=0");
              if($r.Updates.Count -eq 0){'No pending OS updates found.'} else {$r.Updates | ForEach-Object {$_.Title}} }
            catch { "[Error] Windows Update scan failed: $($_.Exception.Message)" }
            """, "lines", "updates", 240),
        ["app_updates_check"] = Exe("app_updates_check", "Check for App Updates (winget)", "winget|upgrade --include-unknown --accept-source-agreements --disable-interactivity", 180, "app_updates"),
        ["app_updates_all"] = Exe("app_updates_all", "Update All Apps (winget)", "winget|upgrade --all --accept-source-agreements --accept-package-agreements", 900),
        ["startup_programs"] = Ps("startup_programs", "View Startup Programs", "Get-CimInstance Win32_StartupCommand | Sort-Object Name | Format-Table Name,Command,Location,User -AutoSize | Out-String -Width 260", "table"),
        ["running_services"] = Ps("running_services", "View Running Services", "Get-Service | Sort-Object Status,DisplayName | Format-Table Status,Name,DisplayName -AutoSize | Out-String -Width 240", "table"),
        ["top_processes"] = Ps("top_processes", "Top Processes by CPU", "Get-Process | Sort-Object CPU -Descending | Select-Object -First 20 Name,Id,@{n='CPUSeconds';e={[math]::Round($_.CPU,1)}},@{n='MemoryMB';e={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["disk_health"] = Ps("disk_health", "Disk Health & Space", """
            Get-PhysicalDisk | ForEach-Object { $d=$_; $r=$null; try{$r=$d|Get-StorageReliabilityCounter -ErrorAction Stop}catch{};
              [pscustomobject]@{Name=$d.FriendlyName;Health=$d.HealthStatus;SizeGB=[math]::Round($d.Size/1GB,1);SMARTTemperature=$r.Temperature;SMARTWear=$r.Wear;SMARTReadErrors=$r.ReadErrorsUncorrected;SMARTWriteErrors=$r.WriteErrorsUncorrected} } |
              Format-List | Out-String -Width 220
            """, "records", "disk"),
        ["disk_usage_breakdown"] = Ps("disk_usage_breakdown", "Disk Usage Breakdown", """
            $d=(Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"); $root=$env:SystemDrive+'\';
            function Size($p){$n=(Get-ChildItem $p -Force -Recurse -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum;if($null-eq$n){0}else{$n}}
            $os=Size $env:windir; $apps=(Size $env:ProgramFiles)+(Size ${env:ProgramFiles(x86)}); $users=Size (Join-Path $root 'Users');
            $used=$d.Size-$d.FreeSpace; $other=[math]::Max(0,$used-$os-$apps-$users);
            "Drive=$($d.DeviceID)`nTotalBytes=$($d.Size)`nFreeBytes=$($d.FreeSpace)`nOSBytes=$os`nAppsBytes=$apps`nUserBytes=$users`nOtherBytes=$other"
            """, "lines", null, 900),
        ["defender_status"] = Ps("defender_status", "Defender: Protection Status", "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,AMServiceEnabled,AntivirusSignatureLastUpdated | Format-List | Out-String", "records", "defender"),
        ["defender_sig_age"] = Ps("defender_sig_age", "Defender: Signature Age", "$s=Get-MpComputerStatus; 'SignatureLastUpdated='+$s.AntivirusSignatureLastUpdated; 'SignatureAge='+$s.AntivirusSignatureAge; 'AgeDays='+$s.AntivirusSignatureAge", "lines", "signature"),
        ["defender_quick_scan"] = Ps("defender_quick_scan", "Defender: Quick Scan", DefenderQuickScanScript, "lines", "defender_scan", 900),
        ["firewall_status"] = Ps("firewall_status", "Firewall Status (all profiles)", "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize | Out-String", "table", "firewall"),
        ["network_isolation_status"] = Ps("network_isolation_status", "Network Isolation (Quarantine) Status", """
            $rules=@(Get-NetFirewallRule -Group 'LocalRmmQuarantine' -ErrorAction SilentlyContinue)
            $profiles=Get-NetFirewallProfile
            $allBlocked=@($profiles|Where-Object{$_.DefaultInboundAction-ne'Block'-or$_.DefaultOutboundAction-ne'Block'}).Count-eq0
            'Isolated='+($allBlocked-and($rules.Count-gt0))
            'QuarantineRules='+$rules.Count
            'AllProfilesBlocked='+$allBlocked
            """, "lines", "isolation"),
        ["bitlocker_status"] = Ps("bitlocker_status", "BitLocker Status", "Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage | Format-Table -AutoSize | Out-String", "table", "bitlocker"),
        ["secureboot_tpm"] = Ps("secureboot_tpm", "Secure Boot & TPM Status", "$s=try{Confirm-SecureBootUEFI}catch{$false};$t=Get-Tpm; 'SecureBoot='+$s;'TpmPresent='+$t.TpmPresent;'TpmReady='+$t.TpmReady", "lines", "secureboot"),
        ["uac_status"] = Ps("uac_status", "UAC Status", @"$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';'EnableLUA='+$k.EnableLUA;'ConsentPromptBehaviorAdmin='+$k.ConsentPromptBehaviorAdmin;'PromptOnSecureDesktop='+$k.PromptOnSecureDesktop", "lines", "uac"),
        ["rdp_status"] = Ps("rdp_status", "Remote Desktop (RDP) Status", @"$k=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server';'RDPEnabled='+[bool]($k.fDenyTSConnections-eq 0);$n=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp';'NLAEnabled='+[bool]$n.UserAuthentication", "lines", "rdp"),
        ["wu_service"] = Ps("wu_service", "Windows Update Service Health", "$s=Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\";'Status='+$s.State;'StartType='+$s.StartMode", "lines", "wu"),
        ["pending_reboot_check"] = Ps("pending_reboot_check", "Pending Reboot Check", @"$c=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending';$w=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired';$p=$null-ne(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue);'CBS='+$c;'WindowsUpdate='+$w;'PendingFileRename='+$p;'Required='+[bool]($c-or$w-or$p)", "lines", "reboot"),
        ["network_ports"] = Ps("network_ports", "Open Listening Ports", "Get-NetTCPConnection -State Listen | ForEach-Object {$p=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue;[pscustomobject]@{Address=$_.LocalAddress;Port=$_.LocalPort;PID=$_.OwningProcess;Process=$p.ProcessName}} | Sort-Object Port | Format-Table -AutoSize | Out-String -Width 220", "table", "ports"),
        ["event_log_errors"] = Ps("event_log_errors", "Recent Event Log Errors (Critical/Error)", "Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2} -MaxEvents 15 -ErrorAction SilentlyContinue | Select-Object TimeCreated,LogName,Id,ProviderName,@{n='Message';e={$_.Message-replace'`r?`n',' '}} | Format-Table -Wrap | Out-String -Width 260", "table", "events"),
        ["local_admins"] = Ps("local_admins", "Local Admin Account Audit", "Get-LocalGroupMember -Group Administrators | Select-Object Name,ObjectClass,PrincipalSource | Format-Table -AutoSize | Out-String", "table"),
        ["uptime"] = Ps("uptime", "System Uptime & Boot Time", "$o=Get-CimInstance Win32_OperatingSystem;$u=(Get-Date)-$o.LastBootUpTime;'LastBoot='+$o.LastBootUpTime.ToUniversalTime().ToString('o');'UptimeDays='+[math]::Round($u.TotalDays,2);'Uptime='+$u", "lines", "uptime"),
        ["os_update_age"] = Ps("os_update_age", "Days Since Last OS Update Installed", "$h=Get-HotFix|Sort-Object InstalledOn -Descending|Select-Object -First 1;$d=if($h){[math]::Floor(((Get-Date)-$h.InstalledOn).TotalDays)}else{-1};'HotFixID='+$h.HotFixID;'LastInstalledOn='+$h.InstalledOn;'DaysSince='+$d", "lines", "updateage"),
        ["resource_usage"] = Ps("resource_usage", "Resource Usage Snapshot (CPU / RAM / Disk)", @"$cpu=(Get-CimInstance Win32_Processor|Measure-Object LoadPercentage -Average).Average;$os=Get-CimInstance Win32_OperatingSystem;$mem=100*(1-$os.FreePhysicalMemory/$os.TotalVisibleMemorySize);$disk=(Get-Counter '\PhysicalDisk(_Total)\% Disk Time' -SampleInterval 1 -MaxSamples 1).CounterSamples.CookedValue;'CPUPercent='+[math]::Round($cpu,1);'MemoryPercent='+[math]::Round($mem,1);'DiskActivePercent='+[math]::Round([math]::Min(100,$disk),1)", "lines", "resource"),

        ["hwid_info"] = Ps("hwid_info", "Hardware ID & Serials", "Get-CimInstance Win32_ComputerSystemProduct | Select-Object UUID,Vendor,Name,IdentifyingNumber; Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SerialNumber; Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber | Format-List | Out-String", "records"),
        ["cpu_info"] = Ps("cpu_info", "CPU Info", "Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,VirtualizationFirmwareEnabled | Format-List | Out-String", "records"),
        ["ram_info"] = Ps("ram_info", "RAM Info", "Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,DeviceLocator,@{n='SizeGB';e={[math]::Round($_.Capacity/1GB,1)}},Speed,Manufacturer,PartNumber | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["gpu_info"] = Ps("gpu_info", "GPU Info", "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,@{n='AdapterRAMGB';e={[math]::Round($_.AdapterRAM/1GB,1)}},VideoProcessor | Format-List | Out-String", "records"),
        ["bios_info"] = Ps("bios_info", "BIOS Info", "Get-CimInstance Win32_BIOS | Select-Object Manufacturer,SMBIOSBIOSVersion,ReleaseDate,SerialNumber | Format-List | Out-String", "records"),
        ["battery_health"] = Ps("battery_health", "Battery Health", "$b=Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue;if(!$b){'No battery detected.'}else{$b|Select-Object Name,Status,EstimatedChargeRemaining,EstimatedRunTime|Format-List|Out-String}", "records", "battery"),
        ["usb_devices"] = Ps("usb_devices", "Connected USB Devices", "Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USB*' | Select-Object Status,Class,FriendlyName,InstanceId | Format-Table -AutoSize | Out-String -Width 260", "table"),
        ["network_adapters"] = Ps("network_adapters", "Network Adapters", "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress,LinkSpeed | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["ip_config"] = Ps("ip_config", "IP Configuration", "Get-NetIPConfiguration | Select-Object InterfaceAlias,@{n='IPv4';e={$_.IPv4Address.IPAddress}},@{n='Gateway';e={$_.IPv4DefaultGateway.NextHop}},@{n='DNS';e={$_.DNSServer.ServerAddresses-join', '}} | Format-Table -Wrap | Out-String -Width 240", "table"),
        ["public_ip"] = Ps("public_ip", "Public IP Address", "try{'PublicIP='+(Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 10)}catch{'[Error] '+$_.Exception.Message}", "lines"),
        ["proxy_config"] = Ps("proxy_config", "Proxy Configuration", @"$p=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings';'ProxyEnabled='+[bool]$p.ProxyEnable;'ProxyServer='+$p.ProxyServer;'AutoConfigURL='+$p.AutoConfigURL", "lines"),
        ["wifi_status"] = Exe("wifi_status", "Wi-Fi Status", "netsh|wlan show interfaces", 45),
        ["domain_status"] = Ps("domain_status", "Domain / Workgroup Status", "$c=Get-CimInstance Win32_ComputerSystem;'PartOfDomain='+$c.PartOfDomain;'Domain='+$c.Domain;'Workgroup='+$c.Workgroup", "lines"),
        ["local_accounts_audit"] = Ps("local_accounts_audit", "Local Account Audit", "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,PasswordExpires,LastLogon | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["password_policy"] = Exe("password_policy", "Password Policy", "net|accounts", 45),
        ["installed_av_products"] = Ps("installed_av_products", "Installed Antivirus Products", "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object displayName,pathToSignedProductExe,productState | Format-List | Out-String", "records"),
        ["network_shares"] = Ps("network_shares", "Network Shares (SMB)", "Get-SmbShare | Select-Object Name,Path,Description,Special,CurrentUsers | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["smb1_status"] = Ps("smb1_status", "SMBv1 Status", "$f=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue;'SMB1State='+$f.State", "lines", "smb1"),
        ["remote_access_tools"] = Ps("remote_access_tools", "Third-Party Remote Access Tools", "$n='teamviewer|anydesk|screenconnect|connectwise|rustdesk|splashtop|logmein|vnc';Get-Process -ErrorAction SilentlyContinue|Where-Object {$_.Name-match$n}|Select-Object Name,Id,Path|Format-Table -AutoSize|Out-String", "table", "remote"),
        ["browser_versions"] = Ps("browser_versions", "Browser Versions", @"$p=@('${env:ProgramFiles}\Google\Chrome\Application\chrome.exe','${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe','${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe','${env:ProgramFiles}\Mozilla Firefox\firefox.exe');$p|ForEach-Object {$x=$ExecutionContext.InvokeCommand.ExpandString($_);if(Test-Path$x){[pscustomobject]@{Browser=(Split-Path$x -Leaf);Version=(Get-Item$x).VersionInfo.ProductVersion;Path=$x}}}|Format-Table -AutoSize|Out-String -Width 240", "table"),
        ["crash_history"] = Ps("crash_history", "Crash History (App Errors / BSOD)", "Get-WinEvent -FilterHashtable @{LogName='Application','System';Id=1000,1001,41} -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object TimeCreated,LogName,Id,ProviderName,@{n='Message';e={$_.Message-replace'`r?`n',' '}} | Format-Table -Wrap | Out-String -Width 260", "table", "crash"),
        ["page_file_info"] = Ps("page_file_info", "Page File Info", "Get-CimInstance Win32_PageFileUsage | Select-Object Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile | Format-Table -AutoSize | Out-String", "table"),
        ["logged_in_users"] = Ps("logged_in_users", "Logged-In Users", """
            $sessions=Get-CimInstance Win32_LogonSession -Filter "LogonType=2 OR LogonType=10 OR LogonType=11" -ErrorAction SilentlyContinue
            $rows=foreach($session in $sessions){
              Get-CimAssociatedInstance -InputObject $session -Association Win32_LoggedOnUser -ErrorAction SilentlyContinue |
                Where-Object {$_.Name -and $_.Name -notmatch '\$$'} |
                ForEach-Object {[pscustomobject]@{User="$($_.Domain)\$($_.Name)";LogonType=$session.LogonType;LogonId=$session.LogonId;Started=$session.StartTime}}
            }
            if($rows){$rows|Sort-Object User,Started -Unique|Format-Table -AutoSize|Out-String -Width 220}else{'No interactive users are currently logged in.'}
            """, "table", null, 45),
        ["printers_info"] = Ps("printers_info", "Printers", "Get-Printer | Select-Object Name,DriverName,PortName,PrinterStatus,Default,Shared | Format-Table -AutoSize | Out-String -Width 220", "table"),
        ["win11_readiness"] = Ps("win11_readiness", "Windows 11 Upgrade Readiness", "$t=Get-Tpm;$s=try{Confirm-SecureBootUEFI}catch{$false};$m=[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1);$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$env:SystemDrive'\";'TPM2='+[bool]($t.TpmPresent-and$t.SpecVersion-match'2.0');'SecureBoot='+$s;'RAMGB='+$m;'SystemDiskGB='+[math]::Round($d.Size/1GB,1)", "lines", "win11")
    };

    public static readonly IReadOnlyList<CatalogItem> GetCatalog =
    [
        new("hwid_info","Hardware & Identity","Hardware UUID, BIOS/motherboard serials, asset tag, manufacturer and model."),
        new("cpu_info","Hardware & Identity","CPU model, core/thread count, clock speed, virtualization firmware support."),
        new("ram_info","Hardware & Identity","Total RAM plus per-stick size, speed, manufacturer, and slot."),
        new("gpu_info","Hardware & Identity","GPU model(s), driver version, and VRAM."), new("bios_info","Hardware & Identity","BIOS manufacturer, version, and release date."),
        new("battery_health","Hardware & Identity","Charge remaining and battery status."), new("usb_devices","Hardware & Identity","Currently connected USB devices and their status."),
        new("network_adapters","Network","Every network adapter with MAC address, link speed, and status."), new("ip_config","Network","IPv4 address, gateway, and DNS servers per adapter."),
        new("public_ip","Network","This machine's external/public IP address."), new("proxy_config","Network","WinINET proxy settings."), new("wifi_status","Network","Connected Wi-Fi SSID, signal strength, and authentication type."),
        new("domain_status","Network","Whether the machine is domain-joined or in a workgroup."), new("network_ports","Network","Open listening TCP ports and the process that owns each one."),
        new("local_accounts_audit","Security","Every local user account."), new("local_admins","Security","Members of the local Administrators group."), new("password_policy","Security","Local password policy."),
        new("installed_av_products","Security","Antivirus products registered with Windows Security Center."), new("network_shares","Security","SMB shares exposed by this machine."), new("smb1_status","Security","Whether SMBv1 is enabled."),
        new("remote_access_tools","Security","Detects common third-party remote-access tools."), new("uac_status","Security","User Account Control status."), new("rdp_status","Security","Whether Remote Desktop is enabled."),
        new("firewall_status","Security","Windows Firewall state across all profiles."), new("network_isolation_status","Security","Whether this endpoint currently has network isolation (quarantine mode) active."), new("bitlocker_status","Security","BitLocker status per volume."), new("secureboot_tpm","Security","Secure Boot and TPM readiness."),
        new("defender_status","Security","Defender protection state."), new("defender_sig_age","Security","Defender signature age."), new("event_log_errors","Security","Recent Critical/Error events."),
        new("wu_service","Security","Windows Update service health."), new("pending_reboot_check","Security","Pending restart state and trigger."),
        new("browser_versions","Software & Patch","Installed browser versions."), new("os_updates_detailed","Software & Patch","Pending Windows Updates."), new("app_updates_check","Software & Patch","Applications with updates via winget."),
        new("os_update_age","Software & Patch","Days since the last Windows Update was installed."), new("startup_programs","Software & Patch","Programs configured to launch at sign-in."),
        new("running_services","Performance & Health","Windows services and current state."), new("top_processes","Performance & Health","Processes using the most CPU."), new("resource_usage","Performance & Health","CPU, memory, and disk snapshot."),
        new("disk_health","Performance & Health","Physical disk health and SMART counters."), new("disk_usage_breakdown","Performance & Health","System-drive usage categories."), new("uptime","Performance & Health","Boot time and uptime."),
        new("page_file_info","Performance & Health","Page file usage."), new("crash_history","Performance & Health","Recent application crashes and bugchecks."),
        new("win11_readiness","Compliance & Lifecycle","Windows 11 hardware readiness."), new("logged_in_users","User & Session","Currently logged-in users."), new("printers_info","User & Session","Installed printers.")
    ];

    public static readonly IReadOnlyList<CatalogItem> SetCatalog =
    [
        new("disable_rdp","Security","Blocks incoming Remote Desktop connections.","Remote Desktop: Disable","action","caution",false),
        new("update_defender","Security","Downloads current Defender signatures.","Defender: Update Signatures","action","safe",false),
        new("defender_quick_scan","Security","Runs a Defender quick scan.","Defender: Quick Scan","action","caution",false),
        new("enable_uac","Security","Enables User Account Control.","UAC: Enable","action","caution",true),
        new("repair_windows","Performance & Health","Runs DISM and System File Checker.","Repair Windows (DISM + SFC)","action","caution",true),
        new("flush_dns","Network","Clears the local DNS cache.","Flush DNS Cache","action","safe",false),
        new("clear_temp","Performance & Health","Deletes removable entries in the current account's temp folder.","Clear Temporary Files","action","safe",false),
        new("restart_spooler","Performance & Health","Restarts the Print Spooler.","Restart Print Spooler","action","caution",false),
        new("isolate_endpoint","Security","Blocks all inbound and outbound traffic except this endpoint's connection to the controller. Use on a suspected-compromised device.","Network Isolation: Quarantine Endpoint","action","caution",false),
        new("restore_network","Security","Removes quarantine mode and restores normal firewall rules.","Network Isolation: Restore Network","action","caution",false),
        new("uac","Security","View and change UAC settings.","UAC (User Account Control)","panel","caution",true),
        new("firewall","Security","Change individual firewall profiles.","Windows Firewall","panel","caution",false),
        new("rdp","Security","Change RDP and NLA settings.","Remote Desktop (RDP)","panel","caution",false),
        new("wu_service","Software & Patch","Change the Windows Update service.","Windows Update Service","panel","caution",false),
        new("defender","Security","Change Defender real-time and cloud protection.","Windows Defender Protection","panel","caution",false),
        new("app_updates_all","Software & Patch","Installs every available winget update.","Update All Apps (winget)","simple","caution",false,"Run 'winget upgrade --all' now? This installs updates."),
        new("windows_update_settings","Software & Patch","Opens Settings > Windows Update.","Open Windows Update Settings","link","safe",false)
    ];
}
