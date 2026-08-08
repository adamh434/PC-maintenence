import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const program = fs.readFileSync(path.join(root, "Program.cs"), "utf8");
const catalog = fs.readFileSync(path.join(root, "Services", "ActionCatalog.cs"), "utf8");
const html = fs.readFileSync(path.join(root, "wwwroot", "index.html"), "utf8");
const js = fs.readFileSync(path.join(root, "wwwroot", "app.js"), "utf8");
const css = fs.readFileSync(path.join(root, "wwwroot", "style.css"), "utf8");
const project = fs.readFileSync(path.join(root, "LocalRmm.Web.csproj"), "utf8");
const installer = fs.readFileSync(path.join(root, "install-service.bat"), "utf8");
const maintenance = fs.readFileSync(path.join(root, "Services", "MaintenanceOrchestratorService.cs"), "utf8");
const pipeAuthorization = fs.readFileSync(path.join(root, "Services", "WindowsAuthorization.cs"), "utf8");
const endpointService = fs.readFileSync(path.join(root, "Services", "EndpointService.cs"), "utf8");
const agentController = fs.readFileSync(path.join(root, "Services", "RemoteAgentControllerService.cs"), "utf8");
const endpointAgent = fs.readFileSync(path.join(root, "Services", "RemoteEndpointAgentWorker.cs"), "utf8");
const agentHost = fs.readFileSync(path.join(root, "Services", "RemoteAgentHost.cs"), "utf8");
const agentPackage = fs.readFileSync(path.join(root, "Services", "AgentPackageService.cs"), "utf8");
const agentCertificate = fs.readFileSync(path.join(root, "Services", "AgentLanCertificate.cs"), "utf8");
const database = fs.readFileSync(path.join(root, "Services", "DatabaseService.cs"), "utf8");
const uninstaller = fs.readFileSync(path.join(root, "uninstall-service.bat"), "utf8");
const build = fs.readFileSync(path.join(root, "build.bat"), "utf8");
const consoleWindow = fs.readFileSync(path.join(root, "Services", "ConsoleWindow.cs"), "utf8");
const processRunner = fs.readFileSync(path.join(root, "Services", "ProcessRunner.cs"), "utf8");
const remoteTransfers = fs.readFileSync(path.join(root, "Services", "RemoteTransferService.cs"), "utf8");
const remoteViewHelper = fs.readFileSync(path.join(root, "Services", "RemoteViewSessionHost.cs"), "utf8");
const alerts = fs.readFileSync(path.join(root, "Services", "AlertService.cs"), "utf8");
const responseActions = fs.readFileSync(path.join(root, "Services", "ResponseActionService.cs"), "utf8");
const notifications = fs.readFileSync(path.join(root, "Services", "NotificationService.cs"), "utf8");
const credentials = fs.readFileSync(path.join(root, "Services", "CredentialVaultService.cs"), "utf8");

const requiredRoutes = [
  "/api/settings", "/api/dashboard/run", "/api/run/{action}", "/api/job/{id}",
  "/api/activity", "/api/analytics", "/api/apps/list", "/api/apps/uninstall",
  "/api/endpoint/overview", "/api/endpoint/scan", "/api/policy-profiles",
  "/api/device-policy-assignment", "/api/endpoint/remediate", "/api/endpoint/report",
  "/api/agent/status", "/api/maintenance/status", "/api/maintenance/settings",
  "/api/maintenance/postpone", "/api/maintenance/presence", "/api/agents",
  "/api/agents/{agentId}",
  "/api/agents/package", "/api/agents/{agentId}/commands", "/agent/enroll",
  "/agent/heartbeat", "/agent/commands/next", "/agent/commands/{commandId}/result",
  "/agent/transfers/{transferId}", "/api/agents/{agentId}/files",
  "/api/agents/{agentId}/files/request", "/api/agents/{agentId}/remote-view/frame",
  "/api/agents/{agentId}/remote-control/start", "/api/agents/{agentId}/remote-control/stop",
  "/api/agents/{agentId}/remote-control/input",
  "/api/agents/{agentId}/remote-view/live-frame",
  "/api/agents/transfers/{transferId}", "/agent/alerts", "/api/alerts",
  "/api/alerts/{id:long}/status", "/api/endpoint/respond", "/api/curated-packages",
  "/api/credentials", "/api/credentials/{id:long}/reveal"
];
const missingRoutes = requiredRoutes.filter(route => !program.includes(`\"${route}`));
if (missingRoutes.length) throw new Error(`Missing routes: ${missingRoutes.join(", ")}`);

const actionCount = [...catalog.matchAll(/\[\"[a-z0-9_]+\"\]\s*=\s*(?:Ps|Exe)\(/g)].length;
if (actionCount !== 50) throw new Error(`Expected 50 actions, found ${actionCount}`);
function catalogKeysBetween(startMarker, endMarker) {
  const start = catalog.indexOf(startMarker);
  const end = endMarker ? catalog.indexOf(endMarker, start + startMarker.length) : catalog.length;
  if (start < 0 || end < 0) throw new Error(`Could not locate catalog block: ${startMarker}`);
  return [...catalog.slice(start, end).matchAll(/new\(\"([^\"]+)\",\"([^\"]+)\"/g)].map(match => match[1]);
}
for (const [name, keys, expected] of [
  ["GET", catalogKeysBetween("IReadOnlyList<CatalogItem> GetCatalog", "IReadOnlyList<CatalogItem> SetCatalog"), 48],
  ["SET", catalogKeysBetween("IReadOnlyList<CatalogItem> SetCatalog"), 17]
]) {
  const duplicates = keys.filter((key, index) => keys.findIndex(candidate => candidate.toLowerCase() === key.toLowerCase()) !== index);
  if (keys.length !== expected || duplicates.length)
    throw new Error(`${name} search catalog is incomplete or has duplicate destinations: ${duplicates.join(", ") || `${keys.length}/${expected} entries`}`);
}
if (html.includes("{{") || html.includes("url_for(")) throw new Error("Flask template syntax remains in index.html");
if (!html.includes('/app.js?v=8') || !html.includes('/style.css?v=8')) throw new Error("Versioned static asset paths are missing");
if (!program.includes('app.UseStaticFiles(new StaticFileOptions') ||
    !program.includes('headers["Cache-Control"] = "no-store, no-cache, must-revalidate"'))
  throw new Error("UI assets can still be mixed across application versions by the browser cache");
if (!js.includes('/api/endpoint/overview')) throw new Error("Endpoint frontend was not preserved");
if (!html.includes('id="maintenance-enabled"') || !js.includes('/api/maintenance/status'))
  throw new Error("Maintenance policy UI is missing");
if (!js.includes('(getCatalogItems || []).forEach') || !js.includes('ensureEndpointSearchCatalogs()'))
  throw new Error("Global endpoint search is not indexing unopened GET/SET catalogs");
if (!js.includes('isEndpointSearchFeatureButton') || !js.includes('.get-category-filters, .endpoint-tabs, tbody'))
  throw new Error("Global endpoint search is not excluding sections, filters, and table controls");
if (!js.includes('button.querySelector("[data-search-title], strong")') || !js.includes('titleOnly.querySelectorAll("svg, small, .tile-icon, .tile-settings-hint, .remediation-meta, .get-result-category")'))
  throw new Error("Global endpoint search can leak feature descriptions into result titles");
if (!js.includes('`control:${item.view}:${String(targetKey).toLowerCase()}`') || !js.includes('view === "set" ? button.dataset.setKey'))
  throw new Error("GET/SET catalog features are not deduplicated by their stable destination");
if (!js.includes('data-set-kind="${epEsc(item.kind)}" data-search-label="${epEsc(item.label)}"'))
  throw new Error("Rendered SET features do not provide clean search labels");
if (!js.includes('async function openEndpointSearchItem') || !js.includes('findEndpointCatalogTarget(item.view, item.catalogKey)'))
  throw new Error("GET/SET search navigation does not resolve its rendered feature tile");
for (const keyInfoPart of ['class="key-info-wrap"', 'class="key-info-title"', 'Operations console', 'id="key-info-box"', 'id="view-console"', 'id="clear-output"']) {
  if (!html.includes(keyInfoPart)) throw new Error(`Missing inline Key Info element: ${keyInfoPart}`);
}
if (html.includes('id="results-drawer"') || html.includes('id="results-drawer-launcher"') || html.includes('>Results</button>') || css.includes('.results-drawer') || js.includes('setResultsDrawerOpen'))
  throw new Error("Key Info still contains drawer, launcher, or overlay behavior");
if (!js.includes('function appendKeyInfoSection') || !js.includes('kiScrollToBottom') || !css.includes('.key-info-wrap'))
  throw new Error("Inline Key Info behavior is incomplete");
for (const operationsUiPart of [
  'id="global-device-search"', 'class="fleet-brief"', 'class="quick-workflows"',
  'data-alert-view="queue"', 'data-alert-view="rules"', 'data-alert-view="credentials"',
  'id="toggle-key-info"', 'id="dashboard-alert-count"', 'id="sidebar-alert-count"'
]) {
  if (!html.includes(operationsUiPart)) throw new Error(`Missing endpoint-operations UI element: ${operationsUiPart}`);
}
if (!js.includes('function openPrimaryTab') || !js.includes('function updateAlertBadges') ||
    !js.includes('localrmm.operationsConsole') || !js.includes('[data-quick-tab]') ||
    !js.includes('event.key.toLowerCase() !== "f"'))
  throw new Error("The endpoint-operations navigation and workflow interactions are incomplete");
if (!js.includes('endpointPickerJumpAfterSelect') || !js.includes('if (jumpToWorkspace) openManagedEndpoint()'))
  throw new Error("The global endpoint finder does not navigate to the selected device workspace");
if ((js.match(/getElementById\("refresh-dashboard"\).*addEventListener\("click"/g) || []).length !== 1)
  throw new Error("Dashboard refresh must have exactly one click registration");
if (!css.includes('2026 endpoint-operations interface') || !css.includes('.fleet-brief') ||
    !css.includes('.workspace-tabs') || !css.includes('@layer legacy-features'))
  throw new Error("The endpoint-operations visual system is incomplete or has lost its legacy isolation layer");
if (!css.includes('.endpoint-command-search { z-index: 20;') || !css.includes('.endpoint-search-results { z-index: 2; }') ||
    !css.includes('.endpoint-tabs { position: sticky; top: 78px; z-index: 15;'))
  throw new Error("Device command search results can be clipped beneath the sticky endpoint tabs");
const staticButtons = [...html.matchAll(/<button\b([^>]*)>/g)].map(match => match[1]);
const unwiredButtonIds = staticButtons.flatMap(attributes => {
  const id = attributes.match(/\bid="([^"]+)"/)?.[1];
  if (!id || /\bdata-(?:tab|quick-tab|alert-view|endpoint-view|run|settings|confirm)=/.test(attributes) || /\bonclick=/.test(attributes)) return [];
  return js.includes(`"${id}"`) || js.includes(`'${id}'`) ? [] : [id];
});
if (unwiredButtonIds.length)
  throw new Error(`Static UI buttons have no declared behavior: ${unwiredButtonIds.join(", ")}`);
if (html.includes('class="topbar-live"'))
  throw new Error("The non-interactive Live label was reintroduced into the command bar");
if (!project.includes('<TargetFramework>net10.0</TargetFramework>')) throw new Error("Project does not target .NET 10");
if (project.includes('Content Include="history.db"'))
  throw new Error("The runtime-created SQLite database must not be a required build input");
if (!project.includes('NuGetAuditMode>all') || !project.includes('NU1903')) throw new Error("NuGet vulnerability enforcement is missing");
if (project.includes('PackageReference Include="Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes"'))
  throw new Error("Kestrel named pipes must come from the ASP.NET Core shared framework, not an unavailable NuGet package");
if (project.includes('PackageReference Include="System.Diagnostics.EventLog"'))
  throw new Error("System.Diagnostics.EventLog is supplied by .NET 10 and should be pruned instead of referenced directly");
if (catalogKeysBetween("IReadOnlyList<CatalogItem> SetCatalog").includes("enable_firewall"))
  throw new Error("Enable-all-firewall must live only in the remediation library, not the SET catalog");
if (!endpointService.includes('"Firewall: Enable All Profiles"'))
  throw new Error("The enable_firewall remediation is missing its friendly label");
if (!program.includes('ListenNamedPipe(AgentRuntime.PipeName)') || !program.includes('--dashboard-only'))
  throw new Error("Windows service/dashboard process separation is missing");
if (!program.includes('security.SetOwner(localSystem)') || !installer.includes('obj= LocalSystem'))
  throw new Error("The management service or named pipe is not explicitly owned by LocalSystem");
if (!program.includes('if (!dashboardProxyMode)\n{\n    var database = app.Services.GetRequiredService<DatabaseService>();'))
  throw new Error("Dashboard-only mode must not initialize storage beneath the protected installation directory");
if (!program.includes('if (dashboardProxyMode) ConsoleWindow.HideIfOwned();') || !consoleWindow.includes('GetConsoleProcessList') || !consoleWindow.includes('ShowWindow(window, 0)'))
  throw new Error("The scheduled dashboard helper does not hide only its privately owned console");
if (!program.includes('ConsoleWindow.HideIfOwned();\n    await RemoteViewSessionHost.RunAsync()') ||
    !program.includes('ConsoleWindow.HideIfOwned();\n    await RemoteAgentHost.RunAsync(args)') ||
    !agentPackage.includes('launch-view-helper.vbs') || !agentPackage.includes('wscript.exe //B //NoLogo'))
  throw new Error("The endpoint agent or sign-in helper can still create a blank console window");
if (catalog.includes('"query|user"') || !catalog.includes('Get-CimInstance Win32_LogonSession'))
  throw new Error("Logged-in users still depends on the optional query.exe utility");
if (!processRunner.includes('Get-Command winget.exe') || !processRunner.includes('Get-AppxPackage -AllUsers'))
  throw new Error("winget is not resolved for both interactive users and LocalSystem");
if (!catalog.includes('Quick scan completed: no threats found.') || !catalog.includes('threat detection(s) found') ||
    !endpointService.includes('ActionCatalog.DefenderQuickScanScript'))
  throw new Error("Defender quick scans do not report whether threats were found");
if (!endpointService.includes('NormalizeRemediationKey') || !endpointService.includes('network_isolation_quarantine_endpoint') ||
    !agentController.includes('EndpointService.NormalizeRemediationKey(key)'))
  throw new Error("Network-isolation remediation aliases are not normalized end to end");
if (!endpointService.includes('firewall-quarantine-state.json') ||
    endpointService.includes('$$"""') || !endpointService.includes('__LOCALRMM_STATE_PATH__') ||
    !endpointService.includes('.Replace("__LOCALRMM_QUARANTINE_GROUP__", QuarantineGroup') ||
    !endpointService.includes('the previous firewall profile settings were restored') ||
    !endpointService.includes('DefaultInboundAction Block -DefaultOutboundAction Allow') ||
    endpointService.includes('Set-NetFirewallProfile -All -DefaultInboundAction Allow -DefaultOutboundAction Allow'))
  throw new Error("Network restoration does not preserve the prior firewall posture or use safe fallback defaults");
if (program.includes('/api/endpoint/baseline') || program.includes('/api/endpoint/drift') ||
    endpointService.includes('CreateBaselineAsync') || endpointService.includes('DriftAsync') ||
    endpointAgent.includes('case "baseline_') || html.includes('endpoint-baseline') || html.includes('endpoint-drift'))
  throw new Error("Baseline and drift were not fully removed from the endpoint-management feature surface");
if (!js.includes('localrmm.selectedEndpoint') || !js.includes('renderEndpointSelectionState()') ||
    !js.includes('Hardware and identity reported by ${targetLabel()}') ||
    !js.includes('endpointStateCache.set(requestedTarget') || !js.includes('if (!isLocalTarget()) return;'))
  throw new Error("Endpoint Management is not consistently scoped to the selected endpoint");
if (!js.includes('runOnTarget("check", "local_accounts_audit")') ||
    !js.includes('runOnTarget("apps_list", "apps_list")') || !js.includes('software-inventory-${targetLabel()'))
  throw new Error("Inventory actions can still silently target localhost while another endpoint is selected");
if (!pipeAuthorization.includes('RunAsClient') || !pipeAuthorization.includes('BuiltinAdministratorsSid'))
  throw new Error("Named-pipe client authorization is missing");
if (!pipeAuthorization.includes('GroupPrincipal.FindByIdentity') || !pipeAuthorization.includes('rejectNetworkIdentity: true'))
  throw new Error("Loopback browser administrators and remote named-pipe identities are not distinguished safely");
if (!pipeAuthorization.includes('MembershipCache') || !pipeAuthorization.includes('cached.ExpiresAt > now'))
  throw new Error("Filtered browser administrator membership is not cached and will make every dashboard request slow");
if (!installer.includes('start= auto') || !installer.includes('actions= restart/') || !installer.includes('LocalRmmUI'))
  throw new Error("Windows service recovery or dashboard logon task is missing");
if (!installer.includes('%ProgramFiles%\\localRMM') || !installer.includes('robocopy "%PUBLISH_PATH%" "%INSTALL_PATH%"') || installer.includes('set "EXE_PATH=%CD%\\publish'))
  throw new Error("The installed service must run from Program Files instead of locking the publish output");
if (!uninstaller.includes('rmdir /S /Q "%INSTALL_PATH%"'))
  throw new Error("The service uninstaller does not remove installed binaries");
if (!program.includes('--remote-agent') || !program.includes('ListenAnyIP(RemoteAgentControllerService.LanPort') || !program.includes('UseHttps(agentLanCertificate'))
  throw new Error("Remote endpoint-agent mode or its TLS LAN listener is missing");
if (!program.includes('context.Connection.LocalPort == RemoteAgentControllerService.LanPort') || !program.includes('agentTransport && !serviceMode'))
  throw new Error("The LAN listener could expose dashboard routes or accept agents outside service mode");
if (!html.includes('id="endpoint-picker-modal"') || !html.includes('id="create-agent-package"') || !js.includes('loadFleet') || !js.includes('waitForRemoteCommand'))
  throw new Error("Deployable-agent web workflow is missing");
if (!agentHost.includes('LocalRmmEndpointAgent') || !agentHost.includes('LOCAL_RMM_DATA_DIR') || !agentHost.includes('AddSingleton<SchedulerService>') || !endpointAgent.includes('BackgroundService'))
  throw new Error("Headless endpoint Windows Service host is incomplete");
for (const kind of ['check', 'remediation', 'settings_get', 'settings_set', 'apps_list', 'apps_uninstall', 'endpoint_scan']) {
  if (!agentController.includes(`"${kind}"`) || !endpointAgent.includes(`case "${kind}"`))
    throw new Error(`Remote agent command support is incomplete: ${kind}`);
}
for (const kind of ['file_receive', 'file_send', 'screen_capture', 'remote_control_start', 'remote_control_stop', 'remote_input']) {
  if (!agentController.includes(`"${kind}"`) || !endpointAgent.includes(`case "${kind}"`))
    throw new Error(`Remote support command support is incomplete: ${kind}`);
}
if (!agentController.includes('"response_action"') || !endpointAgent.includes('case "response_action"') ||
    !responseActions.includes('terminate_process') || !responseActions.includes('rotate_local_admin_password') ||
    !responseActions.includes('install_catalog_app'))
  throw new Error("Allow-listed response actions are incomplete");
if (!database.includes('CREATE TABLE IF NOT EXISTS alerts') || !html.includes('id="tab-alerts"') ||
    !js.includes('function loadAlerts') || !alerts.includes('SetStatusAsync'))
  throw new Error("Triaged alert storage or UI is incomplete");
if (!notifications.includes('SlackWebhookEnabled') || !notifications.includes('SendEmailAsync') || !notifications.includes('GenericWebhookEnabled'))
  throw new Error("Outbound alert channels are incomplete");
if (!credentials.includes('CryptProtectData') || !credentials.includes('CryptUnprotectData') ||
    !program.includes('value.Remove("smtp_password")'))
  throw new Error("Managed credential protection or settings secret redaction is incomplete");
if (!catalog.includes('--include-unknown') || !catalog.includes('"app_updates"'))
  throw new Error("Third-party patch visibility does not include unknown-version winget packages");
if (!html.includes('data-endpoint-view="remote"') || !html.includes('id="remote-view-start"') || !html.includes('id="remote-control-start"') ||
    !html.includes('id="remote-file-send-form"') || !js.includes('startRemoteViewing') || !js.includes('remote-file-request-form'))
  throw new Error("Remote view or file-sharing UI is incomplete");
if (!remoteTransfers.includes('MaxFileBytes = 50L * 1024 * 1024') || !remoteTransfers.includes('expires_at') ||
    !database.includes('CREATE TABLE IF NOT EXISTS remote_transfers'))
  throw new Error("Bounded remote-transfer storage is incomplete");
if (!program.includes('--remote-view-helper') || !remoteViewHelper.includes('MessageBoxW') ||
    !remoteViewHelper.includes('ConsentMinutes = 10') || !remoteViewHelper.includes('SendInput') ||
    !remoteViewHelper.includes('ControlAuthorized') || !agentPackage.includes('LocalRmmEndpointViewHelper'))
  throw new Error("Consent-gated interactive-session remote viewing is incomplete");
if (!agentController.includes('"mouse_move" or "mouse_button"') || !remoteViewHelper.includes('case "mouse_button"') ||
    !js.includes('addEventListener("pointerdown"') || !js.includes('queueRemoteMove') ||
    !js.includes('/remote-view/live-frame') || !remoteViewHelper.includes('StretchBlt'))
  throw new Error("Low-latency remote frames or drag-capable pointer input is incomplete");
if (!agentPackage.includes('install-agent.bat') || !agentPackage.includes('EnrollmentToken') || !agentPackage.includes('ControllerCertificateSha256'))
  throw new Error("Generated endpoint deployment package is incomplete");
if (!database.includes('"managed_agents", "device_id"') || !agentController.includes('RetireDuplicateAgentsAsync') ||
    !agentController.includes('RetireStoredDuplicatesAsync') || !agentController.includes('FROM managed_agents WHERE revoked_at IS NULL') ||
    !agentController.includes('token_already_used') || !endpointAgent.includes('StableDeviceId'))
  throw new Error("Device-bound enrollment or duplicate endpoint retirement is incomplete");
if (!agentPackage.includes('reset-agent-identity.bat') || !agentPackage.includes('--remote-agent-status') ||
    !endpointAgent.includes('PrintStatus()') || !endpointAgent.includes('token_already_used'))
  throw new Error("Endpoint reinstall and token-rejection status handling is incomplete");
if (!program.includes('app.MapDelete("/api/agents/{agentId}"') || !agentController.includes('RemoveAgentAsync') ||
    !remoteTransfers.includes('DeleteAgentTransfersAsync') || !html.includes('id="endpoint-remove-agent"') ||
    !js.includes('removeManagedAgent') || !js.includes('data-remove-agent'))
  throw new Error("Controller-side endpoint removal is incomplete");
if (!endpointAgent.includes('TryStartSessionHelper') || !endpointAgent.includes('CreateProcessAsUserW') ||
    !js.includes('Remote view could not start:'))
  throw new Error("Remote-view helper recovery or visible failure reporting is incomplete");
if (!agentCertificate.includes('CreateSelfSigned') || !agentHost.includes('FixedTimeEquals') || !endpointAgent.includes('X-PCMA-Agent-Secret'))
  throw new Error("Certificate pinning or authenticated agent transport is missing");
for (const table of ['agent_enrollment_tokens', 'managed_agents', 'agent_commands']) {
  if (!database.includes(`CREATE TABLE IF NOT EXISTS ${table}`)) throw new Error(`Missing agent database table: ${table}`);
}
if (!installer.includes('localport=5127') || !installer.includes('remoteip=LocalSubnet') || !installer.includes('profile=domain,private') || !uninstaller.includes('AGENT_FIREWALL_RULE'))
  throw new Error("The agent LAN firewall rule is missing or too broad");
if (!build.includes('IncludeNativeLibrariesForSelfExtract=true'))
  throw new Error("The generated one-file endpoint agent would omit native dependencies");
for (const safeguard of ['MaintenanceRequireAcPower', 'HasActiveRdpSession', 'HasUnknownInteractivePresence', 'MaintenanceMaxPostponements', 'AbortScheduledRestartAsync', 'ResumeAfterRebootAsync']) {
  if (!maintenance.includes(safeguard)) throw new Error(`Missing maintenance safeguard: ${safeguard}`);
}

console.log(`Project validation passed: ${requiredRoutes.length} critical routes, ${actionCount} actions, static UI present.`);
