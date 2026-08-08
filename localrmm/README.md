# localRMM (C# / ASP.NET Core)

## What this is

A single ASP.NET Core application (`LocalRmm.exe`) that acts as both:

1. **A local localRMM dashboard** — a browser UI at `http://localhost:5000` for running read-only
   diagnostic checks and approved fix-it actions on the machine it's installed on.
2. **An RMM controller** — the same install can enroll other Windows PCs as remote-managed **endpoints**,
   queue the same kind of checks/actions on them, and do file transfer / remote screen view / remote
   control.

One codebase, one `.exe`, four process modes (see [Architecture](#architecture-process-modes) below). There
is no separate agent codebase to maintain.

## Architecture (process modes)

The same executable runs in four distinct modes, launched with different command-line flags. They only
ever talk to each other over the specific channels listed — there is no shared in-memory state.

| Mode | Flag | Runs as | Purpose |
|---|---|---|---|
| **Controller service** | *(installed by `install-service.bat`)* | `LocalRmmAgent`, automatic `LocalSystem` Windows service | Owns SQLite state, runs the allow-listed checks/actions, internal scheduler, Windows Update maintenance, restart orchestration. Listens on a local named pipe (for the dashboard) and on TLS port `5127` (for enrolled endpoint agents). |
| **Dashboard UI** | `--dashboard-only` | Non-elevated, in the signed-in user's session | Serves the browser UI and `http://localhost:5000`, reports presentation/full-screen state, and proxies `/api/...` calls to the controller service over the named pipe. |
| **Endpoint agent** | `--remote-agent --config agentsettings.json` | `LocalRmmEndpointAgent`, automatic `LocalSystem` service on a *managed* PC | Headless — no UI, no listening port. Enrolls once with the controller, then long-polls it over outbound HTTPS for allow-listed commands (checks, remediations, settings, file transfer, screen capture). |
| **Remote-view helper** | `--remote-view-helper` | In the signed-in user's session on a managed endpoint | The only process that can take a screenshot or inject mouse/keyboard input, and only after that user approves a Windows consent prompt. Talks to the endpoint agent over a local named pipe. |

See `ARCHITECTURE.md` for the full security-boundary writeup and the proposed design for adding a kernel
driver later.

## Security model

- **No arbitrary command execution.** Every check, remediation, settings change, and remote command is
  looked up by a fixed string key in `Services/ActionCatalog.cs` / `Services/SystemSettingsService.cs` /
  `Services/EndpointService.cs`. The browser and the controller-to-agent protocol can never send a raw
  shell command or PowerShell body — see [Allow-listed operations](#allow-listed-operations).
- **Dashboard → controller:** local named pipe only. The service verifies the pipe is owned by
  `LocalSystem`; it impersonates each caller and only accepts callers whose Windows token contains the
  built-in Administrators SID. Network/remote pipe tokens are rejected outright.
- **Endpoint agent → controller:** outbound-only HTTPS long polling on port `5127`. Agents authenticate
  with a per-agent secret issued at enrollment; enrollment tokens are random, expire after 24 hours, and
  bind to the first device that uses them. The agent pins the controller's TLS certificate fingerprint, so
  it rejects a different certificate even if DNS/LAN traffic is redirected.
- **Remote view/control:** requires an explicit Windows consent prompt in the endpoint's signed-in session
  for both viewing and control; control additionally needs a random 256-bit session token that expires
  after 10 minutes and can be revoked locally at any time from a topmost on-screen indicator.
- **File transfer:** capped at 50 MB, uses short-lived random transfer IDs bound to the specific agent,
  requires fully-qualified local paths (UNC paths are rejected), and never overwrites an existing file.
- **Still user-mode.** Every mode above — including the `LocalSystem` service — runs as a normal Windows
  process. No kernel-mode component exists yet; see `ARCHITECTURE.md` for the design if one is added.

## Allow-listed operations

Everything the dashboard or a remote agent can do lives in one of these fixed catalogs — nothing outside
them is reachable from the browser or the network protocol:

- **Read-only checks** — `Services/ActionCatalog.cs` (`Actions` dict) + `Services/NativeWindowsCheckService.cs`.
  Native .NET/Win32/COM/WMI collectors are preferred; PowerShell is used only where there's no stable
  native API. Covers Windows Update, services/processes, storage, Defender, firewall, BitLocker, Secure
  Boot/TPM, network isolation status, reboot state, networking, accounts, hardware inventory, resource
  usage, browsers, printers, and related endpoint checks. Surfaced in the UI's **Inspect** tab.
- **Remediations** — `Services/EndpointService.cs` (`Remediations` dict). One-shot fix-it actions like
  disabling RDP, restarting the spooler, updating Defender signatures, or the network isolation
  (quarantine) toggle described below. Surfaced in the UI's **Respond** tab.
- **Settings panels** — `Services/SystemSettingsService.cs`. Multi-field read/write panels for UAC,
  firewall profiles, RDP/NLA, the Windows Update service, and Defender protection, surfaced in
  **Configure**.
- **Response actions** — `Services/ResponseActionService.cs`. Strictly validated process termination,
  session lock/logoff, local-administrator password rotation, and exact-ID installs from the controller's
  curated winget catalog. Arbitrary process names, commands, scripts, or installer URLs are not accepted.
- **Everything above is also reachable on a remote endpoint**, dispatched through the same command kind
  (`check` / `remediation` / `settings_get` / `settings_set`) over the agent protocol — see
  `Services/RemoteAgentControllerService.cs` (`IsAllowed`) and `Services/RemoteEndpointAgentWorker.cs`
  (`ExecuteCommandAsync`). Adding a new check/remediation/panel key to the catalogs above makes it
  available on remote endpoints automatically, with no protocol changes needed.
- The exact counts are enforced by `tests/validate-project.mjs` (`node tests/validate-project.mjs`), so
  they're a reliable source of truth if this doc drifts — currently ~50 read-only checks and 17 SET
  actions/panels.

### Network isolation (quarantine)

Two of the remediation actions, **Network Isolation: Quarantine Endpoint** and **Network Isolation:
Restore Network**, are meant for a suspected-compromised endpoint:

- **Quarantine** adds a Windows Firewall allow rule scoped to the *agent's own executable* (not the
  controller's IP, which can change), then sets `DefaultInboundAction`/`DefaultOutboundAction` to `Block`
  on every profile. Since the agent only ever talks to the controller, this leaves the agent's own
  controller connection working while blocking everything else. Windows Firewall always exempts loopback
  traffic, so a local dashboard session on that same box is unaffected.
- **Restore** reapplies the exact enabled/inbound/outbound values saved before quarantine and then removes
  the quarantine rules. If an endpoint was quarantined by an older build that has no saved state, restore
  uses the safe Windows posture of inbound `Block` and outbound `Allow` instead of enabling inbound traffic.
- The **`network_isolation_status`** read-only check (GET tab) reports whether quarantine is currently
  active, so it can be checked without guessing from raw firewall output.

## Features

- **Operations-first interface**: a fleet command center, persistent device finder (`F`), live alert
  badges, grouped device directory, common-workflow shortcuts, and a device-scoped workspace replace the
  old localhost-first layout. Alert triage, delivery rules, and the credential vault have dedicated views;
  the operations console stays out of the way until an action needs it.
- **Selected-endpoint workspace**: the controller PC and enrolled agents are peers in the **Managing**
  selector. Overview, hardware identity, compliance, inventory, and remediation history follow the selected
  endpoint; group views summarize members without leaking the controller's data into the view.
- **Fleet management**: enroll endpoints via a generated deployment package, group them, run any
  check/remediation/settings action on them remotely, export their inventory, and remove/revoke an endpoint.
- **File sharing & remote view/control**: send/retrieve files, view the endpoint's screen, and (with
  consent) take control of mouse/keyboard. Remote frames use a single low-latency request path, are
  bandwidth-capped to 1600×900 JPEG, and pointer control supports ordered mouse-down/move/up events for
  dragging as well as clicks, double-clicks, right-clicks, wheel, and keyboard input — see
  [Security model](#security-model) for the limits.
- **Endpoint scans & policy compliance**: evaluate a managed endpoint against configurable policy profiles.
- **Maintenance windows**: scheduled Windows Update installation and restart orchestration with AC-power,
  active-RDP, and presentation/full-screen deferrals, a configurable warning + postponement limit, and
  post-reboot resume. Disabled by default.
- **Live monitoring**: subscribes to selected Windows Event Log channels (reliability, failed services,
  crashes, Defender, Windows Update, Task Scheduler, account/security changes) and writes new events into
  the same Activity history used by scans.
- **Alert triage and delivery**: Defender detections, repeated failed logins, service crash loops, low disk,
  and sustained CPU/memory pressure are deduplicated into an Alerts queue with severity, occurrence count,
  acknowledge/resolve workflow, and optional HTTPS webhook, Slack, SMTP email, and local toast delivery.
- **Managed local-admin rotation**: on-demand or scheduled rotation for an existing local administrator.
  Generated passwords are returned by the endpoint once, encrypted immediately with machine-scoped Windows
  DPAPI on the controller, redacted from command history, and exposed only through an audited reveal action.
- **Application patching**: winget upgrade visibility includes packages with unknown installed versions;
  administrators can approve exact winget IDs in a curated catalog and push-install them on selected endpoints.

## Setup

### Requirements

- Windows 10 or Windows 11
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) to build from source
- `winget` and administrator access for the checks/actions that need elevation
- Windows PowerShell 5.1, needed only for the small set of checks/remediations without a stable native API

### Run from source (local dashboard only, no install)

```powershell
dotnet restore
dotnet run --project LocalRmm.Web.csproj
```

or double-click `run.bat`. Listens only on `http://127.0.0.1:5000` and opens the default browser. Don't
rebind to a network-facing address without adding authentication/authorization.

### Build a deployable Windows build

Double-click `build.bat`. Self-contained x64 output (includes the .NET runtime, so the target PC doesn't
need .NET installed) is written to `publish\win-x64\`. Keep `wwwroot` next to `LocalRmm.exe`.

For Windows on ARM:

```powershell
dotnet publish LocalRmm.Web.csproj -c Release -r win-arm64 --self-contained true -o publish\win-arm64
```

The project pins `Microsoft.*`/`.NET` packages to the serviced `10.0.10` release and
`SQLitePCLRaw.bundle_e_sqlite3` to `2.1.12` (overriding a vulnerable `2.1.11` transitive minimum). NuGet
audit failures `NU1901`–`NU1904` fail the build, so a publish can't silently succeed with a known-vulnerable
dependency. Kestrel named-pipe support comes from the ASP.NET Core shared framework (`Microsoft.NET.Sdk.Web`)
and is intentionally not a separate NuGet package.

### Install as a Windows service (controller)

After `build.bat`, right-click `install-service.bat` → **Run as administrator**. This installs:

- `LocalRmmAgent` — automatic `LocalSystem` service, starts before sign-in, restarts on failure.
- `LocalRmmUI` — a logon task for the installing user, running `--dashboard-only`.

Binaries are copied to `%ProgramFiles%\localRMM` and run from there (so `publish\win-x64` isn't
locked and can be rebuilt freely). Re-run `install-service.bat` after each new build to redeploy. A
Windows Firewall rule for the port-`5127` LAN listener, restricted to Domain/Private profiles and
`LocalSubnet`, is created by the installer and removed by `uninstall-service.bat`.

Service-mode data lives in `%ProgramData%\LocalRmm` and is preserved across
install/uninstall/rebuild. Open `http://localhost:5000` after signing in (or run `run-dashboard.bat` if the
logon task isn't running). Run `uninstall-service.bat` as administrator to stop and remove the service.

### Deploy headless endpoint agents

With the controller installed as a service:

1. In the web console, open **Deploy agent** and select the controller's LAN HTTPS address.
2. Click **Create agent package** — one package per endpoint (packages are single-use).
3. Extract the ZIP on the target Windows 10/11 x64 PC and run `install-agent.bat` as Administrator.

The package contains the self-contained agent exe, a device-bound enrollment config, install/uninstall
scripts, and an identity-reset script. Manage enrolled endpoints from the **Managing** picker in the web
console; **Remove endpoint** revokes it (hides it, expires pending commands, deletes staged transfers,
blocks its old package from reconnecting) without deleting its audit history.

## Command-line modes

```text
LocalRmm.exe --silent                        Run all checks once, no UI (legacy/compat)
LocalRmm.exe --silent-resource-usage          Capture one resource snapshot, no UI
LocalRmm.exe --no-browser                     Start the dashboard without opening a browser tab
LocalRmm.exe --dashboard-only                 Non-elevated localhost UI/proxy (used by the logon task)
LocalRmm.exe --agent-service --no-browser     Run the controller service loop directly
LocalRmm.exe --remote-agent --config agentsettings.json
                                                    Headless endpoint-agent mode
LocalRmm.exe --remote-view-helper             Interactive-session screen/input helper
```

## Data & compatibility

This is a rewrite of an earlier Python/Flask build and keeps the same on-disk data so an existing install
can be swapped in place:

- `history.db` — same tables/columns.
- `settings.json` — same (snake_case) field names.
- `logs\` — unchanged location.
- Named system action keys are unchanged, so existing automation/scripts against the old keys still work.

Before replacing an installed copy, back up `%ProgramData%\LocalRmm` and restore `history.db`,
`settings.json`, and `logs\` there afterward to keep service-mode history/config. Interactive source-run
mode uses the project/output directory instead.

## Project layout

```text
Program.cs                              ASP.NET routes and process-mode selection
Models/Contracts.cs                     Shared API/job models
Models/RemoteAgentContracts.cs          Enrollment/heartbeat/command models for the agent protocol
Services/ActionCatalog.cs               Read-only check catalog (GET) and remediation/panel catalog (SET)
Services/CheckService.cs                Check execution, output parsing, status classification
Services/NativeWindowsCheckService.cs   Native (non-PowerShell) collectors for read-only checks
Services/DatabaseService.cs             SQLite schema, history, diffs, analytics
Services/EndpointService.cs             Inventory, policy evaluation, remediations, quarantine, reports
Services/SystemSettingsService.cs       UAC / firewall / RDP / Windows Update / Defender settings panels
Services/SchedulerService.cs            Windows Scheduled Task integration
Services/InternalSchedulerService.cs    Service-owned scan and resource-snapshot schedule
Services/MaintenanceOrchestratorService.cs
                                         Maintenance windows, update/reboot policy, resume state
Services/AgentPipeClient.cs             Local named-pipe API client + SYSTEM-owner check
Services/WindowsAuthorization.cs        Local-administrator pipe-client authorization
Services/DiskWatcherService.cs          Proactive disk-threshold watcher
Services/ResourceAlertMonitorService.cs Sustained CPU/memory threshold monitor
Services/WindowsEventMonitorService.cs  Live Windows Event Log subscriptions
Services/AlertService.cs                Alert deduplication, triage, and endpoint ingestion
Services/NotificationService.cs         Local toast plus webhook, Slack, and SMTP delivery
Services/ResponseActionService.cs       Allow-listed process/session/password/install responses
Services/CredentialVaultService.cs      Machine-scoped DPAPI credential storage
Services/CuratedPackageService.cs       Administrator-approved winget package catalog
Services/RemoteAgentControllerService.cs
                                         Agent enrollment, inventory, authentication, command queue,
                                         and the allow-list (IsAllowed) for every remote command kind
Services/RemoteEndpointAgentWorker.cs   Headless endpoint-service polling loop + command execution
Services/RemoteTransferService.cs       Bounded controller-side file/frame staging
Services/RemoteViewSessionHost.cs       Consent prompt + screen capture in the signed-in user session
Services/AgentPackageService.cs         Single-use deployable agent ZIP generation
wwwroot/                                Browser interface (index.html / app.js / style.css)
tests/validate-project.mjs              Structural checks — run with `node tests/validate-project.mjs`
ARCHITECTURE.md                         Process/security boundary detail and future kernel-driver design
```
