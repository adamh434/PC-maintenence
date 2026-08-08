# Architecture and kernel-extension boundary

## Current processes

An installed controller and its endpoints use the same executable in three deliberately separate modes:

1. `LocalRmmAgent` runs as an automatic `LocalSystem` Windows service. It owns SQLite state, allow-listed native/PowerShell actions, live monitoring, internal scheduling, Windows Update maintenance, and restart orchestration. Kestrel listens on the `LocalRmmAgent` named pipe for the local dashboard and on certificate-pinned HTTPS port 5127 for the narrow `/agent/...` LAN protocol. The firewall rule is limited to Domain/Private local-subnet traffic, and dashboard/API routes are rejected on the LAN listener.
2. `LocalRmm.exe --dashboard-only` runs non-elevated in the installing user's interactive session. It hosts static assets and Windows-authenticated localhost HTTP on port 5000, reports presentation/full-screen state, and proxies `/api` requests over the pipe.
3. `LocalRmm.exe --remote-agent` runs as `LocalRmmEndpointAgent` on a Windows 10/11 endpoint. It hosts no web server or UI and opens no inbound port. It enrolls once, persists its random identity in an ACL-protected ProgramData directory, and uses outbound HTTPS long polling to receive only catalog-approved operations. File transfers use separate authenticated `/agent/transfers/...` requests with a 50 MB limit instead of embedding bytes in the command queue.
4. `LocalRmmAgent.exe --remote-view-helper` runs only in signed-in endpoint user sessions. It exposes screenshot capture plus a fixed mouse/keyboard input schema to `LocalSystem` over a local named pipe whose ACL denies network identities and allows only that user and `LocalSystem`. Viewing and control display separate Windows consent prompts. Control requires a random 256-bit per-session token, expires after 10 minutes, and can be explicitly revoked. A topmost endpoint indicator remains present during control and its Stop button revokes viewing and input locally, blocking new prompts for the remainder of the approval window. The helper accepts no clipboard, shell, file, elevation, or secure-desktop operation.

The dashboard rejects non-loopback host and cross-origin state-changing requests. It uses Negotiate authentication and verifies that the authenticated account contains the built-in Administrators SID, including the deny-only SID found in a UAC-filtered non-elevated administrator token.

The named pipe allows authenticated local clients so the UAC-filtered dashboard can connect, but its ACL denies network tokens. For every request, the service uses named-pipe client impersonation and repeats the local-administrator account check. The dashboard independently verifies through `GetSecurityInfo` that the server pipe is owned by `LocalSystem`. No reusable bearer token is shared with the non-elevated process.

The service persists internal scheduler and maintenance state under `%ProgramData%\LocalRmm`, whose installer ACL grants access only to `LocalSystem` and built-in Administrators. The service resumes post-reboot verification by comparing the persisted restart request and prior boot time with the current boot time.

Agent enrollment tokens are hashed in controller storage, expire after 24 hours, and bind to the first endpoint's hashed Windows machine identity. A token may re-establish that same endpoint during its lifetime but is rejected for any other device. Normal uninstall preserves the separate random agent identity secret, allowing a reinstall to reuse the existing controller row; an explicit reset script removes it. Enrollment and heartbeats archive stale legacy rows for the same device or Windows computer name. Fleet reads repeat that cleanup for records already stored in an older database and expose only non-revoked rows. Per-agent secrets are stored as hashes. The deployed agent pins the controller certificate fingerprint embedded in its generated package. Remote command records are allow-listed by operation kind and action key; there is no general command-shell transport. Transfer identifiers are random, short-lived, agent-bound records. File paths must be fully qualified local-drive paths, UNC paths are rejected, existing destination files are not overwritten, and screen frames expire after three minutes. Remote input is limited to normalized clicks, wheel movement, and named/Unicode key presses; the interactive helper revalidates the active control token before every event. If the signed-in helper is absent, the `LocalSystem` endpoint service starts that fixed executable mode in the active Windows session before requesting consent.

Controller-side endpoint removal is a credential revocation rather than an unsafe cascading database delete. It archives the agent row, expires unfinished commands, removes transient transfer files, and prevents the token bound to that revoked row from enrolling again. Keeping the revoked row and token binding provides replay protection and preserves command audit history. A new enrollment token can intentionally reactivate that Windows device as a managed endpoint.

Interactive source-run mode remains available for development and compatibility. All modes remain user-mode processes; administrative or `SYSTEM` privileges do not provide kernel access.

## Future privileged design

Use three boundaries if kernel functionality is added:

1. **Browser interface** — untrusted presentation and user input.
2. **C# local service** — authentication/authorization, policy, audit logging, rate limits, request validation, and conversion to fixed binary requests.
3. **Signed Windows driver** — the smallest possible kernel implementation, accepting only versioned, bounded, allow-listed IOCTL structures.

The C# layer should communicate with the driver through a dedicated client class built around `CreateFile`, `DeviceIoControl`, and `SafeFileHandle`. That client should be isolated behind an interface so the rest of the web application can be tested without loading the driver.

Recommended future projects in the same solution:

```text
LocalRmm.Web/           Current ASP.NET Core application
LocalRmm.DriverClient/  C# P/Invoke and request/response structures
LocalRmm.Driver/        Separate WDK C/C++ signed driver project
LocalRmm.Contracts/     Versioned operation identifiers and limits
```

The driver must never accept command strings, PowerShell, file paths without strict canonicalization, arbitrary registry paths, arbitrary process IDs without access checks, or opaque user-controlled buffers. Every operation needs explicit size limits and authorization rules.
