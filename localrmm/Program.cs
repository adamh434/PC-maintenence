using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes;
using Microsoft.Extensions.Hosting.WindowsServices;
using LocalRmm.Models;
using LocalRmm.Services;

if (args.Contains("--remote-agent-status", StringComparer.OrdinalIgnoreCase))
{
    Environment.ExitCode = RemoteEndpointAgentWorker.PrintStatus();
    return;
}

if (args.Contains("--remote-view-helper", StringComparer.OrdinalIgnoreCase))
{
    ConsoleWindow.HideIfOwned();
    await RemoteViewSessionHost.RunAsync();
    return;
}

if (args.Contains("--remote-agent", StringComparer.OrdinalIgnoreCase))
{
    ConsoleWindow.HideIfOwned();
    await RemoteAgentHost.RunAsync(args);
    return;
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
    WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot")
});
var serviceMode = OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService();
var dashboardProxyMode = args.Contains("--dashboard-only", StringComparer.OrdinalIgnoreCase);
if (dashboardProxyMode) ConsoleWindow.HideIfOwned();
var runtime = new AgentRuntime(serviceMode, dashboardProxyMode);
var agentLanCertificate = serviceMode ? AgentLanCertificate.LoadOrCreate() : null;
builder.Host.UseWindowsService(options => options.ServiceName = "LocalRmmAgent");
if (serviceMode)
{
    builder.WebHost.UseNamedPipes(options =>
    {
        options.CurrentUserOnly = false;
        var security = new PipeSecurity();
        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.SetOwner(localSystem);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            localSystem,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        options.PipeSecurity = security;
    });
}
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 52 * 1024 * 1024;
    if (serviceMode)
    {
        options.ListenNamedPipe(AgentRuntime.PipeName);
        options.ListenAnyIP(RemoteAgentControllerService.LanPort, listen => listen.UseHttps(agentLanCertificate!));
    }
    else options.ListenLocalhost(5000);
});
builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower;
    options.SerializerOptions.DictionaryKeyPolicy = null;
});
builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
builder.Services.AddSingleton(runtime);
builder.Services.AddSingleton<AgentPipeClient>();
builder.Services.AddSingleton<AppPaths>();
builder.Services.AddSingleton<SettingsService>();
builder.Services.AddSingleton<ProcessRunner>();
builder.Services.AddSingleton<DatabaseService>();
builder.Services.AddSingleton<NativeWindowsCheckService>();
builder.Services.AddSingleton<CheckService>();
builder.Services.AddSingleton<JobService>();
builder.Services.AddSingleton<SchedulerService>();
builder.Services.AddSingleton<SystemSettingsService>();
builder.Services.AddSingleton<EndpointService>();
builder.Services.AddSingleton<NotificationService>();
builder.Services.AddSingleton<AlertService>();
builder.Services.AddSingleton<ResponseActionService>();
builder.Services.AddSingleton<CuratedPackageService>();
builder.Services.AddSingleton<CredentialVaultService>();
builder.Services.AddSingleton<ScheduledScanService>();
builder.Services.AddSingleton<MaintenanceOrchestratorService>();
builder.Services.AddSingleton<RemoteAgentControllerService>();
builder.Services.AddSingleton<RemoteTransferService>();
builder.Services.AddSingleton<AgentPackageService>();
if (dashboardProxyMode)
    builder.Services.AddHostedService<UserSessionPresenceService>();
else
{
    builder.Services.AddHostedService<DiskWatcherService>();
    builder.Services.AddHostedService<WindowsEventMonitorService>();
    builder.Services.AddHostedService<ResourceAlertMonitorService>();
    builder.Services.AddHostedService<PasswordRotationSchedulerService>();
    builder.Services.AddHostedService<InternalSchedulerService>();
    builder.Services.AddHostedService<MaintenanceOrchestratorService>(service => service.GetRequiredService<MaintenanceOrchestratorService>());
}

var app = builder.Build();
if (!dashboardProxyMode)
{
    var database = app.Services.GetRequiredService<DatabaseService>();
    var settingsService = app.Services.GetRequiredService<SettingsService>();
    await database.InitializeAsync();
    await database.PurgeAsync(await settingsService.LoadAsync());
}
if (args.Contains("--silent-resource-usage", StringComparer.OrdinalIgnoreCase))
{
    Console.WriteLine(await app.Services.GetRequiredService<ScheduledScanService>().RunResourceSnapshotAsync());
    return;
}

if (args.Contains("--silent", StringComparer.OrdinalIgnoreCase))
{
    Console.WriteLine(await app.Services.GetRequiredService<ScheduledScanService>().RunFullScanAsync());
    return;
}

app.Use(async (context, next) =>
{
    var agentTransport = context.Request.Path.StartsWithSegments("/agent");
    var agentLanListener = context.Connection.LocalPort == RemoteAgentControllerService.LanPort;
    if (agentTransport && !serviceMode)
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }
    if ((agentLanListener || !IsLoopbackHost(context.Request.Host.Host)) && !agentTransport)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsync("Only endpoint-agent transport is accepted from the LAN interface.");
        return;
    }

    var method = context.Request.Method;
    var origin = context.Request.Headers.Origin.ToString();
    if (!agentTransport && method is not "GET" and not "HEAD" and not "OPTIONS" &&
        origin.Length > 0 &&
        (!Uri.TryCreate(origin, UriKind.Absolute, out var originUri) || !IsLoopbackHost(originUri.Host)))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsync("Cross-origin state changes are not accepted.");
        return;
    }

    await next(context);
});

if (serviceMode)
{
    app.Use(async (context, next) =>
    {
        if (!context.Request.Path.StartsWithSegments("/agent") && !WindowsAuthorization.IsAuthorizedNamedPipeClient(context))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new { error = "The management agent accepts only local administrator accounts." });
            return;
        }
        await next(context);
    });
}

if (dashboardProxyMode)
{
    app.UseAuthentication();
    app.Use(async (context, next) =>
    {
        var authentication = await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
        if (!authentication.Succeeded || authentication.Principal?.Identity is not WindowsIdentity identity)
        {
            await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme);
            return;
        }

        context.User = authentication.Principal;
        if (!WindowsAuthorization.IsLocalAdministratorAccount(identity))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("The localRMM service is restricted to local administrators.");
            return;
        }

        await next(context);
    });
    app.UseMiddleware<AgentProxyMiddleware>();
}

app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = staticFileContext =>
    {
        // The UI is deployed in-place with the service. Prevent a browser from
        // combining a newly installed index.html with an older app.js/style.css;
        // that mismatch leaves new controls unstyled and without click handlers.
        var headers = staticFileContext.Context.Response.Headers;
        headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
        headers["Pragma"] = "no-cache";
        headers["Expires"] = "0";
    }
});

app.MapPost("/agent/enroll", async (AgentEnrollmentRequest body, HttpContext context, RemoteAgentControllerService service) =>
{
    var result = await service.EnrollAsync(body, context.Connection.RemoteIpAddress?.ToString());
    if (result.Ok) return Results.Json(result.Enrollment);
    var error = new { code = result.Code, error = result.Error };
    return result.Code switch
    {
        "token_already_used" or "endpoint_removed" => Results.Conflict(error),
        "token_expired" => Results.Json(error, statusCode: StatusCodes.Status410Gone),
        "invalid_request" => Results.BadRequest(error),
        _ => Results.Json(error, statusCode: StatusCodes.Status401Unauthorized)
    };
});
app.MapPost("/agent/heartbeat", async (AgentHeartbeatRequest body, HttpContext context, RemoteAgentControllerService service) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, service);
    if (identity is null) return Results.Unauthorized();
    return await service.HeartbeatAsync(identity, body, context.Connection.RemoteIpAddress?.ToString())
        ? Results.Ok(new { ok = true }) : Results.Unauthorized();
});
app.MapPost("/agent/alerts", async (AgentAlertBatch body, HttpContext context, RemoteAgentControllerService agents, AlertService alerts, CancellationToken token) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, agents);
    if (identity is null) return Results.Unauthorized();
    await alerts.IngestAsync(identity, body, token);
    return Results.Ok(new { ok = true });
});
app.MapGet("/agent/commands/next", async (HttpContext context, RemoteAgentControllerService service, CancellationToken token) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, service);
    if (identity is null) return Results.Unauthorized();
    var command = await service.WaitForCommandAsync(identity, token);
    return command is null ? Results.NoContent() : Results.Json(command);
});
app.MapPost("/agent/commands/{commandId}/result", async (string commandId, RemoteAgentCommandResult body, HttpContext context,
    RemoteAgentControllerService service, CredentialVaultService credentials) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, service);
    if (identity is null) return Results.Unauthorized();
    var command = await service.GetCommandAsync(commandId);
    if (command is { AgentId: var owner, Kind: "response_action", ActionKey: "rotate_local_admin_password" } &&
        owner == identity && body.Data is JsonObject secret && secret["password"]?.ToString() is { Length: > 0 } password)
    {
        var username = secret["username"]?.ToString() ?? "LocalRmmAdmin";
        var rotatedAt = secret["rotated_at"]?.ToString() ?? DatabaseService.UtcNow();
        var hostname = await service.GetAgentHostnameAsync(identity) ?? identity;
        var credentialId = await credentials.StoreAsync(identity, hostname, username, password, rotatedAt);
        body = body with { Data = new JsonObject { ["credential_id"] = credentialId, ["password_stored"] = true, ["username"] = username, ["rotated_at"] = rotatedAt } };
    }
    return await service.ReportResultAsync(identity, commandId, body)
        ? Results.Ok(new { ok = true }) : Results.NotFound();
});
app.MapGet("/agent/transfers/{transferId}", async (string transferId, HttpContext context,
    RemoteAgentControllerService agents, RemoteTransferService transfers) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, agents);
    if (identity is null) return Results.Unauthorized();
    var transfer = await transfers.OpenAgentDownloadAsync(identity, transferId);
    return transfer is null
        ? Results.NotFound()
        : Results.File(transfer.LocalPath, transfer.ContentType, transfer.FileName, enableRangeProcessing: false);
});
app.MapPut("/agent/transfers/{transferId}", async (string transferId, HttpContext context,
    RemoteAgentControllerService agents, RemoteTransferService transfers, CancellationToken token) =>
{
    var identity = await AuthenticateAgentAsync(context.Request, agents);
    if (identity is null) return Results.Unauthorized();
    var encodedName = context.Request.Headers["X-PCMA-File-Name"].ToString();
    var fileName = string.IsNullOrWhiteSpace(encodedName) ? null : Uri.UnescapeDataString(encodedName);
    var result = await transfers.AcceptAgentUploadAsync(identity, transferId, context.Request.Body,
        context.Request.ContentLength, fileName, context.Request.ContentType, token);
    return result.Ok ? Results.Ok(new { ok = true, size_bytes = result.Transfer!.SizeBytes })
        : Results.BadRequest(new { error = result.Error });
});
app.MapMethods("/agent/{**unmatched}", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], () => Results.NotFound());

app.MapGet("/api/agents", (RemoteAgentControllerService service) => service.ListAgentsAsync());
app.MapGet("/api/agents/network-suggestions", (AgentPackageService service) => Results.Json(service.NetworkSuggestions()));
app.MapPost("/api/agents/package", async (AgentPackageRequest body, AgentPackageService service) =>
{
    var package = await service.CreateAsync(body.ControllerUrl);
    return package.Ok
        ? Results.File(package.Bytes!, "application/zip", package.FileName)
        : Results.BadRequest(new { error = package.Error });
});
app.MapPost("/api/agents/{agentId}/commands", async (string agentId, QueueAgentCommandRequest body, RemoteAgentControllerService service) =>
{
    var result = await service.QueueCommandAsync(agentId, body);
    return result.Ok ? Results.Json(new { command_id = result.CommandId }) : Results.BadRequest(new { error = result.Error });
});
app.MapGet("/api/agents/commands/{commandId}", async (string commandId, RemoteAgentControllerService service) =>
    await service.GetCommandAsync(commandId) is { } command ? Results.Json(command) : Results.NotFound());
app.MapGet("/api/agents/{agentId}/report", async (string agentId, string? format, RemoteAgentControllerService service, CancellationToken token) =>
{
    var (ok, error, command) = await service.QueueCommandAndWaitAsync(agentId,
        new QueueAgentCommandRequest("endpoint_report", "endpoint_report"), TimeSpan.FromSeconds(60), token);
    if (!ok || command is null) return Results.BadRequest(new { error = error ?? "The endpoint did not respond." });
    if (command.Status != "completed") return Results.BadRequest(new { error = command.Error ?? "The endpoint report failed." });
    var report = command.Result?["data"]?.Deserialize<EndpointReport>(JsonDefaults.Options);
    if (report is null) return Results.BadRequest(new { error = "The endpoint returned an unreadable report." });
    if (string.Equals(format, "html", StringComparison.OrdinalIgnoreCase))
    {
        var rows = string.Join("", report.Policies.Select(x => $"<tr><td>{WebUtility.HtmlEncode(x["title"]?.ToString())}</td><td>{WebUtility.HtmlEncode(x["status"]?.ToString())}</td><td>{WebUtility.HtmlEncode(x["details"]?.ToString())}</td></tr>"));
        var html = $"<!doctype html><meta charset='utf-8'><title>Endpoint Report</title><h1>Endpoint Report</h1><p>Generated {report.GeneratedAt}</p><table border='1' cellpadding='6'><tr><th>Policy</th><th>Status</th><th>Details</th></tr>{rows}</table><pre>{WebUtility.HtmlEncode(report.State.ToJsonString(JsonDefaults.Pretty))}</pre>";
        return Results.File(Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", "endpoint-report.html");
    }
    return Results.Json(report);
});
app.MapGet("/api/agents/groups", async (RemoteAgentControllerService service) => Results.Json(await service.GetGroupsSummaryAsync()));
app.MapPost("/api/agents/{agentId}/group", async (string agentId, JsonElement body, RemoteAgentControllerService service) =>
{
    var group = body.TryGetProperty("group", out var g) ? g.GetString() ?? "Ungrouped" : "Ungrouped";
    return await service.UpdateAgentGroupAsync(agentId, group) ? Results.Ok(new { ok = true }) : Results.NotFound();
});
app.MapDelete("/api/agents/{agentId}", async (string agentId, RemoteAgentControllerService agents, RemoteTransferService transfers) =>
{
    var result = await agents.RemoveAgentAsync(agentId);
    if (!result.Ok) return Results.NotFound(new { error = result.Error });
    await transfers.DeleteAgentTransfersAsync(agentId);
    return Results.Ok(new { ok = true });
});
app.MapPost("/api/agents/{agentId}/files", async (string agentId, HttpContext context,
    RemoteTransferService transfers, RemoteAgentControllerService agents, CancellationToken token) =>
{
    if (!context.Request.HasFormContentType) return Results.BadRequest(new { error = "Use multipart form data." });
    var form = await context.Request.ReadFormAsync(token);
    var file = form.Files.GetFile("file");
    var destination = form["destination_path"].ToString();
    if (file is null) return Results.BadRequest(new { error = "Choose a file to send." });
    await using var source = file.OpenReadStream();
    var created = await transfers.CreateOutboundAsync(agentId, file.FileName, file.ContentType, file.Length, source, destination, token);
    if (!created.Ok) return Results.BadRequest(new { error = created.Error });
    var queued = await agents.QueueCommandAsync(agentId, new QueueAgentCommandRequest("file_receive", "file_receive", new JsonObject
    {
        ["transfer_id"] = created.TransferId,
        ["destination_path"] = destination,
        ["file_name"] = Path.GetFileName(file.FileName)
    }));
    if (!queued.Ok)
    {
        await transfers.DeleteAsync(created.TransferId!);
        return Results.BadRequest(new { error = queued.Error });
    }
    return Results.Json(new { transfer_id = created.TransferId, command_id = queued.CommandId });
});
app.MapPost("/api/agents/{agentId}/files/request", async (string agentId, JsonElement body,
    RemoteTransferService transfers, RemoteAgentControllerService agents) =>
{
    var sourcePath = body.TryGetProperty("source_path", out var path) ? path.GetString()?.Trim() ?? "" : "";
    var fileName = sourcePath.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "endpoint-file.bin";
    var created = await transfers.CreateIncomingAsync(agentId, fileName, sourcePath, "file");
    if (!created.Ok) return Results.BadRequest(new { error = created.Error });
    var queued = await agents.QueueCommandAsync(agentId, new QueueAgentCommandRequest("file_send", "file_send", new JsonObject
    {
        ["transfer_id"] = created.TransferId,
        ["source_path"] = sourcePath
    }));
    if (!queued.Ok)
    {
        await transfers.DeleteAsync(created.TransferId!);
        return Results.BadRequest(new { error = queued.Error });
    }
    return Results.Json(new { transfer_id = created.TransferId, command_id = queued.CommandId });
});
app.MapPost("/api/agents/{agentId}/remote-view/frame", async (string agentId,
    RemoteTransferService transfers, RemoteAgentControllerService agents) =>
{
    var created = await transfers.CreateIncomingAsync(agentId, "remote-view.jpg", null, "screen");
    if (!created.Ok) return Results.BadRequest(new { error = created.Error });
    var queued = await agents.QueueCommandAsync(agentId, new QueueAgentCommandRequest("screen_capture", "screen_capture", new JsonObject
    {
        ["transfer_id"] = created.TransferId
    }));
    if (!queued.Ok)
    {
        await transfers.DeleteAsync(created.TransferId!);
        return Results.BadRequest(new { error = queued.Error });
    }
    return Results.Json(new { transfer_id = created.TransferId, command_id = queued.CommandId });
});
app.MapGet("/api/agents/{agentId}/remote-view/live-frame", async (string agentId, HttpContext context,
    RemoteTransferService transfers, RemoteAgentControllerService agents, CancellationToken token) =>
{
    var created = await transfers.CreateIncomingAsync(agentId, "remote-view.jpg", null, "screen");
    if (!created.Ok) return Results.BadRequest(new { error = created.Error });
    var result = await agents.QueueCommandAndWaitAsync(agentId,
        new QueueAgentCommandRequest("screen_capture", "screen_capture", new JsonObject { ["transfer_id"] = created.TransferId }),
        TimeSpan.FromSeconds(95), token);
    if (!result.Ok || result.Result?.Status != "completed")
    {
        await transfers.DeleteAsync(created.TransferId!);
        return Results.BadRequest(new { error = result.Error ?? result.Result?.Error ?? result.Result?.Result?["output"]?.ToString() ?? "The endpoint did not return a frame." });
    }
    var frame = await transfers.GetReadyAsync(created.TransferId!);
    if (frame is null)
    {
        await transfers.DeleteAsync(created.TransferId!);
        return Results.NotFound(new { error = "The captured frame was not received." });
    }
    var bytes = await File.ReadAllBytesAsync(frame.LocalPath, token);
    await transfers.DeleteAsync(created.TransferId!);
    context.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
    return Results.File(bytes, "image/jpeg");
});
app.MapPost("/api/agents/{agentId}/remote-control/start", async (string agentId, RemoteAgentControllerService agents) =>
{
    var sessionToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    var queued = await agents.QueueCommandAsync(agentId, new QueueAgentCommandRequest("remote_control_start", "remote_control_start", new JsonObject
    {
        ["session_token"] = sessionToken
    }));
    return queued.Ok
        ? Results.Json(new { session_token = sessionToken, command_id = queued.CommandId })
        : Results.BadRequest(new { error = queued.Error });
});
app.MapPost("/api/agents/{agentId}/remote-control/stop", async (string agentId, JsonElement body, RemoteAgentControllerService agents) =>
{
    var sessionToken = body.TryGetProperty("session_token", out var token) ? token.GetString() ?? "" : "";
    var queued = await agents.QueueCommandAsync(agentId, new QueueAgentCommandRequest("remote_control_stop", "remote_control_stop", new JsonObject
    {
        ["session_token"] = sessionToken
    }));
    return queued.Ok ? Results.Json(new { command_id = queued.CommandId }) : Results.BadRequest(new { error = queued.Error });
});
app.MapPost("/api/agents/{agentId}/remote-control/input", async (string agentId, JsonElement body, RemoteAgentControllerService agents, CancellationToken token) =>
{
    var payload = JsonNode.Parse(body.GetRawText()) as JsonObject;
    if (payload is null) return Results.BadRequest(new { error = "Invalid remote input payload." });
    var result = await agents.QueueCommandAndWaitAsync(agentId,
        new QueueAgentCommandRequest("remote_input", "remote_input", payload), TimeSpan.FromSeconds(10), token);
    return result.Ok && result.Result?.Status == "completed"
        ? Results.Ok(new { ok = true })
        : Results.BadRequest(new { error = result.Error ?? result.Result?.Error ?? result.Result?.Result?["output"]?.ToString() ?? "The endpoint rejected remote input." });
});
app.MapGet("/api/agents/transfers/{transferId}", async (string transferId, RemoteTransferService transfers) =>
{
    var transfer = await transfers.GetReadyAsync(transferId);
    return transfer is null
        ? Results.NotFound(new { error = "Transfer is not ready or has expired." })
        : Results.File(transfer.LocalPath, transfer.ContentType, transfer.FileName, enableRangeProcessing: false);
});

app.MapGet("/api/settings-panel/{panel}", async (string panel, SystemSettingsService service, CancellationToken token) =>
{
    var response = await service.GetAsync(panel, token);
    return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPost("/api/settings-panel/{panel}", async (string panel, JsonElement body, SystemSettingsService service, CancellationToken token) =>
{
    var response = await service.SetAsync(panel, body, token);
    return Results.Json(response.Body, statusCode: response.Status);
});

app.MapGet("/api/endpoint/overview", (EndpointService service) => service.OverviewAsync());
app.MapPost("/api/endpoint/scan", async (EndpointService service, DatabaseService db, CancellationToken token) =>
{
    var state = await service.CollectStateAsync(token);
    var policies = await service.EvaluatePoliciesAsync(state, token);
    if (state["collection_status"]?.ToString() == "ok")
    {
        var defender = state["defender"] as JsonObject;
        if (defender is not null)
        {
            var protectedState = defender["AntivirusEnabled"]?.GetValue<bool>() == true && defender["RealTimeProtectionEnabled"]?.GetValue<bool>() == true;
            await db.LogActionAsync("defender", "Defender Protection (endpoint scan)", defender.ToJsonString(), new Dictionary<string, object?> { ["status"] = protectedState ? "ok" : "error", ["detail"] = protectedState ? "Enabled" : "Check manually" });
        }
        var disks = state["disks"] switch { JsonArray a => a, JsonObject o => new JsonArray(o.DeepClone()), _ => new JsonArray() };
        if (disks.Count > 0)
        {
            var diskItems = new List<object>(); var low = false;
            foreach (var node in disks.OfType<JsonObject>())
            {
                var free = double.TryParse(node["FreePercent"]?.ToString(), out var value) ? value : 100;
                low |= free < 15;
                diskItems.Add(new { text = $"Drive {node["DeviceID"]} {free}% free" });
            }
            await db.LogActionAsync("disk", "Disk Space (endpoint scan)", string.Join(Environment.NewLine, diskItems), new Dictionary<string, object?> { ["status"] = low ? "warn" : "ok", ["detail"] = low ? "Low on one or more drives" : "OK", ["items"] = diskItems });
        }
        if (DateTime.TryParse(state["last_update"]?["InstalledOn"]?.ToString(), out var installed))
        {
            var age = (DateTime.UtcNow - installed.ToUniversalTime()).Days;
            var output = $"LastInstalledOn: {installed:o}{Environment.NewLine}DaysSince: {age}";
            await db.LogActionAsync("os_update_age", "Days Since Last OS Update Installed (endpoint scan)", output,
                new Dictionary<string, object?> { ["status"] = age >= 90 ? "error" : age >= 30 ? "warn" : "ok", ["detail"] = $"Last update was {age} day(s) ago" });
        }
    }
    return Results.Json(new { state, policies });
});

app.MapGet("/api/policy-profiles", (EndpointService service) => service.ProfilesAsync());
app.MapPost("/api/policy-profiles", async (JsonElement body, EndpointService service) =>
{
    var response = await service.CreateProfileAsync(body); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPut("/api/policy-profiles/{id:long}", async (long id, JsonElement body, EndpointService service) =>
{
    var response = await service.UpdateProfileAsync(id, body); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapDelete("/api/policy-profiles/{id:long}", async (long id, EndpointService service) =>
{
    var response = await service.DeleteProfileAsync(id); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPost("/api/device-policy-assignment", async (JsonElement body, EndpointService service) =>
{
    var response = await service.AssignProfileAsync(body); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPost("/api/endpoint/policies", async (JsonElement body, EndpointService service) =>
{
    var response = await service.UpdatePolicyAsync(body); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPost("/api/endpoint/findings/{id:long}", async (long id, JsonElement body, EndpointService service) =>
{
    var response = await service.SetFindingStatusAsync(id, body); return Results.Json(response.Body, statusCode: response.Status);
});
app.MapPost("/api/endpoint/remediate", async (JsonElement body, EndpointService service, CancellationToken token) =>
{
    var action = body.TryGetProperty("action_key", out var key) ? key.GetString() ?? "" : "";
    long? finding = body.TryGetProperty("finding_id", out var findingNode) && findingNode.TryGetInt64(out var id) ? id : null;
    try { return Results.Json(await service.RemediateAsync(action, finding, token)); }
    catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
});
app.MapPost("/api/endpoint/respond", async (JsonObject body, ResponseActionService responses,
    CuratedPackageService packages, CredentialVaultService credentials, DatabaseService db, CancellationToken token) =>
{
    var action = body["action_key"]?.ToString() ?? "";
    var payload = body["payload"] as JsonObject ?? new JsonObject();
    if (action == "install_catalog_app")
    {
        if (!long.TryParse(payload["catalog_id"]?.ToString(), out var id) || await packages.ResolveAsync(id) is not { } wingetId)
            return Results.BadRequest(new { error = "Choose an application from the curated catalog." });
        payload = new JsonObject { ["winget_id"] = wingetId };
    }
    var result = await responses.ExecuteAsync(action, payload, token);
    if (action == "rotate_local_admin_password" && result.Data?["password"]?.ToString() is { Length: > 0 } password)
    {
        var username = result.Data["username"]?.ToString() ?? "LocalRmmAdmin";
        var rotatedAt = result.Data["rotated_at"]?.ToString() ?? DatabaseService.UtcNow();
        var credentialId = await credentials.StoreAsync("local", Environment.MachineName, username, password, rotatedAt);
        result = result with { Data = new JsonObject { ["credential_id"] = credentialId, ["password_stored"] = true, ["username"] = username, ["rotated_at"] = rotatedAt } };
    }
    await db.LogActionAsync(action, "Response action: " + action, result.Output);
    return Results.Json(result, statusCode: result.Status == "ok" ? 200 : 400);
});
app.MapGet("/api/endpoint/accounts", async (EndpointService service, CancellationToken token) =>
{
    var state = await service.CollectStateAsync(token); return Results.Json(new { accounts = state["local_accounts"], administrators = state["local_admins"] });
});
app.MapGet("/api/endpoint/scripts", (EndpointService service) => Results.Json(service.ScriptCatalog()));
app.MapGet("/api/endpoint/report", async (string? format, EndpointService service, CancellationToken token) =>
{
    var payload = await service.ReportAsync(token);
    if (string.Equals(format, "html", StringComparison.OrdinalIgnoreCase))
    {
        var rows = string.Join("", payload.Policies.Select(x => $"<tr><td>{WebUtility.HtmlEncode(x["title"]?.ToString())}</td><td>{WebUtility.HtmlEncode(x["status"]?.ToString())}</td><td>{WebUtility.HtmlEncode(x["details"]?.ToString())}</td></tr>"));
        var html = $"<!doctype html><meta charset='utf-8'><title>Endpoint Report</title><h1>Endpoint Report</h1><p>Generated {payload.GeneratedAt}</p><table border='1' cellpadding='6'><tr><th>Policy</th><th>Status</th><th>Details</th></tr>{rows}</table><pre>{WebUtility.HtmlEncode(payload.State.ToJsonString(JsonDefaults.Pretty))}</pre>";
        return Results.File(Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", "endpoint-report.html");
    }
    return Results.Json(payload);
});
app.MapGet("/api/endpoint/support-bundle", async (EndpointService service, CancellationToken token) =>
    Results.File(await service.CreateSupportBundleAsync(token), "application/zip", "endpoint-support-bundle.zip"));

app.MapGet("/api/settings", async (SettingsService service) => Results.Json(PublicSettings(await service.LoadAsync())));
app.MapPost("/api/settings", async (JsonElement body, SettingsService service, DatabaseService db) =>
{
    var settings = await service.LoadAsync(); SettingsService.ApplyPatch(settings, body); await service.SaveAsync(settings); await db.PurgeAsync(settings); return Results.Json(PublicSettings(settings));
});
app.MapGet("/api/alerts", (string? status, int? limit, AlertService alerts) => alerts.ListAsync(status, limit ?? 200));
app.MapPost("/api/alerts/{id:long}/status", async (long id, JsonElement body, AlertService alerts) =>
{
    var status = body.TryGetProperty("status", out var value) ? value.GetString() ?? "" : "";
    return await alerts.SetStatusAsync(id, status) ? Results.Ok(new { ok = true }) : Results.BadRequest(new { error = "Invalid alert or status." });
});
app.MapPost("/api/alerts/test", async (AlertService alerts, CancellationToken token) =>
{
    var now = DatabaseService.UtcNow();
    await alerts.RaiseAsync("local", Environment.MachineName, new EndpointAlert("notification:test:" + Guid.NewGuid().ToString("N"), "test", "low", "Test alert", "Outbound alert delivery test from localRMM.", now, now), true, token);
    return Results.Ok(new { ok = true });
});
app.MapGet("/api/curated-packages", (CuratedPackageService packages) => packages.ListAsync());
app.MapPost("/api/curated-packages", async (JsonElement body, CuratedPackageService packages) =>
{
    var name = body.TryGetProperty("name", out var nameNode) ? nameNode.GetString() ?? "" : "";
    var wingetId = body.TryGetProperty("winget_id", out var idNode) ? idNode.GetString() ?? "" : "";
    var result = await packages.AddAsync(name, wingetId);
    return result.Ok ? Results.Ok(new { ok = true }) : Results.BadRequest(new { error = result.Error });
});
app.MapDelete("/api/curated-packages/{id:long}", async (long id, CuratedPackageService packages) =>
    await packages.DeleteAsync(id) ? Results.Ok(new { ok = true }) : Results.NotFound());
app.MapGet("/api/credentials", (CredentialVaultService credentials) => credentials.ListAsync());
app.MapPost("/api/credentials/{id:long}/reveal", async (long id, CredentialVaultService credentials, DatabaseService db) =>
{
    var credential = await credentials.RevealAsync(id);
    if (credential is null) return Results.NotFound();
    await db.LogActionAsync("credential_reveal", "Managed credential revealed", $"Credential record {id} was revealed by an authenticated dashboard user.");
    return Results.Json(credential);
});
app.MapGet("/api/agent/status", (AgentRuntime agent) => Results.Json(new
{
    mode = agent.IsWindowsService ? "windows_service_agent" : agent.IsDashboardProxy ? "dashboard_proxy" : "interactive",
    privileged_agent = agent.IsPrivilegedAgent,
    transport = agent.IsWindowsService ? "named_pipe" : "localhost_http"
}));
app.MapGet("/api/maintenance/status", (MaintenanceOrchestratorService service, CancellationToken token) => service.GetStatusAsync(token));
app.MapPost("/api/maintenance/settings", async (JsonElement body, MaintenanceOrchestratorService service, CancellationToken token) =>
{
    var response = await service.UpdatePolicyAsync(body, token);
    return Results.Json(new { ok = response.Ok, message = response.Message, status = response.Status }, statusCode: response.Ok ? 200 : 400);
});
app.MapPost("/api/maintenance/postpone", async (MaintenanceOrchestratorService service, CancellationToken token) =>
{
    var response = await service.PostponeAsync(token);
    return Results.Json(new { ok = response.Ok, message = response.Message, status = response.Status }, statusCode: response.Ok ? 200 : 409);
});
app.MapPost("/api/maintenance/presence", (JsonElement body, MaintenanceOrchestratorService service) =>
{
    var sessionId = body.TryGetProperty("session_id", out var session) && session.TryGetInt32(out var id) ? id : 0;
    var presentation = body.TryGetProperty("presentation_or_fullscreen", out var fullScreen) && fullScreen.GetBoolean();
    var busy = body.TryGetProperty("user_busy", out var userBusy) && userBusy.GetBoolean();
    var state = body.TryGetProperty("state", out var stateNode) ? stateNode.GetString() ?? "Unknown" : "Unknown";
    var observed = body.TryGetProperty("observed_at", out var observedNode) && observedNode.TryGetDateTimeOffset(out var timestamp) ? timestamp : DateTimeOffset.UtcNow;
    service.RecordPresence(sessionId, presentation, busy, state, observed);
    return Results.Json(new { ok = true });
});
app.MapPost("/api/dashboard/run", async (JobService jobs, CheckService checks) =>
{
    var ids = new Dictionary<string, string>
    {
        ["os_updates"] = jobs.Start(t => checks.RunAsync("os_updates", t), "os_updates", "OS Updates"),
        ["app_updates"] = jobs.Start(t => checks.RunAsync("app_updates", t), "app_updates", "App Updates"),
        ["defender"] = jobs.Start(t => checks.RunAsync("defender", t), "defender", "Defender Protection"),
        ["disk"] = jobs.Start(t => checks.RunAsync("disk", t), "disk", "Disk Space")
    };
    await Task.CompletedTask; return Results.Json(ids);
});

app.MapGet("/api/endpoint/get-catalog", () => Results.Json(ActionCatalog.GetCatalog.Select(x => new { key = x.Key, category = x.Category, description = x.Description, label = ActionCatalog.Actions.GetValueOrDefault(x.Key)?.Label ?? x.Key })));
app.MapGet("/api/endpoint/set-catalog", () => Results.Json(ActionCatalog.SetCatalog));
app.MapPost("/api/run/{action}", (string action, JobService jobs, CheckService checks) =>
{
    if (!ActionCatalog.Actions.TryGetValue(action, out var definition)) return Results.NotFound();
    var id = jobs.Start(t => checks.RunAsync(action, t), action, definition.Label); return Results.Json(new { job_id = id });
});
app.MapGet("/api/job/{id}", (string id, JobService jobs) => jobs.TryGet(id, out var state) ? Results.Json(state) : Results.NotFound());

app.MapPost("/api/apps/list", (JobService jobs, CheckService checks) =>
{
    var id = jobs.Start(async token =>
    {
        var (output, apps) = await checks.ListAppsAsync(token);
        return new ActionResult { Output = output, Extra = new Dictionary<string, object?> { ["apps"] = apps, ["items"] = apps.Select(x => x["name"]).ToArray(), ["detail"] = $"{apps.Count} apps installed" } };
    }, "apps_list", "Load Installed Apps List");
    return Results.Json(new { job_id = id });
});
app.MapPost("/api/apps/uninstall", (JsonElement body, JobService jobs, ProcessRunner runner) =>
{
    var name = body.TryGetProperty("name", out var n) ? (n.GetString() ?? "").Trim() : "";
    var id = body.TryGetProperty("id", out var i) ? (i.GetString() ?? "").Trim() : "";
    if (name.Length == 0) return Results.BadRequest(new { error = "Missing app name" });
    if (name.Length > 300 || id.Length > 300) return Results.BadRequest(new { error = "App identifier is too long" });
    var arguments = id.Length > 0 ? new[] { "uninstall", "--id", id, "--accept-source-agreements" } : new[] { "uninstall", "--name", name, "--accept-source-agreements" };
    var job = jobs.Start(async token => { var result = await runner.RunWingetAsync(arguments, 180, token); return new ActionResult { Output = result.Output }; }, "apps_uninstall", "Uninstall " + name);
    return Results.Json(new { job_id = job });
});
app.MapGet("/api/apps/export.csv", async (CheckService checks, CancellationToken token) =>
{
    var (_, apps) = await checks.ListAppsAsync(token);
    static string Csv(string value) => "\"" + value.Replace("\"", "\"\"") + "\"";
    var csv = "Name,Id\r\n" + string.Join("\r\n", apps.Select(x => Csv(x["name"]) + "," + Csv(x["id"])));
    return Results.File(Encoding.UTF8.GetBytes(csv), "text/csv", "software_inventory.csv");
});

app.MapPost("/api/schedule", async (JsonElement body, SettingsService service, SchedulerService scheduler, DatabaseService db, CancellationToken token) =>
{
    var frequency = body.TryGetProperty("frequency", out var f) ? f.GetString() ?? "Disabled" : "Disabled";
    var time = body.TryGetProperty("time", out var t) ? t.GetString() ?? "09:00" : "09:00";
    if (!new[] { "Disabled", "Daily", "Weekly" }.Contains(frequency)) return Results.BadRequest(new { error = "Invalid schedule frequency" });
    if (!Regex.IsMatch(time, "^(?:[01]\\d|2[0-3]):[0-5]\\d$")) return Results.BadRequest(new { error = "Invalid schedule time; expected HH:MM" });
    var settings = await service.LoadAsync(token); settings.ScheduleFrequency = frequency; settings.ScheduleTime = time; await service.SaveAsync(settings, token);
    var output = await scheduler.ConfigureMainAsync(settings, token); await db.LogActionAsync("schedule_save", $"Save Schedule ({frequency})", output);
    return Results.Json(new { output });
});
app.MapPost("/api/schedule/remove", async (SettingsService service, SchedulerService scheduler, DatabaseService db, CancellationToken token) =>
{
    var settings = await service.LoadAsync(token); settings.ScheduleFrequency = "Disabled"; await service.SaveAsync(settings, token);
    var output = await scheduler.ConfigureMainAsync(settings, token); await db.LogActionAsync("schedule_remove", "Remove Schedule", output); return Results.Json(new { output });
});

app.MapGet("/api/history", (AppPaths paths) =>
{
    var files = Directory.Exists(paths.Logs) ? Directory.EnumerateFiles(paths.Logs).Select(Path.GetFileName).Where(x => x is not null).OrderByDescending(x => x).ToArray() : [];
    return Results.Json(new { files, total = files.Length });
});
app.MapGet("/api/history/{filename}", (string filename, AppPaths paths) =>
{
    var safeName = Path.GetFileName(filename); if (!string.Equals(filename, safeName, StringComparison.Ordinal)) return Results.BadRequest();
    var path = Path.Combine(paths.Logs, safeName); return File.Exists(path) ? Results.File(path, "text/plain") : Results.NotFound();
});
app.MapGet("/api/analytics", (int? days, DatabaseService db) => db.GetAnalyticsAsync(days ?? 14));
app.MapGet("/api/activity", (int? limit, DatabaseService db) => db.GetActivityAsync(limit ?? 15));
app.MapGet("/api/activity/{id:long}", async (long id, DatabaseService db) => await db.GetActivityDetailAsync(id) is { } row ? Results.Json(row) : Results.NotFound());
app.MapPost("/api/windows-update-settings", async (DatabaseService db, AgentRuntime agent) =>
{
    if (OperatingSystem.IsWindows() && !agent.IsWindowsService)
        Process.Start(new ProcessStartInfo("ms-settings:windowsupdate") { UseShellExecute = true });
    if (!agent.IsDashboardProxy)
        await db.LogActionAsync("open_settings", "Open Windows Update Settings", "Opened Settings > Windows Update.", new Dictionary<string, object?> { ["status"] = "ok" });
    return Results.Json(new { ok = true });
});

app.MapFallbackToFile("index.html");

Console.WriteLine(serviceMode
    ? $"localRMM privileged agent listening on named pipe {AgentRuntime.PipeName}"
    : "localRMM running at http://127.0.0.1:5000");
if (OperatingSystem.IsWindows() && !serviceMode && !args.Contains("--no-browser", StringComparer.OrdinalIgnoreCase))
    _ = Task.Run(async () => { await Task.Delay(1200); Process.Start(new ProcessStartInfo("http://127.0.0.1:5000") { UseShellExecute = true }); });
await app.RunAsync();

static bool IsLoopbackHost(string host) =>
    host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
    host == "127.0.0.1" ||
    host == "::1" ||
    host == "[::1]";

static async Task<string?> AuthenticateAgentAsync(HttpRequest request, RemoteAgentControllerService service)
{
    var agentId = request.Headers["X-PCMA-Agent-Id"].ToString();
    var secret = request.Headers["X-PCMA-Agent-Secret"].ToString();
    return await service.AuthenticateAsync(agentId, secret) ? agentId : null;
}

static JsonObject PublicSettings(AppSettings settings)
{
    var value = JsonSerializer.SerializeToNode(settings, JsonDefaults.Options) as JsonObject ?? new JsonObject();
    value.Remove("smtp_password");
    value.Remove("smtp_password_protected");
    return value;
}
