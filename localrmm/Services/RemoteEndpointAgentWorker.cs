using System.Net.Http.Json;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class RemoteEndpointAgentWorker : BackgroundService
{
    private readonly HttpClient _http;
    private readonly RemoteAgentOptions _options;
    private readonly CheckService _checks;
    private readonly EndpointService _endpoint;
    private readonly SystemSettingsService _settings;
    private readonly ProcessRunner _runner;
    private readonly ResponseActionService _responses;
    private readonly AlertService _alerts;
    private readonly ILogger<RemoteEndpointAgentWorker> _logger;
    private readonly string _dataRoot;
    private readonly string _identityPath;
    private readonly string _statusPath;
    private readonly string _deviceId;
    private RemoteAgentIdentity? _identity;

    private sealed record AgentStatus(string State, string Message, string UpdatedAt, string? AgentId = null);
    private sealed class AgentIdentityRejectedException : Exception
    {
        public AgentIdentityRejectedException() : base("The controller rejected the stored endpoint identity.") { }
    }

    public RemoteEndpointAgentWorker(
        HttpClient http,
        RemoteAgentOptions options,
        CheckService checks,
        EndpointService endpoint,
        SystemSettingsService settings,
        ProcessRunner runner,
        ResponseActionService responses,
        AlertService alerts,
        ILogger<RemoteEndpointAgentWorker> logger)
    {
        _http = http;
        _options = options;
        _checks = checks;
        _endpoint = endpoint;
        _settings = settings;
        _runner = runner;
        _responses = responses;
        _alerts = alerts;
        _logger = logger;
        _dataRoot = DataRoot();
        Directory.CreateDirectory(_dataRoot);
        _identityPath = Path.Combine(_dataRoot, "identity.json");
        _statusPath = Path.Combine(_dataRoot, "agent-status.json");
        _deviceId = StableDeviceId();
    }

    public static int PrintStatus()
    {
        var path = Path.Combine(DataRoot(), "agent-status.json");
        if (!File.Exists(path))
        {
            Console.WriteLine("Endpoint status: waiting for the agent service to start.");
            return 2;
        }
        try
        {
            var status = JsonSerializer.Deserialize<AgentStatus>(File.ReadAllText(path), JsonDefaults.Options);
            if (status is null) throw new InvalidDataException();
            Console.WriteLine($"Endpoint status: {status.Message}");
            return status.State switch
            {
                "online" or "enrolled" => 0,
                "token_already_used" or "token_expired" or "token_invalid" or "token_missing" or "endpoint_removed" => 3,
                _ => 2
            };
        }
        catch
        {
            Console.WriteLine("Endpoint status: the agent status file could not be read.");
            return 2;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            _logger.LogError("The endpoint agent supports only Windows 10 and Windows 11.");
            return;
        }
        if (!Uri.TryCreate(_options.ControllerUrl, UriKind.Absolute, out var controller) || controller.Scheme != "https")
        {
            _logger.LogError("ControllerUrl must be a valid HTTPS URL in agentsettings.json.");
            return;
        }
        if (string.IsNullOrWhiteSpace(_options.ControllerCertificateSha256))
        {
            _logger.LogError("The pinned controller certificate fingerprint is missing from agentsettings.json.");
            return;
        }
        _http.BaseAddress = new Uri(controller.GetLeftPart(UriPartial.Authority).TrimEnd('/') + "/");
        _identity = await LoadIdentityAsync(stoppingToken);
        WriteStatus(_identity is null ? "starting" : "identity_loaded",
            _identity is null ? "Starting enrollment." : "Stored endpoint identity loaded; connecting to the controller.");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                _identity ??= await EnrollAsync(stoppingToken);
                if (_identity is null)
                {
                    await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
                    continue;
                }

                await HeartbeatAsync(stoppingToken);
                await SendAlertsAsync(stoppingToken);
                WriteStatus("online", "Connected to the controller and online.", _identity.AgentId);
                var nextHeartbeat = DateTimeOffset.UtcNow.AddSeconds(10);
                while (!stoppingToken.IsCancellationRequested)
                {
                    var command = await PollAsync(stoppingToken);
                    if (command is not null) await ExecuteAndReportAsync(command, stoppingToken);
                    if (DateTimeOffset.UtcNow >= nextHeartbeat)
                    {
                        await HeartbeatAsync(stoppingToken);
                        await SendAlertsAsync(stoppingToken);
                        WriteStatus("online", "Connected to the controller and online.", _identity.AgentId);
                        nextHeartbeat = DateTimeOffset.UtcNow.AddSeconds(10);
                    }
                    if (command is null) await Task.Delay(TimeSpan.FromSeconds(_options.PollSeconds), stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
            catch (AgentIdentityRejectedException exception)
            {
                _logger.LogWarning(exception, "The stored agent identity was rejected; enrollment will be attempted again.");
                _identity = null;
                try { if (File.Exists(_identityPath)) File.Delete(_identityPath); } catch { }
                WriteStatus("identity_rejected", "The stored identity was rejected. Attempting device-bound enrollment again.");
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            }
            catch (Exception exception)
            {
                _logger.LogWarning(exception, "Controller connection failed; retrying.");
                WriteStatus("connection_error", $"Cannot reach the controller: {exception.Message}", _identity?.AgentId);
                await Task.Delay(TimeSpan.FromSeconds(10 + Random.Shared.Next(0, 6)), stoppingToken);
            }
        }
    }

    private async Task<RemoteAgentIdentity?> EnrollAsync(CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(_options.EnrollmentToken))
        {
            _logger.LogError("No enrollment token is available and this agent has not enrolled.");
            WriteStatus("token_missing", "No enrollment token is available. Create a new endpoint package.");
            return null;
        }
        WriteStatus("enrolling", "Contacting the controller to enroll this endpoint.");
        var request = new AgentEnrollmentRequest(_options.EnrollmentToken, _deviceId, Environment.MachineName,
            Environment.OSVersion.VersionString, AgentVersion());
        using var response = await _http.PostAsJsonAsync("agent/enroll", request, JsonDefaults.Options, token);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadFromJsonAsync<JsonObject>(JsonDefaults.Options, token).ConfigureAwait(false);
            var code = body?["code"]?.ToString() ?? "token_invalid";
            var message = body?["error"]?.ToString() ?? $"Enrollment was rejected with status {(int)response.StatusCode}.";
            WriteStatus(code, message);
            _logger.LogWarning("Agent enrollment was rejected: {Code} - {Message}", code, message);
            return null;
        }
        var identity = await response.Content.ReadFromJsonAsync<RemoteAgentIdentity>(JsonDefaults.Options, token);
        if (identity is null) return null;
        await File.WriteAllTextAsync(_identityPath, JsonSerializer.Serialize(identity, JsonDefaults.Pretty), token);
        WriteStatus("enrolled", "Enrollment succeeded; connecting to the controller.", identity.AgentId);
        _logger.LogInformation("Endpoint enrolled as {AgentId}.", identity.AgentId);
        return identity;
    }

    private async Task HeartbeatAsync(CancellationToken token)
    {
        var heartbeat = new AgentHeartbeatRequest(_deviceId, Environment.MachineName, Environment.OSVersion.VersionString,
            AgentVersion(), Capabilities());
        using var request = Authorized(HttpMethod.Post, "agent/heartbeat", JsonContent.Create(heartbeat, options: JsonDefaults.Options));
        using var response = await _http.SendAsync(request, token);
        EnsureAgentSuccess(response);
    }

    private async Task SendAlertsAsync(CancellationToken token)
    {
        var alerts = await _alerts.SyncBatchAsync();
        if (alerts.Length == 0) return;
        using var request = Authorized(HttpMethod.Post, "agent/alerts", JsonContent.Create(new AgentAlertBatch(Environment.MachineName, alerts), options: JsonDefaults.Options));
        using var response = await _http.SendAsync(request, token);
        EnsureAgentSuccess(response);
    }

    private async Task<RemoteAgentCommand?> PollAsync(CancellationToken token)
    {
        using var request = Authorized(HttpMethod.Get, "agent/commands/next");
        using var response = await _http.SendAsync(request, token);
        if (response.StatusCode == System.Net.HttpStatusCode.NoContent) return null;
        EnsureAgentSuccess(response);
        return await response.Content.ReadFromJsonAsync<RemoteAgentCommand>(JsonDefaults.Options, token);
    }

    private async Task ExecuteAndReportAsync(RemoteAgentCommand command, CancellationToken serviceToken)
    {
        RemoteAgentCommandResult result;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(serviceToken);
            timeout.CancelAfter(TimeSpan.FromMinutes(16));
            var execution = ExecuteCommandAsync(command, timeout.Token);
            while (!execution.IsCompleted)
            {
                await Task.WhenAny(execution, Task.Delay(TimeSpan.FromSeconds(30), timeout.Token));
                if (execution.IsCompleted) break;
                try { await HeartbeatAsync(timeout.Token); }
                catch (Exception exception) when (!timeout.IsCancellationRequested)
                {
                    _logger.LogDebug(exception, "Heartbeat failed while a command was running.");
                }
            }
            result = await execution;
        }
        catch (OperationCanceledException) when (!serviceToken.IsCancellationRequested)
        {
            result = new RemoteAgentCommandResult("failed", "[Error] Remote command timed out.", Error: "Command timed out.");
        }
        catch (Exception exception)
        {
            result = new RemoteAgentCommandResult("failed", $"[Error] {exception.Message}", Error: exception.Message);
        }

        using var request = Authorized(HttpMethod.Post, $"agent/commands/{Uri.EscapeDataString(command.CommandId)}/result",
            JsonContent.Create(result, options: JsonDefaults.Options));
        using var response = await _http.SendAsync(request, serviceToken);
        EnsureAgentSuccess(response);
    }

    private async Task<RemoteAgentCommandResult> ExecuteCommandAsync(RemoteAgentCommand command, CancellationToken token)
    {
        switch (command.Kind.ToLowerInvariant())
        {
            case "check":
            {
                var value = await _checks.RunAsync(command.ActionKey, token);
                var successful = !string.Equals(value.Extra.GetValueOrDefault("status")?.ToString(), "error", StringComparison.OrdinalIgnoreCase);
                return new RemoteAgentCommandResult(successful ? "completed" : "failed", value.Output,
                    JsonSerializer.SerializeToNode(value.Extra, JsonDefaults.Options));
            }
            case "remediation":
            {
                var value = await _endpoint.RemediateAsync(command.ActionKey, null, token);
                var node = JsonSerializer.SerializeToNode(value, JsonDefaults.Options);
                var successful = string.Equals(node?["result"]?.ToString(), "ok", StringComparison.OrdinalIgnoreCase);
                return new RemoteAgentCommandResult(successful ? "completed" : "failed", node?["output"]?.ToString() ?? "Completed.", node);
            }
            case "settings_get":
            {
                var value = await _settings.GetAsync(command.ActionKey, token);
                var node = JsonSerializer.SerializeToNode(value.Body, JsonDefaults.Options);
                return new RemoteAgentCommandResult(value.Status < 400 ? "completed" : "failed", node?.ToJsonString(JsonDefaults.Pretty) ?? "", node);
            }
            case "settings_set":
            {
                var payload = JsonSerializer.Deserialize<JsonElement>((command.Payload ?? new JsonObject()).ToJsonString());
                var value = await _settings.SetAsync(command.ActionKey, payload, token);
                var node = JsonSerializer.SerializeToNode(value.Body, JsonDefaults.Options);
                return new RemoteAgentCommandResult(value.Status < 400 ? "completed" : "failed", node?.ToJsonString(JsonDefaults.Pretty) ?? "", node);
            }
            case "apps_list":
            {
                var (output, apps) = await _checks.ListAppsAsync(token);
                return new RemoteAgentCommandResult("completed", output, JsonSerializer.SerializeToNode(new { apps }, JsonDefaults.Options));
            }
            case "apps_uninstall":
            {
                var name = command.Payload?["name"]?.ToString()?.Trim() ?? "";
                var id = command.Payload?["id"]?.ToString()?.Trim() ?? "";
                if (name.Length is 0 or > 300 || id.Length > 300) throw new ArgumentException("Invalid application identifier.");
                var arguments = id.Length > 0
                    ? new[] { "uninstall", "--id", id, "--accept-source-agreements" }
                    : new[] { "uninstall", "--name", name, "--accept-source-agreements" };
                var value = await _runner.RunWingetAsync(arguments, 180, token);
                return new RemoteAgentCommandResult(value.ExitCode == 0 ? "completed" : "failed", value.Output);
            }
            case "response_action":
            {
                var value = await _responses.ExecuteAsync(command.ActionKey, command.Payload, token);
                return new RemoteAgentCommandResult(value.Status == "ok" ? "completed" : "failed", value.Output, value.Data);
            }
            case "endpoint_scan":
            {
                var state = await _endpoint.CollectStateAsync(token);
                var policies = await _endpoint.EvaluatePoliciesAsync(state, token);
                var node = JsonSerializer.SerializeToNode(new { state, policies }, JsonDefaults.Options);
                var successful = string.Equals(state["collection_status"]?.ToString(), "ok", StringComparison.OrdinalIgnoreCase);
                return new RemoteAgentCommandResult(successful ? "completed" : "failed", node?.ToJsonString(JsonDefaults.Pretty) ?? "", node);
            }
            case "endpoint_report":
            {
                var report = await _endpoint.ReportAsync(token);
                var node = JsonSerializer.SerializeToNode(report, JsonDefaults.Options);
                return new RemoteAgentCommandResult("completed", node?.ToJsonString(JsonDefaults.Pretty) ?? "", node);
            }
            case "file_receive":
            {
                var transferId = RequiredTransferId(command.Payload);
                var requestedPath = command.Payload?["destination_path"]?.ToString() ?? "";
                var fileName = SafeFileName(command.Payload?["file_name"]?.ToString() ?? "transfer.bin");
                var destination = ResolveDestinationPath(requestedPath, fileName);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                destination = AvailablePath(destination);
                var temporary = destination + $".pcma-{Guid.NewGuid():N}.tmp";
                using var request = Authorized(HttpMethod.Get, $"agent/transfers/{Uri.EscapeDataString(transferId)}");
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength is > RemoteTransferService.MaxFileBytes)
                    throw new InvalidDataException("The controller file exceeds the 50 MB transfer limit.");
                long size;
                try
                {
                    await using var input = await response.Content.ReadAsStreamAsync(token);
                    await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous))
                    {
                        await CopyLimitedAsync(input, output, RemoteTransferService.MaxFileBytes, token);
                        size = output.Length;
                    }
                    File.Move(temporary, destination);
                }
                catch
                {
                    try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                    throw;
                }
                var data = JsonSerializer.SerializeToNode(new { transfer_id = transferId, path = destination, size_bytes = size }, JsonDefaults.Options);
                return new RemoteAgentCommandResult("completed", $"Received {fileName} at {destination}.", data);
            }
            case "file_send":
            {
                var transferId = RequiredTransferId(command.Payload);
                var sourcePath = NormalizeEndpointPath(command.Payload?["source_path"]?.ToString() ?? "");
                if (!File.Exists(sourcePath)) throw new FileNotFoundException("The requested endpoint file was not found.", sourcePath);
                var info = new FileInfo(sourcePath);
                if (info.Length is <= 0 or > RemoteTransferService.MaxFileBytes)
                    throw new InvalidDataException("The endpoint file must be between 1 byte and 50 MB.");
                await using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous);
                await UploadTransferAsync(transferId, input, info.Name, "application/octet-stream", token);
                var data = JsonSerializer.SerializeToNode(new { transfer_id = transferId, file_name = info.Name, size_bytes = info.Length }, JsonDefaults.Options);
                return new RemoteAgentCommandResult("completed", $"Uploaded {info.Name} to the controller.", data);
            }
            case "screen_capture":
            {
                var transferId = RequiredTransferId(command.Payload);
                var jpeg = await SessionHelperRequestAsync("capture", null, token);
                if (jpeg.Length == 0) throw new InvalidDataException("The remote-view helper returned an empty frame.");
                await using var input = new MemoryStream(jpeg, writable: false);
                await UploadTransferAsync(transferId, input, "remote-view.jpg", "image/jpeg", token);
                var data = JsonSerializer.SerializeToNode(new { transfer_id = transferId, size_bytes = jpeg.Length }, JsonDefaults.Options);
                return new RemoteAgentCommandResult("completed", "Captured a consented view-only screen frame.", data);
            }
            case "remote_control_start":
            {
                var sessionToken = RequiredSessionToken(command.Payload);
                await SessionHelperRequestAsync("control_start", sessionToken, token);
                return new RemoteAgentCommandResult("completed", "The signed-in user approved remote control for this session.");
            }
            case "remote_control_stop":
            {
                var sessionToken = RequiredSessionToken(command.Payload);
                await SessionHelperRequestAsync("control_stop", sessionToken, token);
                return new RemoteAgentCommandResult("completed", "Remote control was revoked.");
            }
            case "remote_input":
            {
                _ = RequiredSessionToken(command.Payload);
                await SessionHelperRequestAsync("input", (command.Payload ?? new JsonObject()).ToJsonString(JsonDefaults.Options), token);
                return new RemoteAgentCommandResult("completed", "Remote input applied.");
            }
            default:
                throw new ArgumentException("Unsupported remote command kind.");
        }
    }

    private async Task UploadTransferAsync(string transferId, Stream source, string fileName, string contentType, CancellationToken token)
    {
        using var content = new StreamContent(source);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(contentType);
        using var request = Authorized(HttpMethod.Put, $"agent/transfers/{Uri.EscapeDataString(transferId)}", content);
        request.Headers.TryAddWithoutValidation("X-PCMA-File-Name", Uri.EscapeDataString(fileName));
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
    }

    private static async Task<byte[]> SessionHelperRequestAsync(string operation, string? payload, CancellationToken token)
    {
        var sessions = new HashSet<int>();
        var active = unchecked((int)WTSGetActiveConsoleSessionId());
        if (active > 0) sessions.Add(active);
        var processName = Path.GetFileNameWithoutExtension(Environment.ProcessPath) ?? "LocalRmmAgent";
        foreach (var process in Process.GetProcessesByName(processName))
        {
            using (process)
            {
                try { if (process.SessionId > 0) sessions.Add(process.SessionId); }
                catch { }
            }
        }

        Exception? lastError = null;
        foreach (var session in sessions)
        {
            try
            {
                return await RequestSessionHelperAsync(session, operation, payload, TimeSpan.FromSeconds(1), token);
            }
            catch (Exception exception) when (exception is IOException or TimeoutException or OperationCanceledException or InvalidOperationException)
            {
                lastError = exception;
            }
        }

        if (active > 0)
        {
            if (TryStartSessionHelper(active, out var launchError))
            {
                await Task.Delay(TimeSpan.FromSeconds(2), token);
                try
                {
                    return await RequestSessionHelperAsync(active, operation, payload, TimeSpan.FromSeconds(6), token);
                }
                catch (Exception exception) when (exception is IOException or TimeoutException or OperationCanceledException or InvalidOperationException)
                {
                    lastError = exception;
                }
            }
            else if (launchError is not null) lastError = launchError;
        }
        throw new InvalidOperationException(lastError?.Message ??
            "No signed-in user session is available for remote viewing. Sign out and back in after updating the endpoint agent.");
    }

    private static async Task<byte[]> RequestSessionHelperAsync(int session, string operation, string? payload,
        TimeSpan connectWait, CancellationToken token)
    {
        await using var pipe = new NamedPipeClientStream(".", $"LocalRmmEndpointView_{session}", PipeDirection.InOut, PipeOptions.Asynchronous);
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        connectTimeout.CancelAfter(connectWait);
        await pipe.ConnectAsync(connectTimeout.Token);
        using var writer = new BinaryWriter(pipe, Encoding.UTF8, leaveOpen: true);
        writer.Write(operation);
        if (payload is not null) writer.Write(payload);
        writer.Flush();
        using var frameTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        frameTimeout.CancelAfter(TimeSpan.FromSeconds(90));
        var integer = new byte[sizeof(int)];
        await pipe.ReadExactlyAsync(integer, frameTimeout.Token);
        var length = BitConverter.ToInt32(integer);
        if (length == -1)
        {
            await pipe.ReadExactlyAsync(integer, frameTimeout.Token);
            var errorLength = BitConverter.ToInt32(integer);
            if (errorLength is < 0 or > 16 * 1024) throw new InvalidDataException("The remote-view helper returned an invalid error.");
            var error = new byte[errorLength];
            await pipe.ReadExactlyAsync(error, frameTimeout.Token);
            throw new InvalidOperationException(Encoding.UTF8.GetString(error));
        }
        if (length == 0) return [];
        if (length is < 0 or > 15 * 1024 * 1024) throw new InvalidDataException("The remote-view helper returned an invalid frame.");
        var bytes = new byte[length];
        await pipe.ReadExactlyAsync(bytes, frameTimeout.Token);
        return bytes;
    }

    private static bool TryStartSessionHelper(int sessionId, out Exception? error)
    {
        error = null;
        if (!WTSQueryUserToken((uint)sessionId, out var tokenHandle))
        {
            error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                "Could not open the signed-in user's Windows session for remote viewing.");
            return false;
        }

        IntPtr environment = IntPtr.Zero;
        try
        {
            if (!CreateEnvironmentBlock(out environment, tokenHandle, false))
            {
                error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                    "Could not prepare the signed-in user's environment for remote viewing.");
                return false;
            }
            var executable = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(executable) || !File.Exists(executable))
            {
                error = new FileNotFoundException("The endpoint agent executable could not be located.");
                return false;
            }
            var startup = new STARTUPINFO
            {
                Size = Marshal.SizeOf<STARTUPINFO>(),
                Desktop = @"winsta0\default"
            };
            var commandLine = new StringBuilder($"\"{executable}\" --remote-view-helper");
            if (!CreateProcessAsUserW(tokenHandle, executable, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                    CreateUnicodeEnvironment | CreateNoWindow, environment, Path.GetDirectoryName(executable),
                    ref startup, out var process))
            {
                error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                    "Could not start the remote-view consent helper in the signed-in user's session.");
                return false;
            }
            CloseHandle(process.Process);
            CloseHandle(process.Thread);
            return true;
        }
        finally
        {
            if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
            CloseHandle(tokenHandle);
        }
    }

    private static string RequiredTransferId(JsonObject? payload)
    {
        var value = payload?["transfer_id"]?.ToString() ?? "";
        if (value.Length != 32 || value.Any(c => !Uri.IsHexDigit(c))) throw new ArgumentException("Invalid transfer identifier.");
        return value;
    }

    private static string RequiredSessionToken(JsonObject? payload)
    {
        var value = payload?["session_token"]?.ToString() ?? "";
        if (value.Length != 64 || value.Any(c => !Uri.IsHexDigit(c))) throw new ArgumentException("Invalid remote-control session token.");
        return value;
    }

    private static string ResolveDestinationPath(string requestedPath, string fileName)
    {
        var expanded = Environment.ExpandEnvironmentVariables(requestedPath.Trim());
        if (expanded.EndsWith(Path.DirectorySeparatorChar) || expanded.EndsWith(Path.AltDirectorySeparatorChar) || Directory.Exists(expanded))
            expanded = Path.Combine(expanded, fileName);
        return NormalizeEndpointPath(expanded);
    }

    private static string NormalizeEndpointPath(string value)
    {
        var expanded = Environment.ExpandEnvironmentVariables(value.Trim());
        if (string.IsNullOrWhiteSpace(expanded) || !Path.IsPathFullyQualified(expanded) || expanded.StartsWith("\\\\", StringComparison.Ordinal))
            throw new ArgumentException("Use a fully-qualified local drive path on the endpoint.");
        var full = Path.GetFullPath(expanded);
        var root = Path.GetPathRoot(full);
        if (root is null || root.Length < 3 || root[1] != ':') throw new ArgumentException("Only local drive paths are supported.");
        return full;
    }

    private static string AvailablePath(string path)
    {
        if (!File.Exists(path)) return path;
        var directory = Path.GetDirectoryName(path)!;
        var stem = Path.GetFileNameWithoutExtension(path);
        var extension = Path.GetExtension(path);
        for (var index = 2; index <= 999; index++)
        {
            var candidate = Path.Combine(directory, $"{stem} ({index}){extension}");
            if (!File.Exists(candidate)) return candidate;
        }
        throw new IOException("No available destination file name could be created.");
    }

    private static string SafeFileName(string value)
    {
        var name = Path.GetFileName(value.Trim());
        foreach (var invalid in Path.GetInvalidFileNameChars()) name = name.Replace(invalid, '_');
        return string.IsNullOrWhiteSpace(name) ? "transfer.bin" : name;
    }

    private static async Task CopyLimitedAsync(Stream input, Stream output, long limit, CancellationToken token)
    {
        var buffer = new byte[64 * 1024];
        long total = 0;
        while (true)
        {
            var read = await input.ReadAsync(buffer, token);
            if (read == 0) break;
            total += read;
            if (total > limit) throw new InvalidDataException("The transfer exceeds the 50 MB limit.");
            await output.WriteAsync(buffer.AsMemory(0, read), token);
        }
    }

    private HttpRequestMessage Authorized(HttpMethod method, string path, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, path) { Content = content };
        request.Headers.Add("X-PCMA-Agent-Id", _identity!.AgentId);
        request.Headers.Add("X-PCMA-Agent-Secret", _identity.AgentSecret);
        return request;
    }

    private static void EnsureAgentSuccess(HttpResponseMessage response)
    {
        if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized)
            throw new AgentIdentityRejectedException();
        response.EnsureSuccessStatusCode();
    }

    private void WriteStatus(string state, string message, string? agentId = null)
    {
        try
        {
            var temporary = _statusPath + ".tmp";
            var value = new AgentStatus(state, message, DateTimeOffset.UtcNow.ToString("O"), agentId);
            File.WriteAllText(temporary, JsonSerializer.Serialize(value, JsonDefaults.Pretty));
            File.Move(temporary, _statusPath, overwrite: true);
        }
        catch (Exception exception)
        {
            _logger.LogDebug(exception, "Could not update the endpoint status file.");
        }
    }

    private async Task<RemoteAgentIdentity?> LoadIdentityAsync(CancellationToken token)
    {
        if (!File.Exists(_identityPath)) return null;
        try { return JsonSerializer.Deserialize<RemoteAgentIdentity>(await File.ReadAllTextAsync(_identityPath, token), JsonDefaults.Options); }
        catch (Exception exception) { _logger.LogWarning(exception, "Stored agent identity could not be read; enrollment will be retried."); return null; }
    }

    private static string AgentVersion() => Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "1.0.0";
    private static string DataRoot() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LocalRmmEndpointAgent");
    private static string StableDeviceId()
    {
        var machineGuid = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", null)?.ToString();
        var seed = string.IsNullOrWhiteSpace(machineGuid)
            ? $"{Environment.MachineName}|{Environment.OSVersion.VersionString}"
            : machineGuid.Trim();
        return Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("LocalRmmEndpointAgent|" + seed)));
    }
    private static string[] Capabilities() =>
        ActionCatalog.Actions.Keys.Select(x => "check:" + x)
            .Concat(EndpointService.RemediationKeys.Select(x => "remediation:" + x))
            .Concat(ResponseActionService.Keys.Select(x => "response:" + x))
            .Concat(SystemSettingsService.PanelKeys.Select(x => "settings:" + x))
            .Concat(["apps:list", "apps:uninstall", "endpoint:scan", "files:send", "files:receive", "screen:view", "screen:control"])
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint CreateNoWindow = 0x08000000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int Size;
        public string? Reserved;
        public string? Desktop;
        public string? Title;
        public int X;
        public int Y;
        public int XSize;
        public int YSize;
        public int XCountChars;
        public int YCountChars;
        public int FillAttribute;
        public int Flags;
        public short ShowWindow;
        public short Reserved2Length;
        public IntPtr Reserved2;
        public IntPtr StandardInput;
        public IntPtr StandardOutput;
        public IntPtr StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr Process;
        public IntPtr Thread;
        public int ProcessId;
        public int ThreadId;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(IntPtr token, string? applicationName, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags, IntPtr environment,
        string? currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
