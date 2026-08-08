using System.Text.Json.Nodes;

namespace LocalRmm.Models;

public sealed record AgentEnrollmentRequest(
    string EnrollmentToken,
    string DeviceId,
    string Hostname,
    string OperatingSystem,
    string AgentVersion);

public sealed record AgentEnrollmentResponse(string AgentId, string AgentSecret);

public sealed record AgentHeartbeatRequest(
    string? DeviceId,
    string Hostname,
    string OperatingSystem,
    string AgentVersion,
    string[] Capabilities);

public sealed record AgentPackageRequest(string ControllerUrl);

public sealed record QueueAgentCommandRequest(
    string Kind,
    string ActionKey,
    JsonObject? Payload = null);

public sealed record RemoteAgentCommand(
    string CommandId,
    string Kind,
    string ActionKey,
    JsonObject? Payload,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

public sealed record RemoteAgentCommandResult(
    string Status,
    string Output,
    JsonNode? Data = null,
    string? Error = null);

public sealed record RemoteAgentIdentity(string AgentId, string AgentSecret);

public sealed record AgentCommandView(
    string CommandId, string AgentId, string Kind, string ActionKey, string Status,
    string CreatedAt, string? DeliveredAt, string? CompletedAt, JsonNode? Result, string? Error);

public sealed record RemoteAgentOptions(
    string ControllerUrl,
    string EnrollmentToken,
    string ControllerCertificateSha256,
    int PollSeconds = 2);
