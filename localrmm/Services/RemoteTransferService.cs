using Microsoft.Data.Sqlite;

namespace LocalRmm.Services;

public sealed class RemoteTransferService
{
    public const long MaxFileBytes = 50L * 1024 * 1024;

    public sealed record TransferFile(
        string TransferId, string AgentId, string Direction, string Purpose, string FileName,
        string? EndpointPath, string ContentType, long SizeBytes, string Status, string LocalPath);

    private readonly DatabaseService _database;
    private readonly string _root;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public RemoteTransferService(DatabaseService database, AppPaths paths)
    {
        _database = database;
        _root = Path.Combine(paths.Root, "remote-transfers");
        Directory.CreateDirectory(_root);
    }

    public async Task<(bool Ok, string? Error, string? TransferId)> CreateOutboundAsync(
        string agentId, string fileName, string? contentType, long length, Stream source,
        string endpointPath, CancellationToken token)
    {
        if (length is <= 0 or > MaxFileBytes) return (false, $"Files must be between 1 byte and {MaxFileBytes / 1024 / 1024} MB.", null);
        if (string.IsNullOrWhiteSpace(endpointPath) || endpointPath.Length > 1024)
            return (false, "Enter a destination path on the endpoint.", null);
        if (!await AgentExistsAsync(agentId)) return (false, "Managed agent not found.", null);

        var transferId = Guid.NewGuid().ToString("N");
        var safeName = SafeFileName(fileName);
        var localPath = TransferPath(transferId);
        try
        {
            await CopyLimitedAsync(source, localPath, MaxFileBytes, token);
            var actualLength = new FileInfo(localPath).Length;
            if (actualLength != length)
            {
                TryDelete(localPath);
                return (false, "The uploaded file length did not match the request.", null);
            }
            await InsertAsync(new TransferFile(transferId, agentId, "to_agent", "file", safeName,
                endpointPath.Trim(), NormalizeContentType(contentType), actualLength, "pending", localPath));
            await CleanupExpiredAsync();
            return (true, null, transferId);
        }
        catch
        {
            TryDelete(localPath);
            throw;
        }
    }

    public async Task<(bool Ok, string? Error, string? TransferId)> CreateIncomingAsync(
        string agentId, string fileName, string? endpointPath, string purpose)
    {
        if (!await AgentExistsAsync(agentId)) return (false, "Managed agent not found.", null);
        if (purpose == "file" && (string.IsNullOrWhiteSpace(endpointPath) || endpointPath.Length > 1024))
            return (false, "Enter a file path on the endpoint.", null);
        var transferId = Guid.NewGuid().ToString("N");
        var localPath = TransferPath(transferId);
        await InsertAsync(new TransferFile(transferId, agentId, "from_agent", purpose, SafeFileName(fileName),
            endpointPath?.Trim(), "application/octet-stream", 0, "pending", localPath));
        await CleanupExpiredAsync();
        return (true, null, transferId);
    }

    public async Task<TransferFile?> OpenAgentDownloadAsync(string agentId, string transferId)
    {
        var transfer = await FindAsync(transferId);
        if (transfer is null || transfer.AgentId != agentId || transfer.Direction != "to_agent" ||
            transfer.Status != "pending" || !File.Exists(transfer.LocalPath)) return null;
        return transfer;
    }

    public async Task<(bool Ok, string? Error, TransferFile? Transfer)> AcceptAgentUploadAsync(
        string agentId, string transferId, Stream source, long? contentLength,
        string? fileName, string? contentType, CancellationToken token)
    {
        var transfer = await FindAsync(transferId);
        if (transfer is null || transfer.AgentId != agentId || transfer.Direction != "from_agent" || transfer.Status != "pending")
            return (false, "Transfer not found or no longer accepts uploads.", null);
        if (contentLength is > MaxFileBytes) return (false, "Transfer exceeds the 50 MB limit.", null);

        await _gate.WaitAsync(token);
        try
        {
            transfer = await FindAsync(transferId);
            if (transfer is null || transfer.Status != "pending") return (false, "Transfer is no longer pending.", null);
            await CopyLimitedAsync(source, transfer.LocalPath, MaxFileBytes, token);
            var length = new FileInfo(transfer.LocalPath).Length;
            var safeName = string.IsNullOrWhiteSpace(fileName) ? transfer.FileName : SafeFileName(fileName);
            var mediaType = NormalizeContentType(contentType);
            await using var connection = _database.Open();
            await ExecuteAsync(connection, """
                UPDATE remote_transfers SET file_name=$name,content_type=$type,size_bytes=$size,status='ready',completed_at=$now
                WHERE transfer_id=$id AND agent_id=$agent AND status='pending'
                """, ("$name", safeName), ("$type", mediaType), ("$size", length),
                ("$now", DatabaseService.UtcNow()), ("$id", transferId), ("$agent", agentId));
            return (true, null, transfer with { FileName = safeName, ContentType = mediaType, SizeBytes = length, Status = "ready" });
        }
        catch
        {
            TryDelete(transfer.LocalPath);
            throw;
        }
        finally { _gate.Release(); }
    }

    public async Task<TransferFile?> GetReadyAsync(string transferId)
    {
        var transfer = await FindAsync(transferId);
        return transfer is { Status: "ready" } && File.Exists(transfer.LocalPath) ? transfer : null;
    }

    public async Task DeleteAsync(string transferId)
    {
        var transfer = await FindAsync(transferId);
        if (transfer is null) return;
        TryDelete(transfer.LocalPath);
        await using var connection = _database.Open();
        await ExecuteAsync(connection, "DELETE FROM remote_transfers WHERE transfer_id=$id", ("$id", transferId));
    }

    public async Task DeleteAgentTransfersAsync(string agentId)
    {
        await _gate.WaitAsync();
        try
        {
            await using var connection = _database.Open();
            var rows = await DatabaseService.QueryAsync(connection,
                "SELECT local_path FROM remote_transfers WHERE agent_id=$agent", ("$agent", agentId));
            foreach (var row in rows) TryDelete(row["local_path"]?.ToString());
            await ExecuteAsync(connection, "DELETE FROM remote_transfers WHERE agent_id=$agent", ("$agent", agentId));
        }
        finally { _gate.Release(); }
    }

    private async Task InsertAsync(TransferFile value)
    {
        var now = DateTimeOffset.UtcNow;
        await using var connection = _database.Open();
        await ExecuteAsync(connection, """
            INSERT INTO remote_transfers(transfer_id,agent_id,direction,purpose,file_name,endpoint_path,content_type,size_bytes,status,created_at,expires_at,local_path)
            VALUES($id,$agent,$direction,$purpose,$name,$endpoint,$type,$size,$status,$created,$expires,$path)
            """, ("$id", value.TransferId), ("$agent", value.AgentId), ("$direction", value.Direction),
            ("$purpose", value.Purpose), ("$name", value.FileName), ("$endpoint", value.EndpointPath),
            ("$type", value.ContentType), ("$size", value.SizeBytes), ("$status", value.Status),
            ("$created", now.ToString("O")),
            ("$expires", (value.Purpose == "screen" ? now.AddMinutes(3) : now.AddHours(1)).ToString("O")),
            ("$path", value.LocalPath));
    }

    private async Task<TransferFile?> FindAsync(string transferId)
    {
        if (transferId.Length != 32 || transferId.Any(c => !Uri.IsHexDigit(c))) return null;
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection, """
            SELECT transfer_id,agent_id,direction,purpose,file_name,endpoint_path,content_type,size_bytes,status,local_path
            FROM remote_transfers WHERE transfer_id=$id AND expires_at>$now
            """, ("$id", transferId), ("$now", DateTimeOffset.UtcNow.ToString("O")));
        if (rows.Count == 0) return null;
        var row = rows[0];
        return new TransferFile(
            row["transfer_id"]!.ToString()!, row["agent_id"]!.ToString()!, row["direction"]!.ToString()!,
            row["purpose"]!.ToString()!, row["file_name"]!.ToString()!, row["endpoint_path"]?.ToString(),
            row["content_type"]?.ToString() ?? "application/octet-stream",
            long.TryParse(row["size_bytes"]?.ToString(), out var length) ? length : 0,
            row["status"]!.ToString()!, row["local_path"]!.ToString()!);
    }

    private async Task<bool> AgentExistsAsync(string agentId)
    {
        await using var connection = _database.Open();
        return await DatabaseService.ScalarAsync(connection,
            "SELECT 1 FROM managed_agents WHERE agent_id=$id AND revoked_at IS NULL", ("$id", agentId)) is not null;
    }

    private async Task CleanupExpiredAsync()
    {
        await using var connection = _database.Open();
        var rows = await DatabaseService.QueryAsync(connection,
            "SELECT transfer_id,local_path FROM remote_transfers WHERE expires_at<=$now", ("$now", DateTimeOffset.UtcNow.ToString("O")));
        foreach (var row in rows) TryDelete(row["local_path"]?.ToString());
        await ExecuteAsync(connection, "DELETE FROM remote_transfers WHERE expires_at<=$now", ("$now", DateTimeOffset.UtcNow.ToString("O")));
    }

    private string TransferPath(string transferId) => Path.Combine(_root, transferId + ".bin");
    private static string SafeFileName(string value)
    {
        var name = Path.GetFileName(value.Trim());
        foreach (var invalid in Path.GetInvalidFileNameChars()) name = name.Replace(invalid, '_');
        return string.IsNullOrWhiteSpace(name) ? "transfer.bin" : name.Length <= 200 ? name : name[..200];
    }
    private static string NormalizeContentType(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 120 && !value.Contains('\r') && !value.Contains('\n')
            ? value : "application/octet-stream";

    private static async Task CopyLimitedAsync(Stream source, string destination, long limit, CancellationToken token)
    {
        await using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous);
        var buffer = new byte[64 * 1024];
        long total = 0;
        while (true)
        {
            var read = await source.ReadAsync(buffer, token);
            if (read == 0) break;
            total += read;
            if (total > limit) throw new InvalidDataException($"Transfer exceeds the {limit / 1024 / 1024} MB limit.");
            await output.WriteAsync(buffer.AsMemory(0, read), token);
        }
    }

    private static void TryDelete(string? path)
    {
        try { if (!string.IsNullOrWhiteSpace(path) && File.Exists(path)) File.Delete(path); }
        catch { }
    }

    private static async Task<int> ExecuteAsync(SqliteConnection connection, string sql, params (string, object?)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return await command.ExecuteNonQueryAsync();
    }
}
