using System.Runtime.InteropServices;
using System.Text;

namespace LocalRmm.Services;

public sealed class CredentialVaultService
{
    private readonly DatabaseService _database;
    public CredentialVaultService(DatabaseService database) => _database = database;

    public async Task<long> StoreAsync(string endpointId, string endpointName, string username, string password, string rotatedAt)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("The credential vault requires Windows DPAPI.");
        var protectedValue = Convert.ToBase64String(Protect(Encoding.UTF8.GetBytes(password)));
        await using var connection = _database.Open();
        await EndpointService.ExecuteAsync(connection, """
            INSERT INTO managed_credentials(endpoint_id,endpoint_name,username,protected_password,rotated_at)
            VALUES($endpoint,$name,$user,$password,$rotated)
            ON CONFLICT(endpoint_id,username) DO UPDATE SET endpoint_name=excluded.endpoint_name,protected_password=excluded.protected_password,rotated_at=excluded.rotated_at
            """, ("$endpoint", endpointId), ("$name", endpointName), ("$user", username), ("$password", protectedValue), ("$rotated", rotatedAt));
        return Convert.ToInt64(await DatabaseService.ScalarAsync(connection, "SELECT id FROM managed_credentials WHERE endpoint_id=$endpoint AND username=$user", ("$endpoint", endpointId), ("$user", username)));
    }

    public async Task<object> ListAsync()
    {
        await using var connection = _database.Open();
        return new { credentials = await DatabaseService.QueryAsync(connection, "SELECT id,endpoint_id,endpoint_name,username,rotated_at FROM managed_credentials ORDER BY rotated_at DESC") };
    }

    public async Task<object?> RevealAsync(long id)
    {
        await using var connection = _database.Open();
        var row = (await DatabaseService.QueryAsync(connection, "SELECT id,endpoint_id,endpoint_name,username,protected_password,rotated_at FROM managed_credentials WHERE id=$id", ("$id", id))).FirstOrDefault();
        if (row is null) return null;
        var password = Encoding.UTF8.GetString(Unprotect(Convert.FromBase64String(row["protected_password"]!.ToString()!)));
        return new { id, endpoint_id = row["endpoint_id"], endpoint_name = row["endpoint_name"], username = row["username"], rotated_at = row["rotated_at"], password };
    }

    public static string ProtectText(string value)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows DPAPI is required to protect secrets.");
        return Convert.ToBase64String(Protect(Encoding.UTF8.GetBytes(value)));
    }

    public static string UnprotectText(string value)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows DPAPI is required to unprotect secrets.");
        return Encoding.UTF8.GetString(Unprotect(Convert.FromBase64String(value)));
    }

    private static byte[] Protect(byte[] value) => Crypt(value, protect: true);
    private static byte[] Unprotect(byte[] value) => Crypt(value, protect: false);

    private static byte[] Crypt(byte[] value, bool protect)
    {
        var input = Blob(value);
        try
        {
            DATA_BLOB output;
            var ok = protect
                ? CryptProtectData(ref input, "localRMM credential", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectLocalMachine | CryptProtectUiForbidden, out output)
                : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out output);
            if (!ok) throw new InvalidOperationException($"Windows DPAPI failed ({Marshal.GetLastWin32Error()}).");
            try { var result = new byte[output.Size]; Marshal.Copy(output.Data, result, 0, result.Length); return result; }
            finally { if (output.Data != IntPtr.Zero) LocalFree(output.Data); }
        }
        finally { if (input.Data != IntPtr.Zero) Marshal.FreeHGlobal(input.Data); }
    }

    private static DATA_BLOB Blob(byte[] value)
    {
        var data = Marshal.AllocHGlobal(value.Length);
        Marshal.Copy(value, 0, data, value.Length);
        return new DATA_BLOB { Size = value.Length, Data = data };
    }

    [StructLayout(LayoutKind.Sequential)] private struct DATA_BLOB { public int Size; public IntPtr Data; }
    private const int CryptProtectLocalMachine = 0x4;
    private const int CryptProtectUiForbidden = 0x1;
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool CryptProtectData(ref DATA_BLOB input, string description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DATA_BLOB output);
    [DllImport("crypt32.dll", SetLastError = true)] private static extern bool CryptUnprotectData(ref DATA_BLOB input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DATA_BLOB output);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
}
