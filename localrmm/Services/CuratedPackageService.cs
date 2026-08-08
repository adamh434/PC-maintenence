using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LocalRmm.Services;

public sealed class CuratedPackageService
{
    private readonly DatabaseService _database;
    public CuratedPackageService(DatabaseService database) => _database = database;

    public async Task<object> ListAsync()
    {
        await using var connection = _database.Open();
        return new { packages = await DatabaseService.QueryAsync(connection, "SELECT id,name,winget_id,created_at,enabled FROM curated_packages ORDER BY name COLLATE NOCASE") };
    }

    public async Task<(bool Ok, string? Error)> AddAsync(string name, string wingetId)
    {
        name = Limit(name, 120); wingetId = wingetId.Trim();
        if (name.Length == 0 || !Regex.IsMatch(wingetId, "^[A-Za-z0-9._-]{2,200}$")) return (false, "Enter a name and a valid exact winget package ID.");
        try
        {
            await using var connection = _database.Open();
            await EndpointService.ExecuteAsync(connection, "INSERT INTO curated_packages(name,winget_id,created_at) VALUES($name,$id,$now)", ("$name", name), ("$id", wingetId), ("$now", DatabaseService.UtcNow()));
            return (true, null);
        }
        catch { return (false, "That winget package ID is already in the curated catalog."); }
    }

    public async Task<bool> DeleteAsync(long id)
    {
        await using var connection = _database.Open();
        await EndpointService.ExecuteAsync(connection, "DELETE FROM curated_packages WHERE id=$id", ("$id", id));
        return Convert.ToInt32(await DatabaseService.ScalarAsync(connection, "SELECT changes()")) > 0;
    }

    public async Task<string?> ResolveAsync(long id)
    {
        await using var connection = _database.Open();
        return (await DatabaseService.ScalarAsync(connection, "SELECT winget_id FROM curated_packages WHERE id=$id AND enabled=1", ("$id", id)))?.ToString();
    }

    private static string Limit(string value, int max) { var clean = value.Trim(); return clean[..Math.Min(clean.Length, max)]; }
}
