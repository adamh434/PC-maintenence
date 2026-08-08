namespace LocalRmm.Services;

using Microsoft.Extensions.Hosting.WindowsServices;

public sealed class AppPaths
{
    public string Root { get; }
    public string Logs { get; }
    public string Settings { get; }
    public string Database { get; }
    public string WebRoot { get; }
    public string InstallRoot { get; }

    public AppPaths(IHostEnvironment environment)
    {
        InstallRoot = AppContext.BaseDirectory;
        var configured = Environment.GetEnvironmentVariable("LOCAL_RMM_DATA_DIR");
        Root = !string.IsNullOrWhiteSpace(configured)
            ? Path.GetFullPath(configured)
            : OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LocalRmm")
                : InstallRoot;
        Directory.CreateDirectory(Root);
        Logs = Path.Combine(Root, "logs");
        Settings = Path.Combine(Root, "settings.json");
        Database = Path.Combine(Root, "history.db");
        WebRoot = Path.Combine(environment.ContentRootPath, "wwwroot");
        Directory.CreateDirectory(Logs);

        SeedDataFile("history.db");
        SeedDataFile("settings.json");
    }

    private void SeedDataFile(string name)
    {
        var source = Path.Combine(InstallRoot, name);
        var destination = Path.Combine(Root, name);
        if (!string.Equals(source, destination, StringComparison.OrdinalIgnoreCase) && File.Exists(source) && !File.Exists(destination))
            File.Copy(source, destination);
    }
}
