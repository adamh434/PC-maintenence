using System.Security.Cryptography;
using Microsoft.Extensions.Hosting.WindowsServices;
using LocalRmm.Models;

namespace LocalRmm.Services;

public static class RemoteAgentHost
{
    public static async Task RunAsync(string[] args)
    {
        var configPath = ArgumentValue(args, "--config") ?? Path.Combine(AppContext.BaseDirectory, "agentsettings.json");
        var dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LocalRmmEndpointAgent");
        Environment.SetEnvironmentVariable("LOCAL_RMM_DATA_DIR", dataRoot);
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory
        });
        builder.Configuration.AddJsonFile(configPath, optional: false, reloadOnChange: false);
        builder.Services.AddWindowsService(options => options.ServiceName = "LocalRmmEndpointAgent");
        builder.Services.AddSingleton(new AgentRuntime(IsWindowsService: true, IsDashboardProxy: false));
        builder.Services.AddSingleton<AppPaths>();
        builder.Services.AddSingleton<SettingsService>();
        builder.Services.AddSingleton<ProcessRunner>();
        builder.Services.AddSingleton<DatabaseService>();
        builder.Services.AddSingleton<NativeWindowsCheckService>();
        builder.Services.AddSingleton<CheckService>();
        builder.Services.AddSingleton<SchedulerService>();
        builder.Services.AddSingleton<SystemSettingsService>();
        builder.Services.AddSingleton<EndpointService>();
        builder.Services.AddSingleton<NotificationService>();
        builder.Services.AddSingleton<AlertService>();
        builder.Services.AddSingleton<ResponseActionService>();
        builder.Services.AddSingleton(provider =>
        {
            var configuration = provider.GetRequiredService<IConfiguration>();
            return new RemoteAgentOptions(
                configuration["ControllerUrl"] ?? "",
                configuration["EnrollmentToken"] ?? "",
                configuration["ControllerCertificateSha256"] ?? "",
                int.TryParse(configuration["PollSeconds"], out var seconds) ? Math.Clamp(seconds, 1, 30) : 2);
        });
        builder.Services.AddSingleton(provider =>
        {
            var options = provider.GetRequiredService<RemoteAgentOptions>();
            var expected = NormalizeFingerprint(options.ControllerCertificateSha256);
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
                    certificate is not null && expected.Length == 64 &&
                    CryptographicOperations.FixedTimeEquals(
                        Convert.FromHexString(expected),
                        SHA256.HashData(certificate.RawData))
            };
            var client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromMinutes(10);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("LocalRmmEndpointAgent/1.0");
            return client;
        });
        builder.Services.AddSingleton<RemoteEndpointAgentWorker>();
        builder.Services.AddHostedService<DiskWatcherService>();
        builder.Services.AddHostedService<WindowsEventMonitorService>();
        builder.Services.AddHostedService<ResourceAlertMonitorService>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<RemoteEndpointAgentWorker>());

        using var host = builder.Build();
        await host.Services.GetRequiredService<DatabaseService>().InitializeAsync();
        await host.RunAsync();
    }

    private static string? ArgumentValue(string[] args, string name)
    {
        var index = Array.FindIndex(args, value => value.Equals(name, StringComparison.OrdinalIgnoreCase));
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private static string NormalizeFingerprint(string value) =>
        new(value.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
}
