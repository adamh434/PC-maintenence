using System.Text;
using System.Net;
using System.Net.Mail;
using System.Net.Http.Json;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class NotificationService
{
    private readonly ProcessRunner _runner;
    private readonly AgentRuntime _runtime;
    private readonly SettingsService _settings;
    private readonly ILogger<NotificationService> _logger;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    public NotificationService(ProcessRunner runner, AgentRuntime runtime, SettingsService settings, ILogger<NotificationService> logger)
    {
        _runner = runner;
        _runtime = runtime;
        _settings = settings;
        _logger = logger;
    }

    public async Task ShowAsync(string title, string message, CancellationToken token = default)
    {
        if (_runtime.IsWindowsService)
        {
            await ShowInteractiveAsync(title, message, token);
            return;
        }
        var title64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(title));
        var message64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(message));
        var script = $$"""
            $ErrorActionPreference='SilentlyContinue'
            $title=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{title64}}'))
            $message=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{message64}}'))
            [Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null
            [Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]>$null
            $template=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
            $nodes=$template.GetElementsByTagName('text')
            $nodes.Item(0).AppendChild($template.CreateTextNode($title))>$null
            $nodes.Item(1).AppendChild($template.CreateTextNode($message))>$null
            $toast=[Windows.UI.Notifications.ToastNotification]::new($template)
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('localRMM').Show($toast)
            """;
        await _runner.PowerShellAsync(script, 15, token);
    }

    public async Task ShowInteractiveAsync(string title, string message, CancellationToken token = default)
    {
        var text = $"{title}: {message}";
        if (text.Length > 900) text = text[..900];
        await _runner.RunAsync("msg.exe", ["*", "/TIME:120", text], 15, token);
    }

    public async Task SendAlertAsync(EndpointAlert alert, string endpointName, CancellationToken token = default)
    {
        var settings = await _settings.LoadAsync(token);
        if (settings.NotificationsEnabled)
            await ShowAsync($"localRMM {alert.Severity.ToUpperInvariant()} alert", $"{endpointName}: {alert.Title} — {alert.Details}", token);

        var payload = new
        {
            source = "localRMM", endpoint = endpointName, alert_key = alert.AlertKey,
            category = alert.Category, severity = alert.Severity, title = alert.Title,
            details = alert.Details, occurred_at = alert.LastSeen, occurrences = alert.OccurrenceCount
        };
        if (settings.GenericWebhookEnabled && Https(settings.GenericWebhookUrl))
            await TryAsync("generic webhook", async () => { using var response = await _http.PostAsJsonAsync(settings.GenericWebhookUrl, payload, token); response.EnsureSuccessStatusCode(); });
        if (settings.SlackWebhookEnabled && Https(settings.SlackWebhookUrl))
        {
            var text = $"*localRMM {alert.Severity.ToUpperInvariant()}* — {endpointName}\n*{alert.Title}*\n{alert.Details}";
            await TryAsync("Slack webhook", async () => { using var response = await _http.PostAsJsonAsync(settings.SlackWebhookUrl, new { text }, token); response.EnsureSuccessStatusCode(); });
        }
        if (settings.EmailAlertsEnabled && settings.SmtpHost.Length > 0 && settings.AlertEmailFrom.Length > 0 && settings.AlertEmailTo.Length > 0)
            await TryAsync("email", () => SendEmailAsync(settings, alert, endpointName, token));
    }

    private static bool Https(string value) => Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

    private async Task TryAsync(string channel, Func<Task> action)
    {
        try { await action(); }
        catch (Exception exception) { _logger.LogWarning(exception, "Could not deliver alert through {Channel}", channel); }
    }

    private static async Task SendEmailAsync(AppSettings settings, EndpointAlert alert, string endpointName, CancellationToken token)
    {
        using var message = new MailMessage { From = new MailAddress(settings.AlertEmailFrom), Subject = $"[localRMM {alert.Severity.ToUpperInvariant()}] {endpointName}: {alert.Title}", Body = $"Endpoint: {endpointName}\r\nCategory: {alert.Category}\r\nSeverity: {alert.Severity}\r\nOccurrences: {alert.OccurrenceCount}\r\nLast seen: {alert.LastSeen}\r\n\r\n{alert.Details}" };
        foreach (var address in settings.AlertEmailTo.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) message.To.Add(address);
        using var client = new SmtpClient(settings.SmtpHost, settings.SmtpPort) { EnableSsl = settings.SmtpUseTls };
        if (settings.SmtpUsername.Length > 0) client.Credentials = new NetworkCredential(settings.SmtpUsername, settings.SmtpPassword);
        await client.SendMailAsync(message, token);
    }
}
