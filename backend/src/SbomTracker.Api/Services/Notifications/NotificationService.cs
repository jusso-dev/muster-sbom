using System.Net;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.Notifications;

public enum NotificationEventType
{
    ReportAssigned,
    KevAlert,
    SlaApproachingOrBreached
}

public interface INotificationDispatcher
{
    Task DispatchAsync(NotificationEventType eventType, string title, string message, string severity, string? url = null, CancellationToken ct = default);
}

public sealed class NotificationDispatcher(
    ISbomStore store,
    ISecretProtector secretProtector,
    IHttpClientFactory httpClientFactory,
    ILogger<NotificationDispatcher> logger) : INotificationDispatcher
{
    public async Task DispatchAsync(
        NotificationEventType eventType,
        string title,
        string message,
        string severity,
        string? url = null,
        CancellationToken ct = default)
    {
        var channels = await store.ListNotificationChannelsAsync(ct);
        foreach (var ch in channels.Where(c => c.IsEnabled))
        {
            var subscribed = eventType switch
            {
                NotificationEventType.ReportAssigned => ch.NotifyOnAssignment,
                NotificationEventType.KevAlert => ch.NotifyOnKev,
                NotificationEventType.SlaApproachingOrBreached => ch.NotifyOnSlaBreach,
                _ => false
            };
            if (!subscribed) continue;

            try
            {
                var secret = string.IsNullOrWhiteSpace(ch.SecretEncrypted)
                    ? string.Empty
                    : await secretProtector.UnprotectAsync(ch.SecretEncrypted, ct);

                switch (ch.ChannelType)
                {
                    case "Webhook":
                        await SendWebhookAsync(ch, secret, eventType.ToString(), title, message, severity, url, ct);
                        break;
                    case "Slack":
                        await SendSlackAsync(ch, title, message, url, ct);
                        break;
                    case "Teams":
                        await SendTeamsAsync(ch, title, message, severity, ct);
                        break;
                    case "Email":
                        await SendEmailAsync(ch, secret, title, message, ct);
                        break;
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Notification delivery failed for channel {Channel} ({Type})", ch.Name, ch.ChannelType);
            }
        }
    }

    private async Task SendWebhookAsync(NotificationChannelRecord ch, string secret, string evt, string title, string msg, string sev, string? url, CancellationToken ct)
    {
        var payload = new OutboundNotificationPayload
        {
            Event = evt, Title = title, Message = msg, Severity = sev, Url = url, Timestamp = DateTimeOffset.UtcNow
        };
        var json = JsonSerializer.Serialize(payload, AppJsonSerializerContext.Default.OutboundNotificationPayload);
        using var req = new HttpRequestMessage(HttpMethod.Post, ch.EndpointOrHost)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrEmpty(secret))
        {
            var sig = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(json))).ToLowerInvariant();
            req.Headers.Add("X-SbomTracker-Signature", $"sha256={sig}");
        }
        var client = httpClientFactory.CreateClient("notifications");
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
    }

    private async Task SendSlackAsync(NotificationChannelRecord ch, string title, string msg, string? url, CancellationToken ct)
    {
        // Slack mrkdwn control characters from repo/team names are escaped so they can't form links.
        static string Esc(string v) => v.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
        var text = string.IsNullOrWhiteSpace(url) ? $"*{Esc(title)}*\n{Esc(msg)}" : $"*{Esc(title)}*\n{Esc(msg)}\n<{url}|View in Muster>";
        var json = JsonSerializer.Serialize(new SlackWebhookPayload { Text = text }, AppJsonSerializerContext.Default.SlackWebhookPayload);
        var client = httpClientFactory.CreateClient("notifications");
        using var resp = await client.PostAsync(ch.EndpointOrHost, new StringContent(json, Encoding.UTF8, "application/json"), ct);
        resp.EnsureSuccessStatusCode();
    }

    private async Task SendTeamsAsync(NotificationChannelRecord ch, string title, string msg, string sev, CancellationToken ct)
    {
        var color = sev.Equals(SeverityLevels.Critical, StringComparison.OrdinalIgnoreCase) ? "DC2626" : "4F46E5";
        var json = JsonSerializer.Serialize(new TeamsWebhookPayload { Title = title, Text = msg, ThemeColor = color }, AppJsonSerializerContext.Default.TeamsWebhookPayload);
        var client = httpClientFactory.CreateClient("notifications");
        using var resp = await client.PostAsync(ch.EndpointOrHost, new StringContent(json, Encoding.UTF8, "application/json"), ct);
        resp.EnsureSuccessStatusCode();
    }

    private static async Task SendEmailAsync(NotificationChannelRecord ch, string password, string title, string msg, CancellationToken ct)
    {
        var cfg = JsonSerializer.Deserialize(ch.ConfigJson, AppJsonSerializerContext.Default.SmtpConfig) ?? new SmtpConfig();
        if (cfg.ToAddresses.Count == 0) return;

        using var smtp = new SmtpClient(ch.EndpointOrHost, cfg.Port) { EnableSsl = cfg.UseSsl };
        if (!string.IsNullOrWhiteSpace(cfg.Username))
            smtp.Credentials = new NetworkCredential(cfg.Username, password);

        using var mail = new MailMessage { From = new MailAddress(cfg.FromAddress), Subject = title, Body = msg };
        foreach (var to in cfg.ToAddresses) mail.To.Add(to);
        await smtp.SendMailAsync(mail, ct);
    }
}
