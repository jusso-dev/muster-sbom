using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;

namespace SbomTracker.Api.Services.Siem;

/// <summary>
/// Streams the hash-chained audit log to SIEM destinations: Microsoft Sentinel (Azure Monitor Logs Ingestion API),
/// Splunk (HTTP Event Collector) and signed HTTPS webhooks. Each destination keeps its own cursor (last delivered audit
/// entry id), so delivery is in order, at-least-once, and resumes after an outage. Every event carries the entry's
/// hash and the previous entry's hash, so the SIEM holds an independent, verifiable copy of the chain.
/// </summary>
public sealed class SiemForwarder(
    ISbomStore store,
    ISecretProtector protector,
    IHttpClientFactory httpClientFactory,
    AzureMonitorTokenProvider tokens,
    ILogger<SiemForwarder> logger)
{
    public const string HttpClientName = "siem";
    private const int BatchSize = 500;
    private const int MaxBatchBytes = 900_000; // Logs Ingestion API accepts up to 1 MB per call.
    private const int MaxBatchesPerRun = 20;

    /// <summary>Forwards pending entries to every enabled destination. Returns a summary for the Schedules page.</summary>
    public async Task<string> ForwardAllAsync(CancellationToken ct)
    {
        var destinations = (await store.ListSiemDestinationsAsync(ct)).Where(d => d.IsEnabled).ToList();
        if (destinations.Count == 0) return "No SIEM destinations are enabled.";
        var parts = new List<string>();
        var failures = new List<string>();
        foreach (var d in destinations)
        {
            var (sent, error) = await ForwardAsync(d, ct);
            parts.Add($"{d.Name}: {sent} event(s)");
            if (error is not null) failures.Add($"{d.Name}: {error}");
        }
        var msg = "Forwarded " + string.Join("; ", parts) + ".";
        if (failures.Count > 0) throw new InvalidOperationException(msg + " Failed: " + string.Join("; ", failures));
        return msg;
    }

    /// <summary>Sends pending entries to one destination. Never throws for delivery errors; records them instead.</summary>
    public async Task<(int Sent, string? Error)> ForwardAsync(SiemDestinationRecord d, CancellationToken ct)
    {
        var cursor = d.CursorAuditId;
        var total = 0;
        try
        {
            var secret = string.IsNullOrWhiteSpace(d.SecretEncrypted) ? null : await protector.UnprotectAsync(d.SecretEncrypted, ct);
            for (var i = 0; i < MaxBatchesPerRun; i++)
            {
                var page = await store.ReadAuditChainAsync(cursor, BatchSize, ct);
                if (page.Count == 0) break;
                foreach (var chunk in SplitBySize(page))
                {
                    await SendAsync(d, secret, chunk, ct);
                    cursor = chunk[^1].Id;
                    total += chunk.Count;
                    await store.RecordSiemDeliveryAsync(d.Id, cursor, chunk.Count, null, ct);
                }
                if (page.Count < BatchSize) break;
            }
            if (total == 0) await store.RecordSiemDeliveryAsync(d.Id, cursor, 0, null, ct);
            return (total, null);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            var error = Redact(Describe(ex));
            logger.LogWarning("SIEM delivery to {Destination} failed after {Sent} event(s): {Error}", d.Name, total, error);
            await store.RecordSiemDeliveryAsync(d.Id, cursor, 0, error, CancellationToken.None);
            return (total, error);
        }
    }

    /// <summary>Sends one synthetic "SiemConnectionTest" event, proving auth and the endpoint without moving the cursor.</summary>
    public async Task<SiemTestResultDto> TestAsync(SiemDestinationRecord d, string? secretPlain, CancellationToken ct)
    {
        try
        {
            var probe = new AuditLogRecord(0, null, "system:siem-test", "SiemConnectionTest", "SiemDestination", d.Id.ToString(),
                "{\"test\":true}", DateTimeOffset.UtcNow, null, null);
            var source = await SendAsync(d, secretPlain, [probe], ct);
            return new SiemTestResultDto(true, $"Delivered a test event to {d.Kind}.", source);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            return new SiemTestResultDto(false, Redact(Describe(ex)), null);
        }
    }

    private static IEnumerable<IReadOnlyList<AuditLogRecord>> SplitBySize(IReadOnlyList<AuditLogRecord> page)
    {
        var chunk = new List<AuditLogRecord>();
        var bytes = 2;
        foreach (var e in page)
        {
            var size = 400 + Encoding.UTF8.GetByteCount(e.DetailsJson) + e.ActorEmail.Length + e.EntityId.Length;
            if (chunk.Count > 0 && bytes + size > MaxBatchBytes)
            {
                yield return chunk;
                chunk = [];
                bytes = 2;
            }
            chunk.Add(e);
            bytes += size;
        }
        if (chunk.Count > 0) yield return chunk;
    }

    /// <summary>Returns a description of the credential used (for the test button), never the credential.</summary>
    private async Task<string?> SendAsync(SiemDestinationRecord d, string? secret, IReadOnlyList<AuditLogRecord> events, CancellationToken ct)
    {
        var client = httpClientFactory.CreateClient(HttpClientName);
        switch (d.Kind)
        {
            case SiemKinds.Sentinel:
            {
                var token = await tokens.GetTokenAsync(d.AuthMode, d.AzureCloud, d.TenantId, d.ClientId, secret, ct);
                var url = $"{d.EndpointUrl.TrimEnd('/')}/dataCollectionRules/{Uri.EscapeDataString(d.DcrImmutableId!)}" +
                          $"/streams/{Uri.EscapeDataString(d.StreamName!)}?api-version=2023-01-01";
                using var req = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(SiemPayloads.SentinelBody(events), Encoding.UTF8, "application/json")
                };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
                req.Headers.Add("x-ms-client-request-id", Guid.NewGuid().ToString());
                await EnsureSuccessAsync(await client.SendAsync(req, ct), "Azure Monitor Logs Ingestion API", ct);
                return token.Source;
            }
            case SiemKinds.Splunk:
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, d.EndpointUrl)
                {
                    Content = new StringContent(SiemPayloads.SplunkBody(events, d.SplunkIndex, d.SplunkSourceType), Encoding.UTF8, "application/json")
                };
                req.Headers.Authorization = new AuthenticationHeaderValue("Splunk", secret ?? "");
                await EnsureSuccessAsync(await client.SendAsync(req, ct), "Splunk HTTP Event Collector", ct);
                return "Splunk HEC token";
            }
            case SiemKinds.Webhook:
            {
                var body = SiemPayloads.WebhookBody(events);
                var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
                using var req = new HttpRequestMessage(HttpMethod.Post, d.EndpointUrl)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json")
                };
                req.Headers.Add("X-Muster-Timestamp", ts);
                req.Headers.Add("X-Muster-Signature", "sha256=" + SiemPayloads.Sign(secret ?? "", ts, body));
                await EnsureSuccessAsync(await client.SendAsync(req, ct), "Webhook", ct);
                return "HMAC-signed webhook";
            }
            default:
                throw new InvalidOperationException($"Unknown SIEM kind '{d.Kind}'.");
        }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage resp, string what, CancellationToken ct)
    {
        using (resp)
        {
            if (resp.IsSuccessStatusCode) return;
            // Only Azure's structured error code is kept; arbitrary response bodies are never stored or shown.
            var body = await ReadAzureErrorCodeAsync(resp, ct);
            var hint = (int)resp.StatusCode switch
            {
                401 => " Check the credential.",
                403 => " The identity needs the Monitoring Metrics Publisher role on the data collection rule (role changes can take 30 minutes).",
                404 => " Check the endpoint URL, DCR immutable ID and stream name.",
                413 => " The batch was too large.",
                429 => " Rate limited; the next run retries.",
                _ => ""
            };
            throw new InvalidOperationException(
                $"{what} returned {(int)resp.StatusCode} {resp.ReasonPhrase}.{hint}{(body is null ? "" : $" Error code: {body}.")}".Trim());
        }
    }

    private static async Task<string?> ReadAzureErrorCodeAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        try
        {
            var text = await resp.Content.ReadAsStringAsync(ct);
            if (text.Length > 64_000) return null;
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("error", out var err) &&
                err.ValueKind == JsonValueKind.Object && err.TryGetProperty("code", out var code) && code.GetString() is { } c &&
                c.Length <= 64 && c.All(ch => char.IsLetterOrDigit(ch) || ch is '_' or '.' or '-'))
                return c;
        }
        catch (JsonException) { }
        return null;
    }

    /// <summary>The message plus the innermost cause (e.g. the TLS or DNS failure behind "SSL connection could not be established").</summary>
    private static string Describe(Exception ex)
    {
        var root = ex.GetBaseException();
        return ReferenceEquals(root, ex) || root.Message == ex.Message
            ? ex.Message
            : $"{ex.Message.Replace(" See the inner exception for details.", "").Replace(", see inner exception.", ".")} Cause: {root.Message}";
    }

    /// <summary>Strips anything that looks like a bearer token, HEC token or URL credential from an error.</summary>
    public static string Redact(string message)
    {
        var m = System.Text.RegularExpressions.Regex.Replace(message, @"(?i)(bearer|splunk)\s+[A-Za-z0-9\-\._~\+/=]{8,}", "$1 [REDACTED]");
        m = System.Text.RegularExpressions.Regex.Replace(m, @"(https?://)[^/\s@]+@", "$1[REDACTED]@");
        m = System.Text.RegularExpressions.Regex.Replace(m, @"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*", "[REDACTED-JWT]");
        return m.Length > 500 ? m[..500] : m;
    }
}

/// <summary>Where SIEM traffic may go.</summary>
public static class SiemNetwork
{
    public static bool IsAzureMonitorIngestionHost(string host, string cloud)
    {
        var suffix = cloud switch
        {
            "USGovernment" => ".ingest.monitor.azure.us",
            "China" => ".ingest.monitor.azure.cn",
            _ => ".ingest.monitor.azure.com"
        };
        return host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && host.Length > suffix.Length;
    }

    /// <summary>Literal loopback, private, link-local (incl. the Azure IMDS address), CGNAT/tailnet or unique-local addresses and local names.</summary>
    public static bool IsInternalHost(string host)
    {
        var h = host.Trim('[', ']');
        if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase) || h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            h.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) || h.EndsWith(".local", StringComparison.OrdinalIgnoreCase) || !h.Contains('.') && !h.Contains(':'))
            return true;
        return System.Net.IPAddress.TryParse(h, out var ip) && IsInternalAddress(ip);
    }

    public static bool IsInternalAddress(System.Net.IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (System.Net.IPAddress.IsLoopback(ip) || ip.Equals(System.Net.IPAddress.Any) || ip.Equals(System.Net.IPAddress.IPv6Any)) return true;
        var b = ip.GetAddressBytes();
        if (b.Length == 4)
            return b[0] == 10 || b[0] == 127 || b[0] == 0 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        return ip.IsIPv6LinkLocal || ip.IsIPv6UniqueLocal || ip.IsIPv6SiteLocal;
    }
}

/// <summary>Wire formats. Kept separate and static so tests can check them byte-for-byte.</summary>
public static class SiemPayloads
{
    private static void WriteDetails(Utf8JsonWriter w, string detailsJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(detailsJson) ? "{}" : detailsJson);
            doc.RootElement.WriteTo(w);
        }
        catch (JsonException)
        {
            w.WriteStringValue(detailsJson);
        }
    }

    /// <summary>Rows for a custom table (e.g. MusterAudit_CL) through a DCR stream.</summary>
    public static string SentinelBody(IReadOnlyList<AuditLogRecord> events)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartArray();
            foreach (var e in events)
            {
                w.WriteStartObject();
                w.WriteString("TimeGenerated", e.CreatedAt.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
                w.WriteNumber("EventId", e.Id);
                w.WriteString("Action", e.Action);
                w.WriteString("ActorEmail", e.ActorEmail);
                w.WriteString("ActorId", e.ActorId?.ToString() ?? "");
                w.WriteString("EntityType", e.EntityType);
                w.WriteString("EntityId", e.EntityId);
                w.WritePropertyName("Details");
                WriteDetails(w, e.DetailsJson);
                w.WriteString("EntryHash", e.EntryHash ?? "");
                w.WriteString("PrevHash", e.PrevHash ?? "");
                w.WriteString("Product", "Muster");
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>HEC batch: one JSON event object per line.</summary>
    public static string SplunkBody(IReadOnlyList<AuditLogRecord> events, string? index, string? sourceType)
    {
        var sb = new StringBuilder();
        foreach (var e in events)
        {
            using var ms = new MemoryStream();
            using (var w = new Utf8JsonWriter(ms))
            {
                w.WriteStartObject();
                w.WriteNumber("time", Math.Round(e.CreatedAt.ToUnixTimeMilliseconds() / 1000.0, 3));
                w.WriteString("source", "muster");
                w.WriteString("sourcetype", string.IsNullOrWhiteSpace(sourceType) ? "muster:audit" : sourceType);
                if (!string.IsNullOrWhiteSpace(index)) w.WriteString("index", index);
                w.WritePropertyName("event");
                WriteEvent(w, e);
                w.WriteEndObject();
            }
            sb.Append(Encoding.UTF8.GetString(ms.ToArray())).Append('\n');
        }
        return sb.ToString();
    }

    public static string WebhookBody(IReadOnlyList<AuditLogRecord> events)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("source", "muster");
            w.WriteString("type", "audit");
            w.WritePropertyName("events");
            w.WriteStartArray();
            foreach (var e in events) WriteEvent(w, e);
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteEvent(Utf8JsonWriter w, AuditLogRecord e)
    {
        w.WriteStartObject();
        w.WriteNumber("id", e.Id);
        w.WriteString("time", e.CreatedAt.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        w.WriteString("action", e.Action);
        w.WriteString("actorEmail", e.ActorEmail);
        if (e.ActorId.HasValue) w.WriteString("actorId", e.ActorId.Value.ToString());
        w.WriteString("entityType", e.EntityType);
        w.WriteString("entityId", e.EntityId);
        w.WritePropertyName("details");
        WriteDetails(w, e.DetailsJson);
        w.WriteString("entryHash", e.EntryHash ?? "");
        w.WriteString("prevHash", e.PrevHash ?? "");
        w.WriteEndObject();
    }

    /// <summary>HMAC-SHA256 over "{timestamp}.{body}", hex. Receivers should reject timestamps older than 5 minutes.</summary>
    public static string Sign(string secret, string timestamp, string body) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(timestamp + "." + body)));
}
