using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.ThreatIntel;

/// <summary>
/// Field mapping for a user-added CVE source (stored as the feed's ConfigJson). Every path is a dot path into the
/// JSON document, for example "vulnerabilities" or "cve.metrics.cvssMetricV31.0.cvssData.baseScore".
/// Array indexes are plain numbers. Only <see cref="CveIdPath"/> is required.
/// </summary>
public sealed class FeedFieldMapping
{
    /// <summary>Preset that fills sensible defaults: Generic, Nvd2, Cve5, Kev, Osv.</summary>
    public string Preset { get; set; } = "Generic";
    /// <summary>Path to the array of items ("" = the document itself is the array).</summary>
    public string ItemsPath { get; set; } = "items";
    public string CveIdPath { get; set; } = "cve";
    public string? TitlePath { get; set; } = "title";
    public string? DescriptionPath { get; set; } = "description";
    public string? SeverityPath { get; set; } = "severity";
    public string? CvssPath { get; set; } = "cvss";
    public string? PublishedPath { get; set; } = "published";
    public string? UrlPath { get; set; } = "url";
    /// <summary>A truthy value marks the CVE as known-exploited (counts like CISA KEV).</summary>
    public string? KnownExploitedPath { get; set; }
    /// <summary>A truthy value marks active exploitation (counts like pwn.watch).</summary>
    public string? ActivelyExploitedPath { get; set; }
    /// <summary>Header used to send the API key: "Authorization: Bearer" (default), or a header name like "X-API-Key" or "apiKey".</summary>
    public string AuthHeader { get; set; } = "Authorization: Bearer";
    /// <summary>When true, every CVE in the feed is treated as known-exploited (for KEV-style lists).</summary>
    public bool AllEntriesKnownExploited { get; set; }

    public static FeedFieldMapping ForPreset(string? preset) => (preset ?? "Generic") switch
    {
        "Nvd2" => new FeedFieldMapping
        {
            Preset = "Nvd2", ItemsPath = "vulnerabilities", CveIdPath = "cve.id", TitlePath = "cve.id",
            DescriptionPath = "cve.descriptions.0.value", SeverityPath = "cve.metrics.cvssMetricV31.0.cvssData.baseSeverity",
            CvssPath = "cve.metrics.cvssMetricV31.0.cvssData.baseScore", PublishedPath = "cve.published", UrlPath = "cve.references.0.url",
            KnownExploitedPath = "cve.cisaExploitAdd", AuthHeader = "apiKey"
        },
        "Cve5" => new FeedFieldMapping
        {
            Preset = "Cve5", ItemsPath = "", CveIdPath = "cveMetadata.cveId", TitlePath = "containers.cna.title",
            DescriptionPath = "containers.cna.descriptions.0.value", SeverityPath = "containers.cna.metrics.0.cvssV3_1.baseSeverity",
            CvssPath = "containers.cna.metrics.0.cvssV3_1.baseScore", PublishedPath = "cveMetadata.datePublished",
            UrlPath = "containers.cna.references.0.url"
        },
        "Kev" => new FeedFieldMapping
        {
            Preset = "Kev", ItemsPath = "vulnerabilities", CveIdPath = "cveID", TitlePath = "vulnerabilityName",
            DescriptionPath = "shortDescription", SeverityPath = null, CvssPath = null, PublishedPath = "dateAdded",
            UrlPath = null, AllEntriesKnownExploited = true
        },
        "Osv" => new FeedFieldMapping
        {
            Preset = "Osv", ItemsPath = "vulns", CveIdPath = "aliases.0", TitlePath = "summary", DescriptionPath = "details",
            SeverityPath = "database_specific.severity", CvssPath = null, PublishedPath = "published", UrlPath = "references.0.url"
        },
        _ => new FeedFieldMapping()
    };

    /// <summary>Preset defaults, overridden by any field present in the stored ConfigJson.</summary>
    public static FeedFieldMapping FromConfigJson(string? configJson)
    {
        FeedFieldMapping? stored = null;
        if (!string.IsNullOrWhiteSpace(configJson) && configJson.Trim() != "{}")
        {
            try { stored = JsonSerializer.Deserialize(configJson, AppJsonSerializerContext.Default.FeedFieldMapping); }
            catch (JsonException ex) { throw new InvalidOperationException($"Feed field mapping is not valid JSON: {ex.Message}"); }
        }
        if (stored is null) return new FeedFieldMapping();

        var preset = ForPreset(stored.Preset);
        using var doc = JsonDocument.Parse(configJson!);
        bool Has(string name) => doc.RootElement.TryGetProperty(name, out _);
        return new FeedFieldMapping
        {
            Preset = stored.Preset,
            ItemsPath = Has("itemsPath") ? stored.ItemsPath : preset.ItemsPath,
            CveIdPath = Has("cveIdPath") ? stored.CveIdPath : preset.CveIdPath,
            TitlePath = Has("titlePath") ? stored.TitlePath : preset.TitlePath,
            DescriptionPath = Has("descriptionPath") ? stored.DescriptionPath : preset.DescriptionPath,
            SeverityPath = Has("severityPath") ? stored.SeverityPath : preset.SeverityPath,
            CvssPath = Has("cvssPath") ? stored.CvssPath : preset.CvssPath,
            PublishedPath = Has("publishedPath") ? stored.PublishedPath : preset.PublishedPath,
            UrlPath = Has("urlPath") ? stored.UrlPath : preset.UrlPath,
            KnownExploitedPath = Has("knownExploitedPath") ? stored.KnownExploitedPath : preset.KnownExploitedPath,
            ActivelyExploitedPath = Has("activelyExploitedPath") ? stored.ActivelyExploitedPath : preset.ActivelyExploitedPath,
            AuthHeader = Has("authHeader") ? stored.AuthHeader : preset.AuthHeader,
            AllEntriesKnownExploited = Has("allEntriesKnownExploited") ? stored.AllEntriesKnownExploited : preset.AllEntriesKnownExploited
        };
    }
}

/// <summary>
/// A CVE source that users add in Settings → CVE sources, with no code: any HTTPS JSON endpoint plus a field mapping.
/// Covers NVD 2.0, CVE JSON 5 and KEV-style lists through presets, and internal or vendor feeds through custom paths.
/// </summary>
public sealed class ConfigurableJsonThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public const int MaxItems = 50_000;
    public string FeedType => "ConfigurableJson";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var mapping = FeedFieldMapping.FromConfigJson(context.Feed.ConfigJson);
        var client = httpClientFactory.CreateClient(string.IsNullOrWhiteSpace(context.ApiKey) ? "threatintel" : "threatintel-keyed");
        using var req = new HttpRequestMessage(HttpMethod.Get, context.Feed.EndpointUrl);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(context.ApiKey))
        {
            if (mapping.AuthHeader.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                var scheme = mapping.AuthHeader["Authorization:".Length..].Trim();
                req.Headers.Authorization = new AuthenticationHeaderValue(string.IsNullOrEmpty(scheme) ? "Bearer" : scheme, context.ApiKey);
            }
            else
            {
                req.Headers.TryAddWithoutValidation(mapping.AuthHeader.Trim(), context.ApiKey);
            }
        }

        using var resp = await client.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Source returned HTTP {(int)resp.StatusCode}.");
        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var doc = await JsonDocument.ParseAsync(stream, new JsonDocumentOptions { MaxDepth = 64 }, ct);
        return Parse(doc.RootElement, mapping, context.Feed.ProviderKey, DateTimeOffset.UtcNow);
    }

    /// <summary>Pure mapping from a JSON document to intel entries (unit-tested, also used by "Test source").</summary>
    public static IReadOnlyList<ThreatIntelEntryRecord> Parse(JsonElement root, FeedFieldMapping m, string source, DateTimeOffset now)
    {
        var items = string.IsNullOrWhiteSpace(m.ItemsPath) ? root : Walk(root, m.ItemsPath);
        if (items is not { ValueKind: JsonValueKind.Array } arr)
        {
            // A single CVE record (e.g. one CVE JSON 5 document) is accepted as a one-item list.
            if (root.ValueKind == JsonValueKind.Object && string.IsNullOrWhiteSpace(m.ItemsPath)) arr = default;
            else throw new InvalidOperationException($"Items path '{m.ItemsPath}' does not point to a JSON array.");
        }

        IEnumerable<JsonElement> elements = arr.ValueKind == JsonValueKind.Array ? arr.EnumerateArray() : [root];
        var byCve = new Dictionary<string, ThreatIntelEntryRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in elements.Take(MaxItems))
        {
            var cve = Str(item, m.CveIdPath)?.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(cve) || !cve.StartsWith("CVE-", StringComparison.Ordinal) || cve.Length > 32) continue;
            if (byCve.ContainsKey(cve)) continue;

            var url = FeedUrl.HttpsOrNull(Str(item, m.UrlPath));
            var known = m.AllEntriesKnownExploited || Truthy(item, m.KnownExploitedPath);
            var active = Truthy(item, m.ActivelyExploitedPath);
            var cvss = Num(item, m.CvssPath);
            var published = FeedDates.Parse(Str(item, m.PublishedPath));
            var severity = Str(item, m.SeverityPath);
            if (string.IsNullOrWhiteSpace(severity) && cvss is { } c)
                severity = c >= 9 ? SeverityLevels.Critical : c >= 7 ? SeverityLevels.High : c >= 4 ? SeverityLevels.Medium : SeverityLevels.Low;

            byCve[cve] = new ThreatIntelEntryRecord(
                Guid.NewGuid(), cve, source,
                Truncate(Str(item, m.TitlePath) ?? cve, 500), Truncate(Str(item, m.DescriptionPath) ?? "", 4000),
                SeverityLevels.Normalize(severity ?? SeverityLevels.Medium),
                cvss, null, null, null,
                known, known && published is { } p ? DateOnly.FromDateTime(p.UtcDateTime) : null, null, false,
                active, active ? url : null, null, false, null,
                [], [], url is null ? [] : [url], "{}", now, published);
        }
        return byCve.Values.ToList();
    }

    private static JsonElement? Walk(JsonElement el, string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var cur = el;
        foreach (var part in path.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            if (cur.ValueKind == JsonValueKind.Array && int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var idx))
            {
                if (idx >= cur.GetArrayLength()) return null;
                cur = cur[idx];
            }
            else if (cur.ValueKind == JsonValueKind.Object && cur.TryGetProperty(part, out var next))
            {
                cur = next;
            }
            else return null;
        }
        return cur;
    }

    private static string? Str(JsonElement el, string? path) => Walk(el, path) switch
    {
        { ValueKind: JsonValueKind.String } s => s.GetString(),
        { ValueKind: JsonValueKind.Number } n => n.GetRawText(),
        { ValueKind: JsonValueKind.True } => "true",
        _ => null
    };

    private static double? Num(JsonElement el, string? path) => Walk(el, path) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetDouble(out var d) => d,
        { ValueKind: JsonValueKind.String } s when double.TryParse(s.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
        _ => null
    };

    private static bool Truthy(JsonElement el, string? path) => Walk(el, path) switch
    {
        null => false,
        { ValueKind: JsonValueKind.True } => true,
        { ValueKind: JsonValueKind.String } s => s.GetString() is { Length: > 0 } v &&
                                                 !v.Equals("false", StringComparison.OrdinalIgnoreCase) &&
                                                 !v.Equals("no", StringComparison.OrdinalIgnoreCase) && v != "0",
        { ValueKind: JsonValueKind.Number } n => n.TryGetDouble(out var d) && d != 0,
        _ => false
    };

    private static string Truncate(string v, int max) => v.Length <= max ? v : v[..max];
}
