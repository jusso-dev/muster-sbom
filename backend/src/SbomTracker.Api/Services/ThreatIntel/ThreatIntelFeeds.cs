using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Scanners;

namespace SbomTracker.Api.Services.ThreatIntel;

public sealed record FeedSyncContext(
    ThreatIntelFeedRecord Feed,
    string? ApiKey,
    IReadOnlyList<string> TrackedCves,
    IReadOnlyList<SbomComponentRecord> LatestComponents);

/// <summary>
/// Pluggable threat-intelligence provider contract. Add new feeds (e.g. ACSC advisories or internal feeds)
/// by implementing IThreatIntelFeed and registering it in DI, or configuring a CustomJson feed.
/// </summary>
public interface IThreatIntelFeed
{
    string FeedType { get; }
    Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default);
}

public static class PriorityScoringEngine
{
    public static PriorityScoreBreakdownDto ComputeBreakdown(
        string severity,
        double cvssScore,
        bool isKev,
        bool kevRansomwareUse,
        bool pwnWatchActive,
        bool cveNowActive,
        double epssScore,
        bool isDirect)
    {
        // Severity / CVSS (up to 25 — use max of CVSS score and normalized severity floor)
        var sevFloor = SeverityLevels.Normalize(severity) switch
        {
            SeverityLevels.Critical => 25,
            SeverityLevels.High => 19,
            SeverityLevels.Medium => 12,
            SeverityLevels.Low => 5,
            _ => 2
        };
        var cvssPts = cvssScore > 0 ? (int)Math.Round(Math.Clamp(cvssScore, 0, 10) * 2.5) : 0;
        var sevPts = Math.Max(sevFloor, cvssPts);

        var kevPts = isKev ? 30 : 0;
        var ransomPts = isKev && kevRansomwareUse ? 5 : 0;
        var pwnPts = pwnWatchActive ? 20 : 0;
        var cveNowPts = cveNowActive ? 10 : 0;
        var epssPts = (int)Math.Round(Math.Clamp(epssScore, 0, 1) * 15.0);
        var directPts = isDirect ? 10 : 0;

        var total = Math.Min(100, sevPts + kevPts + ransomPts + pwnPts + cveNowPts + epssPts + directPts);
        return new PriorityScoreBreakdownDto(total, sevPts, kevPts, ransomPts, pwnPts, cveNowPts, epssPts, directPts);
    }

    public static DateTimeOffset ComputeSlaDueAt(string severity, bool isKev, TeamRecord? team, DateTimeOffset? from = null)
    {
        var start = from ?? DateTimeOffset.UtcNow;
        if (isKev) return start.AddDays(team?.DefaultSlaKevDays ?? 7);
        return SeverityLevels.Normalize(severity) switch
        {
            SeverityLevels.Critical => start.AddDays(team?.DefaultSlaCriticalDays ?? 14),
            SeverityLevels.High => start.AddDays(team?.DefaultSlaHighDays ?? 30),
            SeverityLevels.Medium => start.AddDays(team?.DefaultSlaMediumDays ?? 60),
            _ => start.AddDays(team?.DefaultSlaLowDays ?? 90)
        };
    }
}

public sealed class CisaKevThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "CisaKev";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var client = httpClientFactory.CreateClient("threatintel");
        using var resp = await client.GetAsync(context.Feed.EndpointUrl, ct);
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync(ct);
        var catalog = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.CisaKevCatalog);
        if (catalog?.Vulnerabilities is null) return [];

        var now = DateTimeOffset.UtcNow;
        var entries = new List<ThreatIntelEntryRecord>(catalog.Vulnerabilities.Count);
        foreach (var v in catalog.Vulnerabilities)
        {
            if (string.IsNullOrWhiteSpace(v.CveId)) continue;
            DateOnly? added = DateOnly.TryParse(v.DateAdded, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d1) ? d1 : null;
            DateOnly? due = DateOnly.TryParse(v.DueDate, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d2) ? d2 : null;
            var ransomware = string.Equals(v.KnownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase);

            entries.Add(new ThreatIntelEntryRecord(
                Guid.NewGuid(),
                v.CveId.Trim().ToUpperInvariant(),
                "cisa-kev",
                v.VulnerabilityName ?? v.CveId,
                v.ShortDescription ?? "",
                SeverityLevels.Critical,
                null, null, null, null,
                IsKev: true,
                KevDateAdded: added,
                KevDueDate: due,
                KevRansomwareUse: ransomware,
                PwnWatchActive: false, null, null,
                CveNowTrending: false, null,
                [], [], ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
                "{}", now));
        }
        return entries;
    }
}

public sealed class EpssThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "Epss";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var cves = context.TrackedCves.Where(c => c.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)).Distinct().ToList();
        if (cves.Count == 0) return [];

        var client = httpClientFactory.CreateClient("threatintel");
        var results = new List<ThreatIntelEntryRecord>();
        var now = DateTimeOffset.UtcNow;

        foreach (var chunk in cves.Chunk(80))
        {
            var url = $"{context.Feed.EndpointUrl}?cve={Uri.EscapeDataString(string.Join(",", chunk))}";
            using var resp = await client.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode) continue;
            var json = await resp.Content.ReadAsStringAsync(ct);
            var parsed = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.EpssApiResponse);
            if (parsed?.Data is null) continue;

            foreach (var item in parsed.Data)
            {
                var score = double.TryParse(item.Epss, NumberStyles.Float, CultureInfo.InvariantCulture, out var s) ? s : 0;
                var pct = double.TryParse(item.Percentile, NumberStyles.Float, CultureInfo.InvariantCulture, out var p) ? p : 0;
                results.Add(new ThreatIntelEntryRecord(
                    Guid.NewGuid(), item.Cve.ToUpperInvariant(), "epss",
                    item.Cve, "", SeverityLevels.Info,
                    null, null, score, pct,
                    false, null, null, false,
                    false, null, null, false, null,
                    [], [], ["https://www.first.org/epss/"], "{}", now));
            }
        }
        return results;
    }
}

public sealed class OsvThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "Osv";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var distinctComponents = context.LatestComponents
            .Where(c => !string.IsNullOrWhiteSpace(c.Purl) && !c.Purl.StartsWith("pkg:generic/", StringComparison.OrdinalIgnoreCase))
            .GroupBy(c => c.Purl, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        if (distinctComponents.Count == 0) return [];

        var client = httpClientFactory.CreateClient("threatintel");
        var entries = new Dictionary<string, ThreatIntelEntryRecord>(StringComparer.OrdinalIgnoreCase);
        var now = DateTimeOffset.UtcNow;

        foreach (var batch in distinctComponents.Chunk(100))
        {
            var reqPayload = new OsvBatchQueryRequest
            {
                Queries = batch.Select(c => new OsvQueryItem { Package = new OsvQueryPackage { Purl = c.Purl } }).ToList()
            };
            var reqJson = JsonSerializer.Serialize(reqPayload, AppJsonSerializerContext.Default.OsvBatchQueryRequest);
            using var resp = await client.PostAsync(context.Feed.EndpointUrl, new StringContent(reqJson, Encoding.UTF8, "application/json"), ct);
            if (!resp.IsSuccessStatusCode) continue;

            var body = await resp.Content.ReadAsStringAsync(ct);
            var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.OsvBatchQueryResponse);
            if (parsed?.Results is null) continue;

            for (var i = 0; i < parsed.Results.Count && i < batch.Length; i++)
            {
                var comp = batch[i];
                var vulns = parsed.Results[i].Vulns;
                if (vulns is null) continue;

                foreach (var v in vulns)
                {
                    var cve = v.Aliases?.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) ?? v.Id;
                    var fixedVers = v.Affected?
                        .SelectMany(a => a.Ranges ?? [])
                        .SelectMany(r => r.Events ?? [])
                        .Where(e => !string.IsNullOrWhiteSpace(e.Fixed))
                        .Select(e => e.Fixed!)
                        .Distinct()
                        .ToList() ?? [];

                    var refs = v.References?.Where(r => !string.IsNullOrWhiteSpace(r.Url)).Select(r => r.Url!).ToList() ?? [];
                    if (!entries.TryGetValue(cve, out var existing))
                    {
                        entries[cve] = new ThreatIntelEntryRecord(
                            Guid.NewGuid(), cve.ToUpperInvariant(), "osv",
                            v.Summary ?? cve, v.Details ?? "", SeverityLevels.High,
                            7.5, null, null, null,
                            false, null, null, false,
                            false, null, null, false, null,
                            [comp.Purl], fixedVers, refs, "{}", now,
                            FeedDates.Parse(v.Published));
                    }
                    else if (!existing.AffectedPurls.Contains(comp.Purl, StringComparer.OrdinalIgnoreCase))
                    {
                        entries[cve] = existing with { AffectedPurls = [.. existing.AffectedPurls, comp.Purl] };
                    }
                }
            }
        }

        return entries.Values.ToList();
    }
}

public sealed class PwnWatchThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "PwnWatch";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var client = httpClientFactory.CreateClient(string.IsNullOrWhiteSpace(context.ApiKey) ? "threatintel" : "threatintel-keyed");
        using var req = new HttpRequestMessage(HttpMethod.Get, context.Feed.EndpointUrl);
        if (!string.IsNullOrWhiteSpace(context.ApiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.ApiKey);

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.PwnWatchResponse);
        var items = parsed?.Items ?? parsed?.Data ?? [];
        var now = DateTimeOffset.UtcNow;
        var byCve = new Dictionary<string, ThreatIntelEntryRecord>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in items)
        {
            var cves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(item.Cve)) cves.Add(item.Cve.Trim().ToUpperInvariant());
            if (!string.IsNullOrWhiteSpace(item.CveId)) cves.Add(item.CveId.Trim().ToUpperInvariant());

            // Also extract CVE IDs from JSON Feed 1.1 title/summary/id (e.g. https://pwn.watch/feed.json)
            var searchText = $"{item.Title} {item.Summary} {item.Id}";
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(searchText, @"CVE-\d{4}-\d{4,7}", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            {
                cves.Add(m.Value.ToUpperInvariant());
            }

            var inferredSev = item.Severity
                ?? item.Tags?.FirstOrDefault(t => t.Equals("critical", StringComparison.OrdinalIgnoreCase) || t.Equals("high", StringComparison.OrdinalIgnoreCase) || t.Equals("medium", StringComparison.OrdinalIgnoreCase))
                ?? SeverityLevels.Critical;

            foreach (var cve in cves)
            {
                if (byCve.ContainsKey(cve)) continue;
                byCve[cve] = new ThreatIntelEntryRecord(
                    Guid.NewGuid(), cve, "pwn-watch",
                    item.Title ?? $"Active exploitation: {cve}",
                    item.Summary ?? "",
                    SeverityLevels.Normalize(inferredSev),
                    null, null, null, null,
                    false, null, null, false,
                    PwnWatchActive: item.ActiveExploitation,
                    PwnWatchUrl: FeedUrl.HttpsOrNull(item.Url) ?? $"https://pwn.watch/cve/{cve}",
                    PwnWatchSummary: item.Summary,
                    CveNowTrending: false, null,
                    [], [], FeedUrl.HttpsOrNull(item.Url) is { } pwnRef ? [pwnRef] : [], "{}", now);
            }
        }

        return byCve.Values.ToList();
    }
}

public sealed class CveNowThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "CveNow";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var client = httpClientFactory.CreateClient(string.IsNullOrWhiteSpace(context.ApiKey) ? "threatintel" : "threatintel-keyed");
        using var req = new HttpRequestMessage(HttpMethod.Get, context.Feed.EndpointUrl);
        if (!string.IsNullOrWhiteSpace(context.ApiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.ApiKey);

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.CveNowResponse);
        var items = parsed?.Cves ?? parsed?.Items ?? [];
        var now = DateTimeOffset.UtcNow;

        return items
            .Select(i => new { Item = i, Cve = (i.Cve ?? i.Id ?? "").Trim().ToUpperInvariant() })
            .Where(x => !string.IsNullOrWhiteSpace(x.Cve))
            .Select(x =>
            {
                var sev = x.Item.Severity ?? x.Item.StatedSeverity ?? (x.Item.Cvss switch
                {
                    >= 9.0 => SeverityLevels.Critical,
                    >= 7.0 => SeverityLevels.High,
                    >= 4.0 => SeverityLevels.Medium,
                    > 0 => SeverityLevels.Low,
                    _ => SeverityLevels.High
                });
                return new ThreatIntelEntryRecord(
                    Guid.NewGuid(), x.Cve, "cve-now",
                    x.Item.Title ?? x.Cve,
                    x.Item.Description ?? "",
                    SeverityLevels.Normalize(sev),
                    x.Item.Cvss, null, null, null,
                    IsKev: x.Item.Kev == true, null, null, false,
                    false, null, null,
                    CveNowTrending: x.Item.Trending,
                    CveNowUrl: FeedUrl.HttpsOrNull(x.Item.Url) ?? $"https://cve.now/{x.Cve}",
                    [], x.Item.Fix ?? [], FeedUrl.HttpsOrNull(x.Item.Url) is { } cveRef ? [cveRef] : [], "{}", now);
            })
            .ToList();
    }
}

/// <summary>
/// Extensible generic JSON feed adapter for ACSC advisories or internal enterprise threat feeds.
/// </summary>
public sealed class CustomJsonThreatIntelFeed(IHttpClientFactory httpClientFactory) : IThreatIntelFeed
{
    public string FeedType => "CustomJson";

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> FetchEntriesAsync(FeedSyncContext context, CancellationToken ct = default)
    {
        var client = httpClientFactory.CreateClient(string.IsNullOrWhiteSpace(context.ApiKey) ? "threatintel" : "threatintel-keyed");
        using var req = new HttpRequestMessage(HttpMethod.Get, context.Feed.EndpointUrl);
        if (!string.IsNullOrWhiteSpace(context.ApiKey))
            req.Headers.Add("X-API-Key", context.ApiKey);

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.CveNowResponse);
        var items = parsed?.Items ?? parsed?.Cves ?? [];
        var now = DateTimeOffset.UtcNow;

        return items
            .Select(i => new { Item = i, Cve = (i.Cve ?? i.Id ?? "").Trim().ToUpperInvariant() })
            .Where(x => !string.IsNullOrWhiteSpace(x.Cve))
            .Select(x => new ThreatIntelEntryRecord(
                Guid.NewGuid(), x.Cve, context.Feed.ProviderKey,
                x.Item.Title ?? x.Cve, x.Item.Description ?? "",
                SeverityLevels.Normalize(x.Item.Severity ?? SeverityLevels.High),
                x.Item.Cvss, null, null, null,
                false, null, null, false,
                false, null, null, false, FeedUrl.HttpsOrNull(x.Item.Url),
                [], [], FeedUrl.HttpsOrNull(x.Item.Url) is { } customRef ? [customRef] : [], "{}", now,
                FeedDates.Parse(x.Item.Published)))
            .ToList();
    }
}

/// <summary>
/// Orchestrates threat-intel feed refreshes, finding enrichment, and zero-reclone SBOM re-evaluation.
/// </summary>
public sealed class ThreatIntelEnrichmentService(
    ISbomStore store,
    ISecretProtector secretProtector,
    IEnumerable<IThreatIntelFeed> feeds,
    LocalThreatIntelVulnerabilityScanner localScanner,
    ILogger<ThreatIntelEnrichmentService> logger)
{
    public async Task<(int RecordCount, int ReEvaluatedFindings)> SyncFeedAsync(string providerKey, CancellationToken ct = default)
    {
        var feedRecord = await store.GetThreatIntelFeedByKeyAsync(providerKey, ct)
            ?? throw new KeyNotFoundException($"Threat intel feed '{providerKey}' not found.");

        var provider = feeds.FirstOrDefault(f => f.FeedType.Equals(feedRecord.FeedType, StringComparison.OrdinalIgnoreCase))
            ?? feeds.FirstOrDefault(f => f.FeedType.Equals("CustomJson", StringComparison.OrdinalIgnoreCase))
            ?? throw new NotSupportedException($"No IThreatIntelFeed handler registered for '{feedRecord.FeedType}'.");

        try
        {
            var apiKey = string.IsNullOrWhiteSpace(feedRecord.ApiKeyEncrypted)
                ? null
                : await secretProtector.UnprotectAsync(feedRecord.ApiKeyEncrypted, ct);

            var existingFindings = await store.ListFindingsAsync(ct);
            var trackedCves = existingFindings.Select(f => f.CveId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            // Gather latest components across repos for PURL-based feeds (like OSV)
            var repos = await store.ListRepositoriesAsync(ct);
            var latestComponents = new List<SbomComponentRecord>();
            foreach (var repo in repos)
            {
                var snap = await store.GetLatestSnapshotForRepoAsync(repo.Id, ct);
                if (snap is not null)
                    latestComponents.AddRange(await store.ListComponentsForSnapshotAsync(snap.Id, ct));
            }

            var entries = await provider.FetchEntriesAsync(new FeedSyncContext(feedRecord, apiKey, trackedCves, latestComponents), ct);
            if (entries.Count > 0)
            {
                await store.UpsertThreatIntelEntriesAsync(entries, ct);
            }

            await store.UpdateFeedSyncStatusAsync(feedRecord.Id, DateTimeOffset.UtcNow, entries.Count, null, ct);

            // Re-evaluate existing SBOMs and findings against updated local threat intelligence without re-cloning!
            var updatedCount = await ReEvaluateAllLatestSbomsAsync(ct);
            return (entries.Count, updatedCount);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Threat intel feed {Provider} sync failed.", providerKey);
            await store.UpdateFeedSyncStatusAsync(feedRecord.Id, DateTimeOffset.UtcNow, feedRecord.LastRecordCount, ex.Message, ct);
            throw;
        }
    }

    public async Task<VulnerabilityFindingRecord> EnrichAndBuildFindingAsync(
        RepositoryRecord repo,
        Guid snapshotId,
        SbomComponentRecord? component,
        DetectedVulnerability detected,
        TeamRecord? defaultTeam,
        CancellationToken ct = default)
    {
        var intelRows = await store.GetThreatIntelByCvesAsync([detected.CveId], ct);
        var enriched = MergeThreatIntel(detected.Severity, detected.CvssScore, intelRows);

        var isDirect = component?.IsDirect ?? false;
        var breakdown = PriorityScoringEngine.ComputeBreakdown(
            enriched.Severity, enriched.Cvss, enriched.IsKev, enriched.KevRansomware,
            enriched.PwnWatch, enriched.CveNow, enriched.EpssScore, isDirect);

        var slaDue = PriorityScoringEngine.ComputeSlaDueAt(enriched.Severity, enriched.IsKev, defaultTeam);

        return new VulnerabilityFindingRecord(
            Guid.NewGuid(),
            repo.Id,
            snapshotId,
            component?.Id,
            detected.CveId.ToUpperInvariant(),
            detected.AdvisoryId,
            string.IsNullOrWhiteSpace(detected.Title) ? enriched.Title : detected.Title,
            string.IsNullOrWhiteSpace(detected.Description) ? enriched.Description : detected.Description,
            detected.PackagePurl,
            detected.PackageName,
            detected.PackageVersion,
            detected.Ecosystem,
            detected.FixedVersion,
            isDirect,
            enriched.Severity,
            enriched.Cvss,
            enriched.EpssScore,
            enriched.EpssPercentile,
            enriched.IsKev,
            enriched.KevDateAdded,
            enriched.KevDueDate,
            enriched.KevRansomware,
            enriched.PwnWatch,
            enriched.PwnWatchUrl,
            enriched.CveNow,
            enriched.CveNowUrl,
            breakdown.TotalScore,
            repo.DefaultTeamId.HasValue ? FindingStatuses.Assigned : FindingStatuses.New,
            repo.DefaultTeamId,
            null,
            slaDue,
            null, null, null,
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            DisclosedAt: enriched.PublishedAt);
    }

    /// <summary>
    /// Re-evaluates all existing findings & latest SBOM snapshots against locally cached threat-intel entries
    /// without re-cloning any repository.
    /// </summary>
    public async Task<int> ReEvaluateAllLatestSbomsAsync(CancellationToken ct = default)
    {
        var updated = 0;
        var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id);
        var repos = await store.ListRepositoriesAsync(ct);

        // 1. Re-match latest SBOM snapshots against local PURL-based threat intel entries
        foreach (var repo in repos)
        {
            var latestSnap = await store.GetLatestSnapshotForRepoAsync(repo.Id, ct);
            if (latestSnap is null) continue;
            var components = await store.ListComponentsForSnapshotAsync(latestSnap.Id, ct);
            if (components.Count == 0) continue;

            var parsed = components.Select(c => new ParsedComponent(c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, c.Sha256)).ToList();
            var detected = await localScanner.ScanAsync(new VulnScanContext("", parsed, ""), ct);
            var compByPurl = components.GroupBy(c => c.Purl, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var team = repo.DefaultTeamId.HasValue && teams.TryGetValue(repo.DefaultTeamId.Value, out var t) ? t : null;

            foreach (var d in detected)
            {
                compByPurl.TryGetValue(d.PackagePurl, out var comp);
                var finding = await EnrichAndBuildFindingAsync(repo, latestSnap.Id, comp, d, team, ct);
                await store.UpsertFindingAsync(finding, ct);
                updated++;
            }
        }

        // 2. Re-enrich all existing findings with updated KEV / EPSS / pwn.watch / cve.now intel & recompute priority scores
        var allFindings = await store.ListFindingsAsync(ct);
        var cves = allFindings.Select(f => f.CveId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var intelByCve = (await store.GetThreatIntelByCvesAsync(cves, ct))
            .GroupBy(e => e.CveId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        foreach (var f in allFindings)
        {
            if (!intelByCve.TryGetValue(f.CveId, out var rows) || rows.Count == 0) continue;
            var merged = MergeThreatIntel(f.Severity, f.CvssScore, rows);
            var breakdown = PriorityScoringEngine.ComputeBreakdown(
                merged.Severity, merged.Cvss, merged.IsKev, merged.KevRansomware,
                merged.PwnWatch, merged.CveNow, Math.Max(f.EpssScore, merged.EpssScore), f.IsDirect);

            var changed = (merged.PublishedAt.HasValue && (f.DisclosedAt is null || merged.PublishedAt < f.DisclosedAt)) ||
                          merged.IsKev != f.IsKev ||
                          merged.PwnWatch != f.PwnWatchActive ||
                          merged.CveNow != f.CveNowActive ||
                          Math.Abs(merged.EpssScore - f.EpssScore) > 0.0001 ||
                          breakdown.TotalScore != f.PriorityScore;

            if (changed)
            {
                var team = f.AssignedTeamId.HasValue && teams.TryGetValue(f.AssignedTeamId.Value, out var t) ? t : null;
                var newSla = !f.IsKev && merged.IsKev
                    ? PriorityScoringEngine.ComputeSlaDueAt(merged.Severity, true, team)
                    : f.SlaDueAt;

                await store.UpdateFindingIntelAsync(f with
                {
                    Severity = merged.Severity,
                    CvssScore = Math.Max(f.CvssScore, merged.Cvss),
                    EpssScore = Math.Max(f.EpssScore, merged.EpssScore),
                    EpssPercentile = Math.Max(f.EpssPercentile, merged.EpssPercentile),
                    IsKev = f.IsKev || merged.IsKev,
                    KevDateAdded = f.KevDateAdded ?? merged.KevDateAdded,
                    KevDueDate = f.KevDueDate ?? merged.KevDueDate,
                    KevRansomwareUse = f.KevRansomwareUse || merged.KevRansomware,
                    PwnWatchActive = f.PwnWatchActive || merged.PwnWatch,
                    PwnWatchUrl = f.PwnWatchUrl ?? merged.PwnWatchUrl,
                    CveNowActive = f.CveNowActive || merged.CveNow,
                    CveNowUrl = f.CveNowUrl ?? merged.CveNowUrl,
                    PriorityScore = breakdown.TotalScore,
                    DisclosedAt = merged.PublishedAt is { } pub && (f.DisclosedAt is null || pub < f.DisclosedAt) ? pub : f.DisclosedAt,
                    SlaDueAt = newSla,
                    UpdatedAt = DateTimeOffset.UtcNow
                }, ct);
                updated++;
            }
        }

        return updated;
    }

    private sealed record MergedIntel(
        string Title, string Description, string Severity, double Cvss,
        double EpssScore, double EpssPercentile,
        bool IsKev, DateOnly? KevDateAdded, DateOnly? KevDueDate, bool KevRansomware,
        bool PwnWatch, string? PwnWatchUrl, bool CveNow, string? CveNowUrl, DateTimeOffset? PublishedAt = null);

    private static MergedIntel MergeThreatIntel(string baseSeverity, double baseCvss, IReadOnlyList<ThreatIntelEntryRecord> rows)
    {
        var sev = SeverityLevels.Normalize(baseSeverity);
        var cvss = baseCvss;
        double epss = 0, epssPct = 0;
        var isKev = false;
        DateOnly? kevAdded = null, kevDue = null;
        var kevRansom = false;
        var pwn = false;
        string? pwnUrl = null;
        var cveNow = false;
        string? cveNowUrl = null;
        var title = "";
        var desc = "";

        foreach (var r in rows)
        {
            if (string.IsNullOrEmpty(title) && !string.IsNullOrEmpty(r.Title)) title = r.Title;
            if (string.IsNullOrEmpty(desc) && !string.IsNullOrEmpty(r.Description)) desc = r.Description;
            if (SeverityLevels.Rank(r.Severity) > SeverityLevels.Rank(sev)) sev = SeverityLevels.Normalize(r.Severity);
            var candidateCvss = r.CvssV4Score ?? r.CvssV3Score ?? 0;
            if (candidateCvss > cvss) cvss = candidateCvss;
            if (r.EpssScore.HasValue && r.EpssScore.Value > epss) epss = r.EpssScore.Value;
            if (r.EpssPercentile.HasValue && r.EpssPercentile.Value > epssPct) epssPct = r.EpssPercentile.Value;
            if (r.IsKev)
            {
                isKev = true;
                kevAdded ??= r.KevDateAdded;
                kevDue ??= r.KevDueDate;
                kevRansom |= r.KevRansomwareUse;
            }
            if (r.PwnWatchActive)
            {
                pwn = true;
                pwnUrl ??= r.PwnWatchUrl;
            }
            if (r.CveNowTrending)
            {
                cveNow = true;
                cveNowUrl ??= r.CveNowUrl;
            }
        }

        // Disclosure = the earliest publication date any feed reports for this CVE.
        var published = rows.Where(r => r.PublishedAt.HasValue).Select(r => r.PublishedAt!.Value).DefaultIfEmpty().Min();
        return new MergedIntel(title, desc, sev, cvss, epss, epssPct, isKev, kevAdded, kevDue, kevRansom, pwn, pwnUrl, cveNow, cveNowUrl,
            published == default ? null : published);
    }
}

/// <summary>Feed-supplied links are stored only when they are absolute https URLs.</summary>
internal static class FeedUrl
{
    public static string? HttpsOrNull(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? u.AbsoluteUri : null;
}

internal static class FeedDates
{
    /// <summary>Parses an ISO-8601 date or date-time from a feed; null when absent or unparseable.</summary>
    public static DateTimeOffset? Parse(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var d)
            ? d : null;
}
