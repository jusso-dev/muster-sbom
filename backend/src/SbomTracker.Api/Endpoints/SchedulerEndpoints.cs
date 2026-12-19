using System.Text.Json;
using System.Text.RegularExpressions;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Metrics;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Api.Endpoints;

/// <summary>
/// Settings → Schedules, Settings → CVE sources and Settings → MTTR.
/// Viewing is open to SecurityAdmin and SecurityAnalyst; every change is SecurityAdmin only.
/// </summary>
public static class SchedulerEndpoints
{
    private static readonly Regex ProviderKeyPattern = new("^[a-z0-9][a-z0-9-]{1,39}$", RegexOptions.None, TimeSpan.FromSeconds(1));

    public static void MapSchedulerEndpoints(this WebApplication app)
    {
        var admin = app.MapGroup("/api/admin").RequireAuthenticated();

        // ---------------- Schedules ----------------
        admin.MapGet("/schedules", async (ISbomStore store, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            var jobs = await store.ListScheduledJobsAsync(ct);
            return Results.Ok(jobs.Select(j => ToDto(j, now)).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPut("/schedules/{key}", async (string key, UpdateScheduleRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var job = await store.GetScheduledJobAsync(key, ct);
            if (job is null) return Results.NotFound(new ApiErrorResponse("Schedule not found."));
            var tz = string.IsNullOrWhiteSpace(req.TimeZone) ? "UTC" : req.TimeZone.Trim();
            var cron = (req.CronExpression ?? "").Trim();
            var error = CronSchedule.Validate(cron, tz) ?? CronSchedule.ValidateMinimumInterval(cron, tz, job.JobType);
            if (error is not null) return Results.BadRequest(new ApiErrorResponse(error));

            var next = req.IsEnabled ? CronSchedule.Next(cron, tz, DateTimeOffset.UtcNow) : null;
            await store.UpdateScheduledJobScheduleAsync(key, cron, tz, req.IsEnabled, next, user.Email, ct);
            if (job.JobType == ScheduledJobTypes.FeedSync && job.Target is not null &&
                await store.GetThreatIntelFeedByKeyAsync(job.Target, ct) is { } feed && feed.IsEnabled != req.IsEnabled)
            {
                await store.UpsertThreatIntelFeedAsync(feed with { IsEnabled = req.IsEnabled, UpdatedAt = DateTimeOffset.UtcNow }, ct);
            }
            await store.AddAuditLogAsync(user.UserId, user.Email, "ScheduleUpdated", "Schedule", key,
                $"{{\"cron\":\"{AuditJson.S(cron)}\",\"timeZone\":\"{AuditJson.S(tz)}\",\"enabled\":{(req.IsEnabled ? "true" : "false")}}}", ct);
            return Results.Ok(ToDto((await store.GetScheduledJobAsync(key, ct))!, DateTimeOffset.UtcNow));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/schedules/{key}/run", async (string key, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (await store.GetScheduledJobAsync(key, ct) is null) return Results.NotFound(new ApiErrorResponse("Schedule not found."));
            await store.RequestScheduledJobRunAsync(key, user.Email, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ScheduleRunRequested", "Schedule", key, "{}", ct);
            return Results.Accepted($"/api/admin/schedules/{key}/runs",
                new OperationStatusResponse("Queued", "The job will start within 15 seconds."));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapGet("/schedules/{key}/runs", async (string key, ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListJobRunsAsync(key, 25, ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/schedules/preview", (SchedulePreviewRequest req) =>
        {
            var tz = string.IsNullOrWhiteSpace(req.TimeZone) ? "UTC" : req.TimeZone.Trim();
            var error = CronSchedule.Validate(req.CronExpression, tz) ??
                        (req.JobType is null ? null : CronSchedule.ValidateMinimumInterval(req.CronExpression.Trim(), tz, req.JobType));
            return Results.Ok(error is null
                ? new SchedulePreviewResponse(true, null, CronSchedule.Preview(req.CronExpression.Trim(), tz, DateTimeOffset.UtcNow, 5))
                : new SchedulePreviewResponse(false, error, []));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // ---------------- CVE sources (user-added feeds) ----------------
        admin.MapPost("/cve-sources", async (UpsertCveSourceRequest req, HttpContext ctx, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var (error, mapping) = ValidateSource(req);
            if (error is not null) return Results.BadRequest(new ApiErrorResponse(error));
            var key = req.ProviderKey.Trim();
            var existing = await store.GetThreatIntelFeedByKeyAsync(key, ct);
            if (existing is not null && existing.FeedType != "ConfigurableJson")
                return Results.BadRequest(new ApiErrorResponse("That key belongs to a built-in source. Choose another key."));

            // A stored key is bound to its URL host: changing the host requires entering the key again.
            if (existing is not null && string.IsNullOrWhiteSpace(req.ApiKey) && !string.IsNullOrWhiteSpace(existing.ApiKeyEncrypted) &&
                !string.Equals(new Uri(existing.EndpointUrl).Authority, new Uri(req.EndpointUrl.Trim()).Authority, StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new ApiErrorResponse("Re-enter the API key when changing the source's host."));

            var encKey = !string.IsNullOrWhiteSpace(req.ApiKey) ? await protector.ProtectAsync(req.ApiKey.Trim(), ct) : existing?.ApiKeyEncrypted ?? "";
            var saved = await store.UpsertThreatIntelFeedAsync(new ThreatIntelFeedRecord(
                existing?.Id ?? Guid.NewGuid(), key, req.DisplayName.Trim(), "ConfigurableJson", req.EndpointUrl.Trim(), encKey,
                existing?.SyncIntervalMinutes ?? 360, req.IsEnabled, existing?.LastSyncedAt, existing?.LastRecordCount ?? 0,
                existing?.LastError, mapping!, DateTimeOffset.UtcNow), ct);

            var tz = string.IsNullOrWhiteSpace(req.TimeZone) ? "UTC" : req.TimeZone.Trim();
            var jobKey = $"feed:{key}";
            await store.EnsureScheduledJobAsync(new ScheduledJobRecord(jobKey, $"Fetch CVE data: {saved.DisplayName}",
                ScheduledJobTypes.FeedSync, key, req.CronExpression.Trim(), tz, req.IsEnabled, null, null, null, null, null, false,
                user.Email, DateTimeOffset.UtcNow), ct);
            await store.UpdateScheduledJobScheduleAsync(jobKey, req.CronExpression.Trim(), tz, req.IsEnabled,
                req.IsEnabled ? CronSchedule.Next(req.CronExpression.Trim(), tz, DateTimeOffset.UtcNow) : null, user.Email, ct);

            await store.AddAuditLogAsync(user.UserId, user.Email, existing is null ? "CveSourceAdded" : "CveSourceUpdated", "CveSource", key,
                $"{{\"url\":\"{AuditJson.S(saved.EndpointUrl)}\"}}", ct);
            return Results.Ok(new OperationStatusResponse("Saved", $"CVE source '{saved.DisplayName}' saved.", saved.Id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/cve-sources/{providerKey}", async (string providerKey, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetThreatIntelFeedByKeyAsync(providerKey, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("Source not found."));
            if (existing.FeedType != "ConfigurableJson")
                return Results.BadRequest(new ApiErrorResponse("Built-in sources can be disabled but not deleted."));
            await store.DeleteThreatIntelFeedAsync(providerKey, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "CveSourceDeleted", "CveSource", providerKey, "{}", ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "CVE source deleted."));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // Fetch the source once without saving anything, so the admin can check the URL and field mapping.
        admin.MapPost("/cve-sources/test", async (UpsertCveSourceRequest req, ISbomStore store, ISecretProtector protector,
            ConfigurableJsonThreatIntelFeed feed, CancellationToken ct) =>
        {
            var (error, mapping) = ValidateSource(req, requireSchedule: false);
            if (error is not null) return Results.BadRequest(new ApiErrorResponse(error));
            var apiKey = req.ApiKey;
            if (string.IsNullOrWhiteSpace(apiKey) && await store.GetThreatIntelFeedByKeyAsync(req.ProviderKey.Trim(), ct) is { } existing &&
                !string.IsNullOrWhiteSpace(existing.ApiKeyEncrypted) &&
                string.Equals(new Uri(existing.EndpointUrl).Authority, new Uri(req.EndpointUrl.Trim()).Authority, StringComparison.OrdinalIgnoreCase))
                apiKey = await protector.UnprotectAsync(existing.ApiKeyEncrypted, ct);
            try
            {
                var probe = new ThreatIntelFeedRecord(Guid.Empty, req.ProviderKey.Trim(), req.DisplayName, "ConfigurableJson",
                    req.EndpointUrl.Trim(), "", 0, true, null, 0, null, mapping!, DateTimeOffset.UtcNow);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(45));
                var entries = await feed.FetchEntriesAsync(new FeedSyncContext(probe, apiKey, [], []), cts.Token);
                var sample = entries.Take(5).Select(e => new CveSourceSampleDto(e.CveId, e.Title, e.Severity, e.CvssV3Score, e.PublishedAt, e.IsKev)).ToList();
                return Results.Ok(new CveSourceTestResponse(entries.Count > 0,
                    entries.Count > 0 ? $"Read {entries.Count} CVE record(s)." : "The request worked, but no CVE IDs were found with this mapping.",
                    entries.Count, sample));
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or JsonException or TaskCanceledException)
            {
                return Results.Ok(new CveSourceTestResponse(false, ex is TaskCanceledException ? "The source did not answer within 45 seconds." : ex.Message, 0, []));
            }
        }).RequireRoles(AppRoles.SecurityAdmin);

        // ---------------- MTTR definition ----------------
        admin.MapGet("/mttr-settings", async (ISbomStore store, ResolutionVerificationService verification, CancellationToken ct) =>
            Results.Ok(await LoadMttrSettingsAsync(store, verification, ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPut("/mttr-settings", async (UpdateMttrSettingsRequest req, HttpContext ctx, ISbomStore store,
            ResolutionVerificationService verification, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (req.StartMode is not null && !MttrStartModes.IsValid(req.StartMode))
                return Results.BadRequest(new ApiErrorResponse("Unknown MTTR start mode."));
            if (req.VerificationPolicy is not null && !VerificationPolicies.IsValid(req.VerificationPolicy))
                return Results.BadRequest(new ApiErrorResponse("Unknown verification policy."));
            if (req.ReviewWindowHours is { } h && (h < 1 || h > 24 * 30))
                return Results.BadRequest(new ApiErrorResponse("Review window must be between 1 hour and 30 days."));

            if (req.StartMode is not null) await store.SetAppSettingAsync("mttr.start", req.StartMode, user.Email, ct);
            if (req.VerificationPolicy is not null) await store.SetAppSettingAsync("mttr.verification", req.VerificationPolicy, user.Email, ct);
            if (req.ReviewWindowHours is { } hours) await store.SetAppSettingAsync("mttr.verification_sla_hours", hours.ToString(System.Globalization.CultureInfo.InvariantCulture), user.Email, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "MttrSettingsUpdated", "Settings", "mttr",
                $"{{\"startMode\":\"{AuditJson.S(req.StartMode)}\",\"verificationPolicy\":\"{AuditJson.S(req.VerificationPolicy)}\",\"reviewWindowHours\":\"{req.ReviewWindowHours}\"}}", ct);
            return Results.Ok(await LoadMttrSettingsAsync(store, verification, ct));
        }).RequireRoles(AppRoles.SecurityAdmin);
    }

    private static async Task<MttrSettingsDto> LoadMttrSettingsAsync(ISbomStore store, ResolutionVerificationService verification, CancellationToken ct)
    {
        var mode = MttrCalculator.NormalizeMode(await store.GetAppSettingAsync("mttr.start", ct));
        var policy = await verification.GetPolicyAsync(ct);
        var window = await verification.GetReviewWindowAsync(ct);
        return new MttrSettingsDto(mode, MttrCalculator.Describe(mode, policy), MttrOptions, policy, VerificationOptions, (int)window.TotalHours);
    }

    private static readonly IReadOnlyList<MttrModeOptionDto> VerificationOptions =
    [
        new(VerificationPolicies.RescanOrAdmin, "Automatic rescan, or security team confirms",
            "A fix is proven when the next scan no longer finds the vulnerable package. Mitigations, and anything a scan can't prove, wait for the security team. Recommended."),
        new(VerificationPolicies.RescanOnly, "Automatic rescan only",
            "Only a clean scan proves a code fix; nobody can confirm it by hand. Mitigations still need the security team."),
        new(VerificationPolicies.AdminOnly, "Security team confirms every fix",
            "Every Resolved or Mitigated claim waits for a SecurityAdmin or Analyst. Rescan results are shown as evidence.")
    ];

    private static readonly IReadOnlyList<MttrModeOptionDto> MttrOptions =
    [
        new(MttrStartModes.EarliestOfDisclosedOrFound, "Disclosed or found, whichever is earlier",
            "Starts at public disclosure, or at the first scan that found it if that was earlier. Recommended."),
        new(MttrStartModes.Disclosed, "Public disclosure",
            "Starts at the advisory's published date. Uses the first scan date when no source knows the disclosure date."),
        new(MttrStartModes.Found, "Found by a scan",
            "Starts when a Muster scan first found the vulnerability in the repository.")
    ];

    private static ScheduledJobDto ToDto(ScheduledJobRecord j, DateTimeOffset now) => new(
        j.Key, j.DisplayName, j.JobType, j.Target, j.CronExpression, j.TimeZone, j.IsEnabled, j.NextRunAt, j.LastRunAt,
        j.LastStatus, j.LastDurationMs, j.LastMessage, j.RunRequested, j.UpdatedBy, j.UpdatedAt,
        j.IsEnabled && CronSchedule.Validate(j.CronExpression, j.TimeZone) is null ? CronSchedule.Preview(j.CronExpression, j.TimeZone, now, 3) : []);

    private static (string? Error, string? MappingJson) ValidateSource(UpsertCveSourceRequest req, bool requireSchedule = true)
    {
        if (string.IsNullOrWhiteSpace(req.ProviderKey) || !ProviderKeyPattern.IsMatch(req.ProviderKey.Trim()))
            return ("Key must be 2-40 lowercase letters, digits or dashes.", null);
        if (string.IsNullOrWhiteSpace(req.DisplayName)) return ("Name is required.", null);
        if (!Uri.TryCreate(req.EndpointUrl?.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            return ("Source URL must be an absolute https:// URL.", null);
        if (requireSchedule)
        {
            var tz = string.IsNullOrWhiteSpace(req.TimeZone) ? "UTC" : req.TimeZone.Trim();
            var cronError = CronSchedule.Validate(req.CronExpression, tz)
                            ?? CronSchedule.ValidateMinimumInterval(req.CronExpression.Trim(), tz, ScheduledJobTypes.FeedSync);
            if (cronError is not null) return (cronError, null);
        }
        var mappingJson = string.IsNullOrWhiteSpace(req.MappingJson) ? "{}" : req.MappingJson.Trim();
        if (mappingJson.Length > 4000) return ("Field mapping is too large.", null);
        try
        {
            var m = FeedFieldMapping.FromConfigJson(mappingJson);
            if (string.IsNullOrWhiteSpace(m.CveIdPath)) return ("The CVE ID field path is required.", null);
        }
        catch (InvalidOperationException ex) { return (ex.Message, null); }
        return (null, mappingJson);
    }
}
