using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Metrics;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Workers;
using Xunit;

namespace SbomTracker.Tests;

public sealed class SchedulerAndMttrTests
{
    // ---------------- Cron ----------------

    [Fact]
    public void Cron_NextRun_HonoursTimeZone()
    {
        // 09:00 Sydney on a summer weekday = 22:00 UTC the previous day (AEDT, UTC+11).
        var from = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var next = CronSchedule.Next("0 9 * * *", "Australia/Sydney", from)!.Value;
        Assert.Equal(new DateTimeOffset(2026, 12, 20, 22, 0, 0, TimeSpan.Zero), next);
    }

    [Theory]
    [InlineData("not a cron", "UTC")]
    [InlineData("0 9 * * *", "Mars/Olympus_Mons")]
    [InlineData("", "UTC")]
    public void Cron_Validate_RejectsBadInput(string cron, string tz) => Assert.NotNull(CronSchedule.Validate(cron, tz));

    [Fact]
    public void Cron_MinimumInterval_ProtectsExternalFeeds()
    {
        Assert.NotNull(CronSchedule.ValidateMinimumInterval("* * * * *", "UTC", ScheduledJobTypes.FeedSync));
        Assert.Null(CronSchedule.ValidateMinimumInterval("*/15 * * * *", "UTC", ScheduledJobTypes.FeedSync));
        Assert.Null(CronSchedule.ValidateMinimumInterval("* * * * *", "UTC", ScheduledJobTypes.SessionPurge));
    }

    // Regression: the scheduler must construct on hosts with short machine names (container IDs).
    [Fact]
    public void JobScheduler_Constructs_WithShortMachineName()
    {
        var store = new InMemorySbomStore();
        var svc = new JobSchedulerService(store, null!,
            Microsoft.Extensions.Options.Options.Create(new SbomTracker.Api.Configuration.WorkerOptions()),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<JobSchedulerService>.Instance);
        Assert.NotNull(svc);
    }

    // ---------------- Leasing ----------------

    [Fact]
    public async Task Claim_IsExclusive_AndRunNowBypassesSchedule()
    {
        var store = new InMemorySbomStore();
        var now = DateTimeOffset.UtcNow;
        await store.EnsureScheduledJobAsync(new ScheduledJobRecord("t", "T", ScheduledJobTypes.SessionPurge, null, "0 3 * * *", "UTC",
            true, now.AddHours(5), null, null, null, null, false, "test", now));

        Assert.Null(await store.TryClaimScheduledJobAsync("t", "a", now, TimeSpan.FromMinutes(5))); // not due yet
        await store.RequestScheduledJobRunAsync("t", "admin@x");
        Assert.NotNull(await store.TryClaimScheduledJobAsync("t", "a", now, TimeSpan.FromMinutes(5)));
        Assert.Null(await store.TryClaimScheduledJobAsync("t", "b", now, TimeSpan.FromMinutes(5)));  // leased by a
        Assert.NotNull(await store.TryClaimScheduledJobAsync("t", "b", now.AddMinutes(6), TimeSpan.FromMinutes(5))); // lease expired
    }

    // ---------------- MTTR ----------------

    private static VulnerabilityFindingRecord Finding(DateTimeOffset found, DateTimeOffset? disclosed, DateTimeOffset? ack) =>
        new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), null, "CVE-2026-0001", "", "", "", "pkg:npm/x@1", "x", "1", "npm", "",
            true, SeverityLevels.High, 7, 0, 0, false, null, null, false, false, null, false, null, 40,
            ack is null ? FindingStatuses.New : FindingStatuses.Assigned, null, null, null, null, null, null,
            found, found, found, null, disclosed, ack, ack is null ? null : "lead@x");

    private static VulnerabilityFindingRecord Fixed(DateTimeOffset found, DateTimeOffset? disclosed, DateTimeOffset claimed, string? verification) =>
        Finding(found, disclosed, found.AddHours(1)) with
        {
            Status = FindingStatuses.Resolved, ResolutionClaimedAt = claimed, ResolutionClaimedBy = "dev@x", VerificationState = verification
        };

    [Fact]
    public void Mttr_EndsAtClaimedFix_AndOnlyCountsVerifiedFixes()
    {
        var found = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var disclosed = found.AddDays(-2);

        var verified = Fixed(found, disclosed, found.AddDays(3), VerificationStates.Verified);
        Assert.Equal(5 * 24, MttrCalculator.HoursToRemediate(verified, MttrStartModes.EarliestOfDisclosedOrFound)); // disclosed -> claim
        Assert.Equal(3 * 24, MttrCalculator.HoursToRemediate(verified, MttrStartModes.Found));

        // Claimed but not yet proven, or rejected: not counted.
        Assert.Null(MttrCalculator.HoursToRemediate(Fixed(found, null, found.AddDays(1), VerificationStates.Pending), MttrStartModes.Found));
        Assert.Null(MttrCalculator.HoursToRemediate(Fixed(found, null, found.AddDays(1), VerificationStates.Rejected), MttrStartModes.Found));

        var list = new[]
        {
            Fixed(found, null, found.AddHours(10), VerificationStates.Verified),
            Fixed(found, null, found.AddHours(30), VerificationStates.Verified),
            Fixed(found, null, found.AddHours(1), VerificationStates.Pending)
        };
        Assert.Equal(20, MttrCalculator.ComputeHours(list, MttrStartModes.Found));
    }

    [Fact]
    public void MeanTimeToAcknowledge_IsReportedSeparately()
    {
        var t = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var list = new[] { Finding(t, null, t.AddHours(10)), Finding(t, null, t.AddHours(30)), Finding(t, null, null) };
        Assert.Equal(20, MttrCalculator.ComputeAcknowledgeHours(list, MttrStartModes.Found));
        Assert.Null(MttrCalculator.ComputeHours(list, MttrStartModes.Found)); // nothing fixed yet
    }

    // ---------------- Proof of remediation ----------------

    [Fact]
    public async Task Rescan_VerifiesFixThatIsGone_AndReopensFixThatIsStillThere()
    {
        var store = new InMemorySbomStore();
        var svc = new ResolutionVerificationService(store, Microsoft.Extensions.Logging.Abstractions.NullLogger<ResolutionVerificationService>.Instance);
        var repoId = Guid.NewGuid();
        var claimed = DateTimeOffset.UtcNow.AddHours(-2);
        var gone = Fixed(claimed.AddDays(-5), null, claimed, VerificationStates.Pending) with { RepositoryId = repoId, PackagePurl = "pkg:npm/a@1", CveId = "CVE-2026-1", ResolutionClaimCommit = "old" };
        var still = Fixed(claimed.AddDays(-5), null, claimed, VerificationStates.Pending) with { Id = Guid.NewGuid(), RepositoryId = repoId, PackagePurl = "pkg:npm/b@1", CveId = "CVE-2026-2", ResolutionClaimCommit = "old", AssignedTeamId = Guid.NewGuid() };
        var mitigated = Fixed(claimed.AddDays(-5), null, claimed, VerificationStates.Pending) with { Id = Guid.NewGuid(), RepositoryId = repoId, PackagePurl = "pkg:npm/c@1", CveId = "CVE-2026-3", Status = FindingStatuses.Mitigated, ResolutionClaimCommit = "old" };
        foreach (var f in new[] { gone, still, mitigated }) await store.UpsertFindingAsync(f);

        var detected = new HashSet<string> { ResolutionVerificationService.Key("CVE-2026-2", "pkg:npm/b@1"), ResolutionVerificationService.Key("CVE-2026-3", "pkg:npm/c@1") };
        var (v, r) = await svc.ApplyScanEvidenceAsync(repoId, "new-commit-sha", DateTimeOffset.UtcNow, detected, default);
        Assert.Equal((1, 1), (v, r));

        var g = (await store.GetFindingByIdAsync(gone.Id))!;
        Assert.Equal(VerificationStates.Verified, g.VerificationState);
        Assert.Equal(VerificationMethods.Rescan, g.VerificationMethod);

        var s = (await store.GetFindingByIdAsync(still.Id))!;
        Assert.Equal(VerificationStates.Rejected, s.VerificationState);
        Assert.Equal(FindingStatuses.InProgress, s.Status); // reopened, clock keeps running

        var m = (await store.GetFindingByIdAsync(mitigated.Id))!;
        Assert.Equal(VerificationStates.Pending, m.VerificationState); // mitigations need a person
    }

    [Fact]
    public async Task Rescan_OfSameCommit_WaitsInsteadOfRejecting()
    {
        var store = new InMemorySbomStore();
        var svc = new ResolutionVerificationService(store, Microsoft.Extensions.Logging.Abstractions.NullLogger<ResolutionVerificationService>.Instance);
        var repoId = Guid.NewGuid();
        var claimed = DateTimeOffset.UtcNow.AddMinutes(-10);
        var f = Fixed(claimed.AddDays(-1), null, claimed, VerificationStates.Pending) with { RepositoryId = repoId, PackagePurl = "pkg:npm/a@1", CveId = "CVE-2026-9", ResolutionClaimCommit = "abc123" };
        await store.UpsertFindingAsync(f);
        var (v, r) = await svc.ApplyScanEvidenceAsync(repoId, "abc123", DateTimeOffset.UtcNow,
            new HashSet<string> { ResolutionVerificationService.Key("CVE-2026-9", "pkg:npm/a@1") }, default);
        Assert.Equal((0, 0), (v, r));
        Assert.Equal(VerificationStates.Pending, (await store.GetFindingByIdAsync(f.Id))!.VerificationState);
    }

    [Fact]
    public void Acknowledge_IsSetOnce()
    {
        var t = DateTimeOffset.UtcNow;
        var first = MttrCalculator.Acknowledge(Finding(t, null, null), "a@x", t.AddHours(1));
        var second = MttrCalculator.Acknowledge(first, "b@x", t.AddHours(5));
        Assert.Equal(t.AddHours(1), second.AcknowledgedAt);
        Assert.Equal("a@x", second.AcknowledgedBy);
    }

    // ---------------- User-added CVE sources ----------------

    [Fact]
    public void ConfigurableFeed_Nvd2Preset_ParsesCvssSeverityAndPublished()
    {
        const string nvd = """
            {"vulnerabilities":[{"cve":{"id":"CVE-2026-1111","published":"2026-11-02T14:15:09.000",
              "descriptions":[{"lang":"en","value":"Heap overflow in libfoo."}],
              "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
              "cisaExploitAdd":"2026-11-10","references":[{"url":"https://example.org/adv"}]}},
             {"cve":{"id":"not-a-cve"}}]}
            """;
        using var doc = JsonDocument.Parse(nvd);
        var entries = ConfigurableJsonThreatIntelFeed.Parse(doc.RootElement, FeedFieldMapping.ForPreset("Nvd2"), "nvd", DateTimeOffset.UtcNow);
        var e = Assert.Single(entries);
        Assert.Equal("CVE-2026-1111", e.CveId);
        Assert.Equal(SeverityLevels.Critical, e.Severity);
        Assert.Equal(9.8, e.CvssV3Score);
        Assert.True(e.IsKev);
        Assert.Equal(new DateTimeOffset(2026, 11, 2, 14, 15, 9, TimeSpan.Zero), e.PublishedAt);
        Assert.Equal("https://example.org/adv", Assert.Single(e.References));
    }

    [Fact]
    public void ConfigurableFeed_CustomPaths_AndKevPreset()
    {
        const string custom = """{"data":{"rows":[{"cveId":"cve-2026-2222","score":"5.5","when":"2026-10-01","exploited":"yes","link":"javascript:alert(1)"}]}}""";
        using var doc = JsonDocument.Parse(custom);
        var mapping = FeedFieldMapping.FromConfigJson("""{"itemsPath":"data.rows","cveIdPath":"cveId","cvssPath":"score","publishedPath":"when","activelyExploitedPath":"exploited","urlPath":"link"}""");
        var e = Assert.Single(ConfigurableJsonThreatIntelFeed.Parse(doc.RootElement, mapping, "custom", DateTimeOffset.UtcNow));
        Assert.Equal("CVE-2026-2222", e.CveId);
        Assert.Equal(SeverityLevels.Medium, e.Severity); // derived from CVSS 5.5
        Assert.True(e.PwnWatchActive);
        Assert.Empty(e.References); // non-https link dropped

        using var kev = JsonDocument.Parse("""{"vulnerabilities":[{"cveID":"CVE-2021-44228","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10"}]}""");
        var k = Assert.Single(ConfigurableJsonThreatIntelFeed.Parse(kev.RootElement, FeedFieldMapping.ForPreset("Kev"), "kev2", DateTimeOffset.UtcNow));
        Assert.True(k.IsKev);
        Assert.Equal(new DateOnly(2021, 12, 10), k.KevDateAdded);
    }

    // ---------------- API + RBAC ----------------

    private static readonly MethodInfo CreateServer =
        typeof(ApiIntegrationAndRbacTests).GetMethod("CreateTestServerAsync", BindingFlags.NonPublic | BindingFlags.Static)!;

    private static async Task<string> Session(WebApplication app, string oid, string group)
    {
        var (token, _) = await app.Services.GetRequiredService<AuthSessionService>().CreateUserSessionAsync(oid, $"{oid}@x", oid, [group]);
        return token;
    }

    private static HttpRequestMessage Req(HttpMethod m, string url, string token, HttpContent? body = null)
    {
        var r = new HttpRequestMessage(m, url) { Content = body };
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    [Fact]
    public async Task Schedules_AdminCanEdit_AnalystCanOnlyViewAndRun_InvalidCronRejected()
    {
        var (app, client, store) = await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;
        await using var _ = app;
        await store.EnsureScheduledJobAsync(new ScheduledJobRecord("repo-poll", "Poll", ScheduledJobTypes.RepoPoll, null, "*/15 * * * *", "UTC",
            true, null, null, null, null, null, false, "system", DateTimeOffset.UtcNow));
        var admin = await Session(app, "adm", "00000000-0000-0000-0000-000000000001");
        var analyst = await Session(app, "ana", "00000000-0000-0000-0000-000000000002");
        var lead = await Session(app, "lead", "00000000-0000-0000-0000-000000000010");

        HttpContent Body(string cron) => JsonContent.Create(new UpdateScheduleRequest(cron, "Australia/Sydney", true), AppJsonSerializerContext.Default.UpdateScheduleRequest);

        using (var r = Req(HttpMethod.Put, "/api/admin/schedules/repo-poll", analyst, Body("0 * * * *")))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Get, "/api/admin/schedules", lead))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Put, "/api/admin/schedules/repo-poll", admin, Body("* * * * *"))) // below 5-min floor
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Put, "/api/admin/schedules/repo-poll", admin, Body("30 6 * * 1-5")))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);

        var job = (await store.GetScheduledJobAsync("repo-poll"))!;
        Assert.Equal("30 6 * * 1-5", job.CronExpression);
        Assert.Equal("Australia/Sydney", job.TimeZone);
        Assert.NotNull(job.NextRunAt);

        using (var r = Req(HttpMethod.Post, "/api/admin/schedules/repo-poll/run", analyst))
            Assert.Equal(HttpStatusCode.Accepted, (await client.SendAsync(r)).StatusCode);
        Assert.True((await store.GetScheduledJobAsync("repo-poll"))!.RunRequested);
    }

    [Fact]
    public async Task CveSources_AdminAddsSource_WithSchedule_AndCannotDeleteBuiltIns()
    {
        var (app, client, store) = await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;
        await using var _ = app;
        var admin = await Session(app, "adm2", "00000000-0000-0000-0000-000000000001");

        var body = new UpsertCveSourceRequest("acsc", "ACSC advisories", "https://feeds.example.gov.au/acsc.json", "k", true,
            "0 */4 * * *", "Australia/Sydney", """{"preset":"Generic","itemsPath":"advisories","cveIdPath":"cve"}""");
        using (var r = Req(HttpMethod.Post, "/api/admin/cve-sources", admin, JsonContent.Create(body, AppJsonSerializerContext.Default.UpsertCveSourceRequest)))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);

        var feed = (await store.GetThreatIntelFeedByKeyAsync("acsc"))!;
        Assert.Equal("ConfigurableJson", feed.FeedType);
        Assert.NotEqual("k", feed.ApiKeyEncrypted); // encrypted at rest
        var job = (await store.GetScheduledJobAsync("feed:acsc"))!;
        Assert.Equal("0 */4 * * *", job.CronExpression);

        // http:// is refused; built-in sources can't be deleted.
        using (var r = Req(HttpMethod.Post, "/api/admin/cve-sources", admin,
                   JsonContent.Create(body with { EndpointUrl = "http://feeds.example.gov.au/x" }, AppJsonSerializerContext.Default.UpsertCveSourceRequest)))
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Delete, "/api/admin/cve-sources/cisa-kev", admin))
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Delete, "/api/admin/cve-sources/acsc", admin))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);
        Assert.Null(await store.GetScheduledJobAsync("feed:acsc"));
    }

    [Fact]
    public async Task Triage_SetsAcknowledgedAt_AndDashboardExplainsMttr()
    {
        var (app, client, store) = await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;
        await using var _ = app;
        var admin = await Session(app, "adm3", "00000000-0000-0000-0000-000000000001");
        var f = (await store.ListFindingsAsync()).First();
        await store.UpdateFindingAsync(f with { AcknowledgedAt = null, AcknowledgedBy = null, Status = FindingStatuses.New });

        using (var r = Req(HttpMethod.Patch, $"/api/findings/{f.Id}", admin, JsonContent.Create(
                   new UpdateFindingTriageRequest(FindingStatuses.InProgress, null, null, null, null, null),
                   AppJsonSerializerContext.Default.UpdateFindingTriageRequest)))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);
        var after = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.NotNull(after.AcknowledgedAt);
        Assert.Equal("adm3@x", after.AcknowledgedBy);

        using var dash = Req(HttpMethod.Get, "/api/dashboard", admin);
        var summary = await (await client.SendAsync(dash)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.DashboardSummaryResponse);
        Assert.NotNull(summary!.Mttr);
        Assert.Equal(MttrStartModes.EarliestOfDisclosedOrFound, summary.Mttr!.StartMode);
        Assert.Contains("marked the finding resolved", summary.Mttr.Description);
    }

    [Fact]
    public async Task ResolveThenVerify_ByAnotherPerson_CountsTowardsMttr_AndSelfVerificationIsBlocked()
    {
        var (app, client, store) = await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;
        await using var _ = app;
        var analystA = await Session(app, "ana-a", "00000000-0000-0000-0000-000000000002");
        var analystB = await Session(app, "ana-b", "00000000-0000-0000-0000-000000000002");
        var f = (await store.ListFindingsAsync()).First(x => !FindingStatuses.IsClosed(x.Status));

        using (var r = Req(HttpMethod.Patch, $"/api/findings/{f.Id}", analystA, JsonContent.Create(
                   new UpdateFindingTriageRequest(FindingStatuses.Resolved, null, null, null, null, null), AppJsonSerializerContext.Default.UpdateFindingTriageRequest)))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);
        var claimed = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal(VerificationStates.Pending, claimed.VerificationState);
        Assert.Equal("ana-a@x", claimed.ResolutionClaimedBy);
        Assert.Null(MttrCalculator.HoursToRemediate(claimed, MttrStartModes.Found)); // not counted yet

        HttpContent Verify(bool approve, string? note) => JsonContent.Create(new VerifyResolutionRequest(approve, note), AppJsonSerializerContext.Default.VerifyResolutionRequest);
        using (var r = Req(HttpMethod.Post, $"/api/findings/{f.Id}/verify", analystA, Verify(true, null)))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode); // can't verify own claim
        using (var r = Req(HttpMethod.Post, $"/api/findings/{f.Id}/verify", analystB, Verify(true, "Checked the deployed version.")))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);

        var verified = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal(VerificationStates.Verified, verified.VerificationState);
        Assert.Equal(VerificationMethods.AdminConfirmed, verified.VerificationMethod);
        Assert.NotNull(MttrCalculator.HoursToRemediate(verified, MttrStartModes.Found));
    }

    [Fact]
    public async Task RejectingAClaim_RequiresAReason_AndReopens_AndTeamsCannotVerify()
    {
        var (app, client, store) = await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;
        await using var _ = app;
        var admin = await Session(app, "adm9", "00000000-0000-0000-0000-000000000001");
        var lead = await Session(app, "lead9", "00000000-0000-0000-0000-000000000010");
        var f = (await store.ListFindingsAsync()).First(x => !FindingStatuses.IsClosed(x.Status));
        await store.UpdateFindingAsync(ResolutionVerification.Claim(f with { Status = FindingStatuses.Mitigated }, FindingStatuses.Mitigated, "dev@x", DateTimeOffset.UtcNow, null));

        HttpContent Verify(bool approve, string? note) => JsonContent.Create(new VerifyResolutionRequest(approve, note), AppJsonSerializerContext.Default.VerifyResolutionRequest);
        using (var r = Req(HttpMethod.Post, $"/api/findings/{f.Id}/verify", lead, Verify(true, null)))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Post, $"/api/findings/{f.Id}/verify", admin, Verify(false, null)))
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(r)).StatusCode);
        using (var r = Req(HttpMethod.Post, $"/api/findings/{f.Id}/verify", admin, Verify(false, "WAF rule not deployed to prod.")))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);

        var after = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal(VerificationStates.Rejected, after.VerificationState);
        Assert.False(FindingStatuses.IsClosed(after.Status));
        Assert.Equal("WAF rule not deployed to prod.", after.VerificationNote);
    }
}
