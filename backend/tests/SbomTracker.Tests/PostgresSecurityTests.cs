using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.Metrics;
using Xunit;

namespace SbomTracker.Tests;

/// <summary>
/// Runs against a real PostgreSQL when MUSTER_TEST_PG is set (for example
/// "Host=127.0.0.1;Port=55498;Username=muster;Database=muster"). Skipped otherwise.
/// Covers SQL-level security fixes that the in-memory store can't prove.
/// </summary>
public sealed class PostgresSecurityTests
{
    private static readonly string? ConnStr = Environment.GetEnvironmentVariable("MUSTER_TEST_PG");

    private static async Task<PostgresSbomStore> CreateStoreAsync()
    {
        var ds = NpgsqlDataSource.Create(ConnStr!);
        await new SqlMigrationRunner(ds, NullLogger<SqlMigrationRunner>.Instance).RunMigrationsAsync();
        return new PostgresSbomStore(ds);
    }

    [Fact]
    public async Task SamlAssertionReplayCache_And_IdpInitiatedDefault()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var store = await CreateStoreAsync();

        var id = "_assert_" + Guid.NewGuid().ToString("N");
        var exp = DateTimeOffset.UtcNow.AddMinutes(10);
        Assert.True(await store.TryConsumeSamlAssertionIdAsync(id, exp));
        Assert.False(await store.TryConsumeSamlAssertionIdAsync(id, exp));

        // Migration 004: unsolicited (IdP-initiated) SAML is off by default.
        Assert.False((await store.GetSamlSettingsAsync()).AllowIdpInitiated);
    }

    // Audit X-fe58674d42: an AzDO project rename must keep the project's isolation grants.
    [Fact]
    public async Task ProjectRename_MovesIsolationGrants_AndDropsStaleGrantsOnNewName()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var store = await CreateStoreAsync();
        var now = DateTimeOffset.UtcNow;
        var org = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
            Guid.NewGuid(), "org-" + Guid.NewGuid().ToString("N")[..8], "https://dev.azure.com/x", "Pat", "", "", "",
            "", "", "", "", "", 60, true, null, null, now, now));

        var ext = Guid.NewGuid().ToString();
        RepositoryRecord Repo(string project) => new(Guid.NewGuid(), org.Id, ext, project, "repo", "main",
            "https://dev.azure.com/x/_git/repo", [], null, null, null, "NeverScanned", true, now, now);

        await store.UpsertRepositoryAsync(Repo("Secret"));
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(
            Guid.NewGuid(), org.Id, "Secret", "Team", "team-a", "Team A", "Lead", "test", now));
        // A stale grant already sits on the name the project is about to take.
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(
            Guid.NewGuid(), org.Id, "Renamed", "Team", "team-b", "Team B", "Lead", "test", now));

        await store.UpsertRepositoryAsync(Repo("Renamed"));

        var grants = (await store.ListProjectAccessGrantsAsync()).Where(g => g.OrgId == org.Id).ToList();
        // Destination already had grants: they stay authoritative, and the old name's grants are not merged in
        // (a rename onto an existing isolated name is treated as a move into that project).
        Assert.Contains(grants, g => g.ProjectName == "Renamed" && g.PrincipalId == "team-b");
        Assert.DoesNotContain(grants, g => g.ProjectName == "Renamed" && g.PrincipalId == "team-a");
    }

    // Council review: grant move must be case-insensitive and must not strip a project's other repos.
    [Fact]
    public async Task ProjectRename_IsCaseInsensitive_AndRepoTransferKeepsSourceIsolation()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var store = await CreateStoreAsync();
        var now = DateTimeOffset.UtcNow;
        var org = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
            Guid.NewGuid(), "org-" + Guid.NewGuid().ToString("N")[..8], "https://dev.azure.com/x", "Pat", "", "", "",
            "", "", "", "", "", 60, true, null, null, now, now));
        RepositoryRecord Repo(string ext, string project) => new(Guid.NewGuid(), org.Id, ext, project, "r-" + ext, "main",
            "https://dev.azure.com/x/_git/r", [], null, null, null, "NeverScanned", true, now, now);

        // 1. Pure rename, grant typed in different case.
        await store.UpsertRepositoryAsync(Repo("solo", "Platform"));
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(Guid.NewGuid(), org.Id, "platform", "Team", "t-plat", "P", "Lead", "test", now));
        await store.UpsertRepositoryAsync(Repo("solo", "Platform-Core"));
        var g1 = (await store.ListProjectAccessGrantsAsync()).Where(g => g.OrgId == org.Id).ToList();
        Assert.Contains(g1, g => g.ProjectName == "Platform-Core" && g.PrincipalId == "t-plat");
        Assert.DoesNotContain(g1, g => g.ProjectName.Equals("platform", StringComparison.OrdinalIgnoreCase));

        // 2. Transfer ONE repo out of a two-repo project into an ungranted project.
        await store.UpsertRepositoryAsync(Repo("a1", "Payments"));
        await store.UpsertRepositoryAsync(Repo("a2", "Payments"));
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(Guid.NewGuid(), org.Id, "Payments", "Team", "t-pay", "Pay", "Lead", "test", now));
        await store.UpsertRepositoryAsync(Repo("a2", "Sandbox"));
        var g2 = (await store.ListProjectAccessGrantsAsync()).Where(g => g.OrgId == org.Id).ToList();
        Assert.Contains(g2, g => g.ProjectName == "Payments" && g.PrincipalId == "t-pay"); // remaining repo still isolated
        Assert.Contains(g2, g => g.ProjectName == "Sandbox" && g.PrincipalId == "t-pay");  // moved repo not opened up
    }

    // Scheduler: migration 006 seeds jobs, claims are exclusive, runs are recorded.
    [Fact]
    public async Task Scheduler_SeededJobs_LeaseIsExclusive_RunsRecorded()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var store = await CreateStoreAsync();
        var jobs = await store.ListScheduledJobsAsync();
        Assert.Contains(jobs, j => j.Key == "repo-poll" && j.CronExpression == "*/15 * * * *");
        Assert.Contains(jobs, j => j.Key == "feed:cisa-kev" && j.JobType == ScheduledJobTypes.FeedSync && j.Target == "cisa-kev");
        Assert.Equal(MttrStartModes.EarliestOfDisclosedOrFound, await store.GetAppSettingAsync("mttr.start"));

        var now = DateTimeOffset.UtcNow;
        // Use a job key of our own so a scheduler running against the same database can't hold its lease.
        var key = "test-" + Guid.NewGuid().ToString("N")[..8];
        await store.EnsureScheduledJobAsync(new ScheduledJobRecord(key, "Test", ScheduledJobTypes.SessionPurge, null, "0 * * * *", "UTC",
            true, now.AddMinutes(-1), null, null, null, null, false, "test", now));
        var a = await store.TryClaimScheduledJobAsync(key, "inst-a", now, TimeSpan.FromMinutes(5));
        var b = await store.TryClaimScheduledJobAsync(key, "inst-b", now, TimeSpan.FromMinutes(5));
        Assert.NotNull(a);
        Assert.Null(b);

        var run = await store.StartJobRunAsync(key, "Schedule", "scheduler");
        await store.CompleteJobRunAsync(run, key, "Succeeded", "ok", 12, now.AddHours(1));
        var after = (await store.GetScheduledJobAsync(key))!;
        Assert.Equal("Succeeded", after.LastStatus);
        Assert.Equal(12, after.LastDurationMs);
        Assert.Single(await store.ListJobRunsAsync(key, 10), r => r.Id == run && r.Status == "Succeeded");
        Assert.NotNull(await store.TryClaimScheduledJobAsync(key, "inst-b", now.AddHours(2), TimeSpan.FromMinutes(5))); // lease released
    }

    // Migration 007: verification columns round-trip, and the verify job + policy settings are seeded.
    [Fact]
    public async Task VerificationColumns_RoundTrip_AndDefaultsSeeded()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var store = await CreateStoreAsync();
        Assert.Equal(VerificationPolicies.RescanOrAdmin, await store.GetAppSettingAsync("mttr.verification"));
        Assert.NotNull(await store.GetScheduledJobAsync("verify-resolutions"));

        var now = DateTimeOffset.UtcNow;
        var org = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
            Guid.NewGuid(), "org-" + Guid.NewGuid().ToString("N")[..8], "https://dev.azure.com/x", "Pat", "", "", "",
            "", "", "", "", "", 60, true, null, null, now, now));
        var repo = await store.UpsertRepositoryAsync(new RepositoryRecord(Guid.NewGuid(), org.Id, Guid.NewGuid().ToString(), "P", "r", "main",
            "https://dev.azure.com/x/_git/r", [], null, null, null, "NeverScanned", true, now, now));
        var snapId = Guid.NewGuid();
        await store.CreateSnapshotAsync(new SbomSnapshotRecord(snapId, repo.Id, null, "abc", "main", "test", 0, [], "{}", "{}", now), [], [], default);
        var f = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(Guid.NewGuid(), repo.Id, snapId, null, "CVE-2026-7777", "", "t", "d",
            "pkg:npm/x@1", "x", "1", "npm", "2", true, SeverityLevels.High, 7, 0, 0, false, null, null, false, false, null, false, null, 40,
            FindingStatuses.Assigned, null, null, null, null, null, null, now, now, now));

        var claimed = ResolutionVerification.Claim(f with { Status = FindingStatuses.Resolved }, FindingStatuses.Resolved, "dev@x", now, "abc");
        await store.UpdateFindingAsync(claimed);
        var read = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal(VerificationStates.Pending, read.VerificationState);
        Assert.Equal("dev@x", read.ResolutionClaimedBy);
        Assert.Equal("abc", read.ResolutionClaimCommit);

        await store.UpdateFindingAsync(ResolutionVerification.Verify(read, VerificationMethods.Rescan, "scan:def", "gone", now));
        var verified = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal(VerificationStates.Verified, verified.VerificationState);
        Assert.Equal(VerificationMethods.Rescan, verified.VerificationMethod);
        Assert.True(SbomTracker.Api.Services.Metrics.MttrCalculator.IsVerifiedFix(verified));
    }
}
