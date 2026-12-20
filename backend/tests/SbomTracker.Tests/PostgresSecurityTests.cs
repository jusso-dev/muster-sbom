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

/// <summary>Migration 008 against a real PostgreSQL (opt-in via MUSTER_TEST_PG).</summary>
public sealed class PostgresAuditChainTests
{
    private static readonly string? ConnStr = Environment.GetEnvironmentVariable("MUSTER_TEST_PG");

    [Fact]
    public async Task DatabaseHash_MatchesCSharp_AndAuditLogIsAppendOnly()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var ds = NpgsqlDataSource.Create(ConnStr!);
        await new SqlMigrationRunner(ds, NullLogger<SqlMigrationRunner>.Instance).RunMigrationsAsync();
        var store = new PostgresSbomStore(ds);

        // Tricky content: quotes, unicode, nested JSON, null actor and a real actor.
        await store.AddAuditLogAsync(null, "système@x", "Act\"ion", "Finding", "f-ü", "{\"note\":\"a \\\"quoted\\\" ✓\",\"n\":[1,2,{\"x\":null}]}");
        await store.AddAuditLogAsync(Guid.NewGuid(), "b@x", "Second", "Report", "r1", "{}");

        // The whole chain (including rows written by earlier tests and the migration) verifies in C#.
        var prev = SbomTracker.Api.Services.Audit.AuditChain.Genesis;
        long after = 0, n = 0;
        while (true)
        {
            var page = await store.ReadAuditChainAsync(after, 1000);
            if (page.Count == 0) break;
            foreach (var e in page)
            {
                Assert.Equal(prev, e.PrevHash);
                Assert.Equal(SbomTracker.Api.Services.Audit.AuditChain.ComputeHash(e, prev), e.EntryHash);
                prev = e.EntryHash!;
                n++;
            }
            after = page[^1].Id;
        }
        Assert.True(n >= 3);

        // Ids are consecutive: the trigger is the only thing that takes sequence values.
        await using (var gaps = ds.CreateCommand("SELECT COUNT(*) FROM (SELECT id - LAG(id) OVER (ORDER BY id) AS d FROM audit_logs) x WHERE d <> 1"))
            Assert.Equal(0L, (long)(await gaps.ExecuteScalarAsync())!);

        await using var conn = await ds.OpenConnectionAsync();
        foreach (var sql in new[] { "UPDATE audit_logs SET action = 'x' WHERE id = (SELECT MAX(id) FROM audit_logs)",
                                    "DELETE FROM audit_logs WHERE id = (SELECT MAX(id) FROM audit_logs)",
                                    "TRUNCATE audit_logs" })
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sql;
            var ex = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync());
            Assert.Contains("append-only", ex.MessageText);
        }

        // Supplied hashes are ignored: the trigger always computes them.
        await using (var forged = conn.CreateCommand())
        {
            forged.CommandText = "INSERT INTO audit_logs (actor_email, action, entity_type, entity_id, prev_hash, entry_hash) VALUES ('f@x','Forged','X','x','bad','bad') RETURNING prev_hash, entry_hash";
            await using var r = await forged.ExecuteReaderAsync();
            await r.ReadAsync();
            Assert.Equal(prev, r.GetString(0));
            Assert.NotEqual("bad", r.GetString(1));
        }

        // A checkpoint signs the head; checkpoints are append-only too.
        var cp = await store.AddAuditCheckpointAsync(new AuditCheckpointRecord(0, 1, "h", 1, "k", "s", DateTimeOffset.UtcNow));
        await using (var del = conn.CreateCommand())
        {
            del.CommandText = $"DELETE FROM audit_checkpoints WHERE id = {cp.Id}";
            await Assert.ThrowsAsync<PostgresException>(() => del.ExecuteNonQueryAsync());
        }
    }

    [Fact]
    public async Task SessionsTokensSiemAndVex_RoundTrip()
    {
        if (string.IsNullOrWhiteSpace(ConnStr)) return; // opt-in
        var ds = NpgsqlDataSource.Create(ConnStr!);
        await new SqlMigrationRunner(ds, NullLogger<SqlMigrationRunner>.Instance).RunMigrationsAsync();
        var store = new PostgresSbomStore(ds);
        var user = await store.UpsertUserAsync("oid-" + Guid.NewGuid().ToString("N"), "rt@x", "RT");

        for (var i = 0; i < 3; i++)
            await store.CreateSessionAsync(new UserSessionRecord(Guid.NewGuid(), user.Id, Guid.NewGuid().ToString("N"), ["ReadOnly"], [], [],
                null, null, DateTimeOffset.UtcNow.AddHours(1), DateTimeOffset.UtcNow, null, "10.0.0." + i, "agent", "SAML"));
        var mine = (await store.ListActiveSessionsAsync()).Where(s => s.User.Id == user.Id).ToList();
        Assert.Equal(3, mine.Count);
        Assert.All(mine, s => Assert.Equal("SAML", s.Session.AuthMethod));
        Assert.Equal(2, await store.TrimUserSessionsAsync(user.Id, 1));
        Assert.Equal(1, await store.DeleteSessionsForUserAsync(user.Id));

        var token = await store.CreateApiTokenAsync(new ApiTokenRecord(Guid.NewGuid(), "ci", "mst_abcdefgh", "hash-" + Guid.NewGuid(), user.Id,
            "ReadOnly", [Guid.NewGuid()], "a@x", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1), null, null, null));
        Assert.NotNull(await store.GetApiTokenByHashAsync(token.TokenHash));
        await store.RevokeApiTokenAsync(token.Id, "a@x");
        Assert.Null(await store.GetApiTokenByHashAsync(token.TokenHash));

        var d = await store.UpsertSiemDestinationAsync(new SiemDestinationRecord(Guid.Empty, "S", "Sentinel", "https://x.ingest.monitor.azure.com",
            "ManagedIdentity", "Public", null, null, "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, null, "", true, 5, 0,
            null, null, "a@x", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        await store.RecordSiemDeliveryAsync(d.Id, 9, 4, null);
        await store.RecordSiemDeliveryAsync(d.Id, 3, 0, "boom"); // never moves backwards
        var after = (await store.GetSiemDestinationAsync(d.Id))!;
        Assert.Equal(9, after.CursorAuditId);
        Assert.Equal(4, after.EventsDelivered);
        Assert.Equal("boom", after.LastError);
        await store.UpsertSiemDestinationAsync(after with { Name = "S2", CursorAuditId = 0 }); // edit can't rewind
        Assert.Equal(9, (await store.GetSiemDestinationAsync(d.Id))!.CursorAuditId);
        await store.DeleteSiemDestinationAsync(d.Id);

        Assert.True(await store.TryAddAppSettingAsync("test." + Guid.NewGuid(), "v", "t"));
        Assert.False(await store.TryAddAppSettingAsync("mttr.start", "x", "t"));
    }
}
