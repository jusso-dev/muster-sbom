using System.Collections.Concurrent;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;

namespace SbomTracker.Tests;

public sealed class InMemorySbomStore : ISbomStore
{
    private readonly ConcurrentDictionary<Guid, UserRecord> _users = new();
    private readonly ConcurrentDictionary<string, UserSessionRecord> _sessions = new();
    private SamlSettingsRecord _saml = new(
        "https://sbom-tracker.local/saml/metadata",
        "https://sbom-tracker.local/api/auth/saml/acs",
        "https://sbom-tracker.local/api/auth/saml/sls",
        "", "", "", "", "", "",
        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
        "", "", "", true, DateTimeOffset.UtcNow);
    private readonly ConcurrentDictionary<string, (string? Relay, DateTimeOffset Exp)> _authnReqs = new();
    private readonly ConcurrentDictionary<Guid, EntraGroupRoleMappingRecord> _mappings = new();
    private readonly ConcurrentDictionary<Guid, TeamRecord> _teams = new();
    private readonly ConcurrentDictionary<Guid, AzureDevOpsOrgRecord> _orgs = new();
    private readonly ConcurrentDictionary<Guid, RepositoryRecord> _repos = new();
    private readonly ConcurrentDictionary<Guid, ScanJobRecord> _jobs = new();
    private readonly ConcurrentBag<ScanJobLogRecord> _jobLogs = [];
    private readonly ConcurrentDictionary<Guid, SbomSnapshotRecord> _snapshots = new();
    private readonly ConcurrentDictionary<Guid, List<SbomComponentRecord>> _components = new();
    private readonly ConcurrentDictionary<Guid, List<SbomDiffRecord>> _diffs = new();
    private readonly ConcurrentDictionary<string, ThreatIntelFeedRecord> _feeds = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, ThreatIntelEntryRecord> _intel = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<Guid, VulnerabilityFindingRecord> _findings = new();
    private readonly ConcurrentDictionary<Guid, SbomReportRecord> _reports = new();
    private readonly ConcurrentDictionary<Guid, List<Guid>> _reportFindings = new();
    private readonly ConcurrentBag<FindingCommentRecord> _comments = [];
    private readonly List<AuditLogRecord> _audits = [];
    private readonly List<AuditCheckpointRecord> _checkpoints = [];
    private long _auditSeq;
    private readonly ConcurrentDictionary<Guid, TicketingConnectorRecord> _connectors = new();
    private readonly ConcurrentDictionary<Guid, LinkedTicketRecord> _tickets = new();
    private readonly ConcurrentDictionary<Guid, AutoTicketRuleRecord> _autoRules = new();
    private readonly ConcurrentDictionary<Guid, NotificationChannelRecord> _channels = new();
    private readonly ConcurrentDictionary<Guid, ProjectAccessGrantRecord> _projectGrants = new();
    private AcsEmailSettingsRecord _acs = new("", "", "", "Muster Security", false, true, 24, false, 12, "", DateTimeOffset.UtcNow);
    private readonly ConcurrentDictionary<string, EmailTemplateRecord> _templates = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentBag<EmailDispatchLogRecord> _emailLogs = [];
    private long _seq;

    public InMemorySbomStore()
    {
        var now = DateTimeOffset.UtcNow;
        _feeds["cisa-kev"] = new ThreatIntelFeedRecord(Guid.NewGuid(), "cisa-kev", "CISA KEV", "CisaKev", "https://example.invalid/kev.json", "", 120, true, null, 0, null, "{}", now);
        _feeds["pwn-watch"] = new ThreatIntelFeedRecord(Guid.NewGuid(), "pwn-watch", "pwn.watch", "PwnWatch", "https://example.invalid/pwn.json", "", 60, true, null, 0, null, "{}", now);
    }

    public Task<UserRecord> UpsertUserAsync(string entraOid, string email, string displayName, CancellationToken ct = default)
    {
        var existing = _users.Values.FirstOrDefault(u => u.EntraOid == entraOid);
        var rec = existing is not null
            ? existing with { Email = email, DisplayName = displayName, LastLoginAt = DateTimeOffset.UtcNow }
            : new UserRecord(Guid.NewGuid(), entraOid, email, displayName, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        _users[rec.Id] = rec;
        return Task.FromResult(rec);
    }

    public Task<UserRecord?> GetUserByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_users.GetValueOrDefault(id));
    public Task<IReadOnlyList<UserRecord>> ListUsersAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<UserRecord>>(_users.Values.ToList());
    public Task<UserSessionRecord> CreateSessionAsync(UserSessionRecord session, CancellationToken ct = default) { var s = session with { LastSeenAt = session.LastSeenAt ?? DateTimeOffset.UtcNow }; _sessions[session.TokenHash] = s; return Task.FromResult(s); }
    public Task<(UserSessionRecord Session, UserRecord User)?> GetSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default)
    {
        if (_sessions.TryGetValue(tokenHash, out var s) && s.ExpiresAt > DateTimeOffset.UtcNow && _users.TryGetValue(s.UserId, out var u))
            return Task.FromResult<(UserSessionRecord, UserRecord)?>((s, u));
        return Task.FromResult<(UserSessionRecord, UserRecord)?>(null);
    }
    public Task DeleteSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default) { _sessions.TryRemove(tokenHash, out _); return Task.CompletedTask; }
    public Task PurgeExpiredSessionsAsync(CancellationToken ct = default) => Task.CompletedTask;
    public Task TouchSessionAsync(Guid sessionId, DateTimeOffset at, CancellationToken ct = default)
    {
        foreach (var (k, v) in _sessions) if (v.Id == sessionId) _sessions[k] = v with { LastSeenAt = at };
        return Task.CompletedTask;
    }
    /// <summary>Test hook: pretend a session has been idle.</summary>
    public void SetSessionLastSeen(Guid sessionId, DateTimeOffset at) => TouchSessionAsync(sessionId, at);
    public Task<IReadOnlyList<(UserSessionRecord Session, UserRecord User)>> ListActiveSessionsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<(UserSessionRecord, UserRecord)>>(_sessions.Values.Where(s => s.ExpiresAt > DateTimeOffset.UtcNow && _users.ContainsKey(s.UserId))
            .Select(s => (s, _users[s.UserId])).OrderByDescending(x => x.s.LastSeenAt).ToList());
    public Task<UserSessionRecord?> GetSessionByIdAsync(Guid sessionId, CancellationToken ct = default) =>
        Task.FromResult(_sessions.Values.FirstOrDefault(s => s.Id == sessionId));
    public Task DeleteSessionByIdAsync(Guid sessionId, CancellationToken ct = default)
    {
        foreach (var (k, v) in _sessions) if (v.Id == sessionId) _sessions.TryRemove(k, out _);
        return Task.CompletedTask;
    }
    public Task<int> DeleteSessionsForUserAsync(Guid userId, CancellationToken ct = default)
    {
        var n = 0;
        foreach (var (k, v) in _sessions) if (v.UserId == userId && _sessions.TryRemove(k, out _)) n++;
        return Task.FromResult(n);
    }
    public Task<int> TrimUserSessionsAsync(Guid userId, int keep, CancellationToken ct = default)
    {
        var n = 0;
        foreach (var (k, _) in _sessions.Where(x => x.Value.UserId == userId).OrderByDescending(x => x.Value.CreatedAt).Skip(Math.Max(0, keep)).ToList())
            if (_sessions.TryRemove(k, out _)) n++;
        return Task.FromResult(n);
    }

    public Task<SamlSettingsRecord> GetSamlSettingsAsync(CancellationToken ct = default) => Task.FromResult(_saml);
    public Task<SamlSettingsRecord> SaveSamlSettingsAsync(SamlSettingsRecord settings, CancellationToken ct = default) { _saml = settings; return Task.FromResult(settings); }
    public Task StoreSamlAuthnRequestAsync(string requestId, string? relayState, DateTimeOffset expiresAt, CancellationToken ct = default) { _authnReqs[requestId] = (relayState, expiresAt); return Task.CompletedTask; }
    private readonly ConcurrentDictionary<string, DateTimeOffset> _consumedAssertions = new();
    public Task<bool> TryConsumeSamlAssertionIdAsync(string assertionId, DateTimeOffset expiresAt, CancellationToken ct = default) =>
        Task.FromResult(_consumedAssertions.TryAdd(assertionId, expiresAt));
    public Task<(bool Found, string? RelayState)> ConsumeSamlAuthnRequestAsync(string requestId, CancellationToken ct = default)
    {
        if (_authnReqs.TryRemove(requestId, out var item) && item.Exp > DateTimeOffset.UtcNow)
            return Task.FromResult((true, item.Relay));
        return Task.FromResult((false, (string?)null));
    }

    public Task<IReadOnlyList<EntraGroupRoleMappingRecord>> ListGroupMappingsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<EntraGroupRoleMappingRecord>>(_mappings.Values.ToList());
    public Task<EntraGroupRoleMappingRecord> CreateGroupMappingAsync(string entraGroupId, string displayName, string role, Guid? teamId, CancellationToken ct = default)
    {
        var r = new EntraGroupRoleMappingRecord(Guid.NewGuid(), entraGroupId, displayName, role, teamId, DateTimeOffset.UtcNow);
        _mappings[r.Id] = r;
        return Task.FromResult(r);
    }
    public Task DeleteGroupMappingAsync(Guid id, CancellationToken ct = default) { _mappings.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<TeamRecord>> ListTeamsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TeamRecord>>(_teams.Values.ToList());
    public Task<TeamRecord?> GetTeamByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_teams.GetValueOrDefault(id));
    public Task<TeamRecord> UpsertTeamAsync(TeamRecord team, CancellationToken ct = default) { _teams[team.Id] = team; return Task.FromResult(team); }
    public Task DeleteTeamAsync(Guid id, CancellationToken ct = default) { _teams.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<AzureDevOpsOrgRecord>> ListAzureDevOpsOrgsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<AzureDevOpsOrgRecord>>(_orgs.Values.ToList());
    public Task<AzureDevOpsOrgRecord?> GetAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_orgs.GetValueOrDefault(id));
    public Task<AzureDevOpsOrgRecord> UpsertAzureDevOpsOrgAsync(AzureDevOpsOrgRecord org, CancellationToken ct = default) { _orgs[org.Id] = org; return Task.FromResult(org); }
    public Task UpdateOrgPollStatusAsync(Guid orgId, DateTimeOffset polledAt, string? lastError, CancellationToken ct = default)
    {
        if (_orgs.TryGetValue(orgId, out var o)) _orgs[orgId] = o with { LastPolledAt = polledAt, LastError = lastError };
        return Task.CompletedTask;
    }
    public Task DeleteAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default) { _orgs.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<RepositoryRecord>> ListRepositoriesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<RepositoryRecord>>(_repos.Values.ToList());
    public Task<RepositoryRecord?> GetRepositoryByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_repos.GetValueOrDefault(id));
    public Task<RepositoryRecord> UpsertRepositoryAsync(RepositoryRecord repo, CancellationToken ct = default) { _repos[repo.Id] = repo; return Task.FromResult(repo); }
    public Task UpdateRepositoryScanStateAsync(Guid repoId, string? commitSha, DateTimeOffset scannedAt, string status, CancellationToken ct = default)
    {
        if (_repos.TryGetValue(repoId, out var r)) _repos[repoId] = r with { LastScannedCommitSha = commitSha ?? r.LastScannedCommitSha, LastScannedAt = scannedAt, LastScanStatus = status };
        return Task.CompletedTask;
    }
    public Task UpdateRepositorySettingsAsync(Guid repoId, Guid? defaultTeamId, bool? isEnabled, CancellationToken ct = default)
    {
        if (_repos.TryGetValue(repoId, out var r)) _repos[repoId] = r with { DefaultTeamId = defaultTeamId ?? r.DefaultTeamId, IsEnabled = isEnabled ?? r.IsEnabled };
        return Task.CompletedTask;
    }

    public Task<ScanJobRecord> CreateScanJobAsync(ScanJobRecord job, CancellationToken ct = default) { _jobs[job.Id] = job; return Task.FromResult(job); }
    public Task<ScanJobRecord?> GetScanJobAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_jobs.GetValueOrDefault(id));
    public Task<IReadOnlyList<ScanJobRecord>> ListScanJobsAsync(Guid? repositoryId = null, int limit = 50, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ScanJobRecord>>(_jobs.Values.Where(j => !repositoryId.HasValue || j.RepositoryId == repositoryId).OrderByDescending(j => j.CreatedAt).Take(limit).ToList());
    public Task UpdateScanJobAsync(ScanJobRecord job, CancellationToken ct = default) { _jobs[job.Id] = job; return Task.CompletedTask; }
    public Task AppendScanJobLogAsync(Guid jobId, string level, string message, CancellationToken ct = default) { _jobLogs.Add(new ScanJobLogRecord(Interlocked.Increment(ref _seq), jobId, level, message, DateTimeOffset.UtcNow)); return Task.CompletedTask; }
    public Task<IReadOnlyList<ScanJobLogRecord>> ListScanJobLogsAsync(Guid jobId, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ScanJobLogRecord>>(_jobLogs.Where(l => l.ScanJobId == jobId).OrderBy(l => l.Id).ToList());

    public Task<SbomSnapshotRecord> CreateSnapshotAsync(SbomSnapshotRecord snapshot, IReadOnlyList<SbomComponentRecord> components, IReadOnlyList<SbomDiffRecord> diffs, CancellationToken ct = default)
    {
        _snapshots[snapshot.Id] = snapshot;
        _components[snapshot.Id] = components.ToList();
        _diffs[snapshot.Id] = diffs.ToList();
        return Task.FromResult(snapshot);
    }
    public Task<SbomSnapshotRecord?> GetSnapshotByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_snapshots.GetValueOrDefault(id));
    public Task<SbomSnapshotRecord?> GetLatestSnapshotForRepoAsync(Guid repoId, CancellationToken ct = default) =>
        Task.FromResult(_snapshots.Values.Where(s => s.RepositoryId == repoId).OrderByDescending(s => s.CreatedAt).FirstOrDefault());
    public Task<IReadOnlyList<SbomSnapshotRecord>> ListSnapshotsForRepoAsync(Guid repoId, int limit = 20, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SbomSnapshotRecord>>(_snapshots.Values.Where(s => s.RepositoryId == repoId).OrderByDescending(s => s.CreatedAt).Take(limit).ToList());
    public Task<IReadOnlyList<SbomComponentRecord>> ListComponentsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SbomComponentRecord>>(_components.GetValueOrDefault(snapshotId) ?? []);
    public Task<IReadOnlyList<SbomDiffRecord>> ListDiffsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SbomDiffRecord>>(_diffs.GetValueOrDefault(snapshotId) ?? []);

    public Task<IReadOnlyList<ThreatIntelFeedRecord>> ListThreatIntelFeedsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ThreatIntelFeedRecord>>(_feeds.Values.ToList());
    public Task<ThreatIntelFeedRecord?> GetThreatIntelFeedByKeyAsync(string providerKey, CancellationToken ct = default) => Task.FromResult(_feeds.GetValueOrDefault(providerKey));
    public Task<ThreatIntelFeedRecord> UpsertThreatIntelFeedAsync(ThreatIntelFeedRecord feed, CancellationToken ct = default) { _feeds[feed.ProviderKey] = feed; return Task.FromResult(feed); }
    public Task UpdateFeedSyncStatusAsync(Guid feedId, DateTimeOffset syncedAt, int recordCount, string? error, CancellationToken ct = default)
    {
        var f = _feeds.Values.FirstOrDefault(x => x.Id == feedId);
        if (f is not null) _feeds[f.ProviderKey] = f with { LastSyncedAt = syncedAt, LastRecordCount = recordCount, LastError = error };
        return Task.CompletedTask;
    }
    public Task UpsertThreatIntelEntriesAsync(IReadOnlyList<ThreatIntelEntryRecord> entries, CancellationToken ct = default)
    {
        foreach (var e in entries) _intel[$"{e.CveId}::{e.Source}"] = e;
        return Task.CompletedTask;
    }
    public Task<IReadOnlyList<ThreatIntelEntryRecord>> GetThreatIntelByCvesAsync(IReadOnlyList<string> cveIds, CancellationToken ct = default)
    {
        var set = new HashSet<string>(cveIds, StringComparer.OrdinalIgnoreCase);
        return Task.FromResult<IReadOnlyList<ThreatIntelEntryRecord>>(_intel.Values.Where(e => set.Contains(e.CveId)).ToList());
    }
    public Task<IReadOnlyList<ThreatIntelEntryRecord>> ListAllThreatIntelEntriesAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ThreatIntelEntryRecord>>(_intel.Values.ToList());

    public Task<IReadOnlyList<VulnerabilityFindingRecord>> ListFindingsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<VulnerabilityFindingRecord>>(_findings.Values.OrderByDescending(f => f.PriorityScore).ToList());
    public Task<VulnerabilityFindingRecord?> GetFindingByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_findings.GetValueOrDefault(id));
    public Task<VulnerabilityFindingRecord> UpsertFindingAsync(VulnerabilityFindingRecord finding, CancellationToken ct = default)
    {
        var existing = _findings.Values.FirstOrDefault(f => f.RepositoryId == finding.RepositoryId && f.CveId == finding.CveId && f.PackagePurl == finding.PackagePurl);
        var toStore = existing is not null ? finding with { Id = existing.Id } : finding;
        _findings[toStore.Id] = toStore;
        return Task.FromResult(toStore);
    }
    public Task UpdateFindingAsync(VulnerabilityFindingRecord finding, CancellationToken ct = default)
    {
        // Mirrors SQL: acknowledged_at/by are set once (COALESCE); disclosed_at keeps the earliest. A test can clear
        // acknowledgement by passing a record whose AcknowledgedAt is null AND whose status is New.
        if (_findings.TryGetValue(finding.Id, out var cur) && !(finding.AcknowledgedAt is null && finding.Status == FindingStatuses.New))
            finding = finding with
            {
                AcknowledgedAt = cur.AcknowledgedAt ?? finding.AcknowledgedAt,
                AcknowledgedBy = cur.AcknowledgedBy ?? finding.AcknowledgedBy,
                DisclosedAt = cur.DisclosedAt is { } d && (finding.DisclosedAt is null || d < finding.DisclosedAt) ? d : finding.DisclosedAt
            };
        // Mirrors the finding_vex trigger: a status change clears the VEX statement.
        if (cur is not null && cur.Status != finding.Status) _vex.TryRemove(finding.Id, out _);
        _findings[finding.Id] = finding;
        return Task.CompletedTask;
    }
    public Task UpdateFindingIntelAsync(VulnerabilityFindingRecord f, CancellationToken ct = default)
    {
        if (_findings.TryGetValue(f.Id, out var cur))
            _findings[f.Id] = cur with
            {
                Severity = f.Severity, CvssScore = f.CvssScore, EpssScore = f.EpssScore, EpssPercentile = f.EpssPercentile,
                IsKev = f.IsKev, KevDateAdded = f.KevDateAdded, KevDueDate = f.KevDueDate, KevRansomwareUse = f.KevRansomwareUse,
                PwnWatchActive = f.PwnWatchActive, PwnWatchUrl = f.PwnWatchUrl, CveNowActive = f.CveNowActive, CveNowUrl = f.CveNowUrl,
                PriorityScore = f.PriorityScore,
                SlaDueAt = f.SlaDueAt is null ? cur.SlaDueAt : (cur.SlaDueAt is null || f.SlaDueAt < cur.SlaDueAt ? f.SlaDueAt : cur.SlaDueAt),
                UpdatedAt = DateTimeOffset.UtcNow
            };
        return Task.CompletedTask;
    }
    public Task ReassignRepositoryFindingsTeamAsync(Guid repoId, Guid? fromTeamId, Guid? toTeamId, CancellationToken ct = default)
    {
        foreach (var f in _findings.Values.Where(x => x.RepositoryId == repoId && x.AssignedTeamId == fromTeamId).ToList())
            _findings[f.Id] = f with { AssignedTeamId = toTeamId };
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<SbomReportRecord>> ListReportsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<SbomReportRecord>>(_reports.Values.ToList());
    public Task<SbomReportRecord?> GetReportByIdAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_reports.GetValueOrDefault(id));
    public Task<SbomReportRecord> CreateReportAsync(SbomReportRecord report, IReadOnlyList<Guid> findingIds, CancellationToken ct = default)
    {
        _reports[report.Id] = report;
        _reportFindings[report.Id] = findingIds.ToList();
        return Task.FromResult(report);
    }
    public Task UpdateReportAsync(SbomReportRecord report, CancellationToken ct = default) { _reports[report.Id] = report; return Task.CompletedTask; }
    public Task<IReadOnlyList<Guid>> ListReportFindingIdsAsync(Guid reportId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Guid>>(_reportFindings.GetValueOrDefault(reportId) ?? []);

    public Task<FindingCommentRecord> AddCommentAsync(FindingCommentRecord comment, CancellationToken ct = default) { _comments.Add(comment); return Task.FromResult(comment); }
    public Task<IReadOnlyList<FindingCommentRecord>> ListCommentsAsync(Guid? findingId, Guid? reportId, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<FindingCommentRecord>>(_comments.Where(c => (findingId.HasValue && c.FindingId == findingId) || (reportId.HasValue && c.ReportId == reportId)).ToList());

    // Mirrors the Postgres trigger: serialised append, chained SHA-256, microsecond timestamps.
    public Task AddAuditLogAsync(Guid? actorId, string actorEmail, string action, string entityType, string entityId, string detailsJson, CancellationToken ct = default)
    {
        lock (_audits)
        {
            var now = DateTimeOffset.UtcNow;
            now = new DateTimeOffset(now.Ticks - now.Ticks % 10, TimeSpan.Zero);
            var prev = _audits.Count == 0 ? SbomTracker.Api.Services.Audit.AuditChain.Genesis : _audits[^1].EntryHash!;
            var e = new AuditLogRecord(++_auditSeq, actorId, actorEmail, action, entityType, entityId, string.IsNullOrWhiteSpace(detailsJson) ? "{}" : detailsJson, now);
            _audits.Add(e with { PrevHash = prev, EntryHash = SbomTracker.Api.Services.Audit.AuditChain.ComputeHash(e, prev) });
        }
        return Task.CompletedTask;
    }
    /// <summary>Test hook standing in for someone editing the database directly.</summary>
    public void TamperAuditEntry(long id, Func<AuditLogRecord, AuditLogRecord> change)
    {
        lock (_audits) { var i = _audits.FindIndex(a => a.Id == id); _audits[i] = change(_audits[i]); }
    }
    public void DeleteAuditEntry(long id) { lock (_audits) _audits.RemoveAll(a => a.Id == id); }
    private List<AuditLogRecord> AuditSnapshot() { lock (_audits) return _audits.ToList(); }

    public Task<IReadOnlyList<AuditLogRecord>> ListAuditLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<AuditLogRecord>>(AuditSnapshot().Where(a => entityType is null || (a.EntityType == entityType && a.EntityId == entityId)).OrderByDescending(a => a.Id).Take(limit).ToList());
    public Task<IReadOnlyList<AuditLogRecord>> SearchAuditLogsAsync(AuditLogQuery q, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<AuditLogRecord>>(AuditSnapshot().Where(a =>
            (string.IsNullOrWhiteSpace(q.Actor) || a.ActorEmail.Contains(q.Actor, StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(q.Action) || a.Action == q.Action) &&
            (string.IsNullOrWhiteSpace(q.EntityType) || a.EntityType == q.EntityType) &&
            (string.IsNullOrWhiteSpace(q.EntityId) || a.EntityId == q.EntityId) &&
            (!q.From.HasValue || a.CreatedAt >= q.From) && (!q.To.HasValue || a.CreatedAt < q.To) &&
            (!q.BeforeId.HasValue || a.Id < q.BeforeId)).OrderByDescending(a => a.Id).Take(q.Limit).ToList());
    public Task<IReadOnlyList<AuditLogRecord>> ReadAuditChainAsync(long afterId, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<AuditLogRecord>>(AuditSnapshot().Where(a => a.Id > afterId).OrderBy(a => a.Id).Take(limit).ToList());
    public Task<(long LastId, string Hash, long Count)?> GetAuditHeadAsync(CancellationToken ct = default)
    {
        var all = AuditSnapshot();
        return Task.FromResult<(long, string, long)?>(all.Count == 0 ? null : (all[^1].Id, all[^1].EntryHash!, all.Count));
    }
    public Task<AuditCheckpointRecord> AddAuditCheckpointAsync(AuditCheckpointRecord c, CancellationToken ct = default)
    {
        lock (_checkpoints) { var saved = c with { Id = _checkpoints.Count + 1 }; _checkpoints.Add(saved); return Task.FromResult(saved); }
    }
    public Task<IReadOnlyList<AuditCheckpointRecord>> ListAuditCheckpointsAsync(int limit, CancellationToken ct = default)
    {
        lock (_checkpoints) return Task.FromResult<IReadOnlyList<AuditCheckpointRecord>>(_checkpoints.OrderByDescending(c => c.Id).Take(limit).ToList());
    }

    // ---- SIEM, API tokens, VEX ----
    private readonly ConcurrentDictionary<Guid, SiemDestinationRecord> _siem = new();
    private readonly ConcurrentDictionary<Guid, ApiTokenRecord> _apiTokens = new();
    private readonly ConcurrentDictionary<Guid, FindingVexRecord> _vex = new();
    public Task<IReadOnlyList<SiemDestinationRecord>> ListSiemDestinationsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SiemDestinationRecord>>(_siem.Values.OrderBy(d => d.Name).ToList());
    public Task<SiemDestinationRecord?> GetSiemDestinationAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_siem.GetValueOrDefault(id));
    public Task<SiemDestinationRecord> UpsertSiemDestinationAsync(SiemDestinationRecord d, CancellationToken ct = default)
    {
        var id = d.Id == Guid.Empty ? Guid.NewGuid() : d.Id;
        var saved = _siem.TryGetValue(id, out var cur) ? d with { Id = id, CursorAuditId = cur.CursorAuditId, EventsDelivered = cur.EventsDelivered } : d with { Id = id };
        _siem[id] = saved;
        return Task.FromResult(saved);
    }
    public Task DeleteSiemDestinationAsync(Guid id, CancellationToken ct = default) { _siem.TryRemove(id, out _); return Task.CompletedTask; }
    public Task RecordSiemDeliveryAsync(Guid id, long cursorAuditId, int delivered, string? error, CancellationToken ct = default)
    {
        if (_siem.TryGetValue(id, out var d))
            _siem[id] = d with { CursorAuditId = Math.Max(d.CursorAuditId, cursorAuditId), EventsDelivered = d.EventsDelivered + delivered,
                LastDeliveryAt = delivered > 0 ? DateTimeOffset.UtcNow : d.LastDeliveryAt, LastError = error };
        return Task.CompletedTask;
    }
    public Task<ApiTokenRecord> CreateApiTokenAsync(ApiTokenRecord t, CancellationToken ct = default) { _apiTokens[t.Id] = t; return Task.FromResult(t); }
    public Task<IReadOnlyList<ApiTokenRecord>> ListApiTokensAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ApiTokenRecord>>(_apiTokens.Values.OrderByDescending(t => t.CreatedAt).ToList());
    public Task<(ApiTokenRecord Token, UserRecord User)?> GetApiTokenByHashAsync(string tokenHash, CancellationToken ct = default)
    {
        var t = _apiTokens.Values.FirstOrDefault(x => x.TokenHash == tokenHash && x.RevokedAt is null && x.ExpiresAt > DateTimeOffset.UtcNow);
        return Task.FromResult<(ApiTokenRecord, UserRecord)?>(t is not null && _users.TryGetValue(t.UserId, out var u) ? (t, u) : null);
    }
    public Task RevokeApiTokenAsync(Guid id, string revokedBy, CancellationToken ct = default)
    {
        if (_apiTokens.TryGetValue(id, out var t) && t.RevokedAt is null) _apiTokens[id] = t with { RevokedAt = DateTimeOffset.UtcNow, RevokedBy = revokedBy };
        return Task.CompletedTask;
    }
    public Task TouchApiTokenAsync(Guid id, DateTimeOffset at, CancellationToken ct = default)
    {
        if (_apiTokens.TryGetValue(id, out var t)) _apiTokens[id] = t with { LastUsedAt = at };
        return Task.CompletedTask;
    }
    public Task<FindingVexRecord?> GetFindingVexAsync(Guid findingId, CancellationToken ct = default) => Task.FromResult(_vex.GetValueOrDefault(findingId));
    public Task<IReadOnlyList<FindingVexRecord>> ListFindingVexAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<FindingVexRecord>>(_vex.Values.ToList());
    public Task UpsertFindingVexAsync(FindingVexRecord v, CancellationToken ct = default) { _vex[v.FindingId] = v with { UpdatedAt = DateTimeOffset.UtcNow }; return Task.CompletedTask; }

    public Task<IReadOnlyList<TicketingConnectorRecord>> ListTicketingConnectorsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TicketingConnectorRecord>>(_connectors.Values.ToList());
    public Task<TicketingConnectorRecord?> GetTicketingConnectorAsync(Guid id, CancellationToken ct = default) => Task.FromResult(_connectors.GetValueOrDefault(id));
    public Task<TicketingConnectorRecord> UpsertTicketingConnectorAsync(TicketingConnectorRecord connector, CancellationToken ct = default) { _connectors[connector.Id] = connector; return Task.FromResult(connector); }
    public Task DeleteTicketingConnectorAsync(Guid id, CancellationToken ct = default) { _connectors.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<LinkedTicketRecord>> ListLinkedTicketsAsync(Guid? findingId = null, Guid? reportId = null, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<LinkedTicketRecord>>(_tickets.Values.Where(t => (!findingId.HasValue || t.FindingId == findingId) && (!reportId.HasValue || t.ReportId == reportId)).ToList());
    public Task<LinkedTicketRecord?> FindLinkedTicketByExternalIdAsync(Guid connectorId, string externalId, CancellationToken ct = default) =>
        Task.FromResult(_tickets.Values.FirstOrDefault(t => t.ConnectorId == connectorId && (t.ExternalId == externalId || t.ExternalKey == externalId)));
    public Task<LinkedTicketRecord> CreateLinkedTicketAsync(LinkedTicketRecord ticket, CancellationToken ct = default) { _tickets[ticket.Id] = ticket; return Task.FromResult(ticket); }
    public Task UpdateLinkedTicketStatusAsync(Guid ticketId, string externalStatus, DateTimeOffset syncedAt, CancellationToken ct = default)
    {
        if (_tickets.TryGetValue(ticketId, out var t)) _tickets[ticketId] = t with { ExternalStatus = externalStatus, LastSyncedAt = syncedAt };
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AutoTicketRuleRecord>> ListAutoTicketRulesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<AutoTicketRuleRecord>>(_autoRules.Values.ToList());
    public Task<AutoTicketRuleRecord> CreateAutoTicketRuleAsync(AutoTicketRuleRecord rule, CancellationToken ct = default) { _autoRules[rule.Id] = rule; return Task.FromResult(rule); }
    public Task DeleteAutoTicketRuleAsync(Guid id, CancellationToken ct = default) { _autoRules.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<NotificationChannelRecord>> ListNotificationChannelsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<NotificationChannelRecord>>(_channels.Values.ToList());
    public Task<NotificationChannelRecord> UpsertNotificationChannelAsync(NotificationChannelRecord channel, CancellationToken ct = default) { _channels[channel.Id] = channel; return Task.FromResult(channel); }
    public Task DeleteNotificationChannelAsync(Guid id, CancellationToken ct = default) { _channels.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<IReadOnlyList<ProjectAccessGrantRecord>> ListProjectAccessGrantsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ProjectAccessGrantRecord>>(_projectGrants.Values.ToList());
    public Task<ProjectAccessGrantRecord> CreateProjectAccessGrantAsync(ProjectAccessGrantRecord grant, CancellationToken ct = default) { _projectGrants[grant.Id] = grant; return Task.FromResult(grant); }
    public Task DeleteProjectAccessGrantAsync(Guid id, CancellationToken ct = default) { _projectGrants.TryRemove(id, out _); return Task.CompletedTask; }

    public Task<AcsEmailSettingsRecord> GetAcsEmailSettingsAsync(CancellationToken ct = default) => Task.FromResult(_acs);
    public Task<AcsEmailSettingsRecord> SaveAcsEmailSettingsAsync(AcsEmailSettingsRecord settings, CancellationToken ct = default) { _acs = settings; return Task.FromResult(settings); }
    public Task<IReadOnlyList<EmailTemplateRecord>> ListEmailTemplatesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<EmailTemplateRecord>>(_templates.Values.ToList());
    public Task<EmailTemplateRecord?> GetEmailTemplateBySlugAsync(string slug, CancellationToken ct = default) => Task.FromResult(_templates.GetValueOrDefault(slug));
    public Task<EmailTemplateRecord> UpsertEmailTemplateAsync(EmailTemplateRecord template, CancellationToken ct = default) { _templates[template.Slug] = template; return Task.FromResult(template); }
    public Task DeleteEmailTemplateAsync(Guid id, CancellationToken ct = default)
    {
        var hit = _templates.Values.FirstOrDefault(t => t.Id == id);
        if (hit is not null) _templates.TryRemove(hit.Slug, out _);
        return Task.CompletedTask;
    }
    public Task<EmailDispatchLogRecord> AddEmailDispatchLogAsync(EmailDispatchLogRecord log, CancellationToken ct = default)
    {
        var created = log with { Id = Interlocked.Increment(ref _seq), SentAt = DateTimeOffset.UtcNow };
        _emailLogs.Add(created);
        return Task.FromResult(created);
    }
    public Task<IReadOnlyList<EmailDispatchLogRecord>> ListEmailDispatchLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<EmailDispatchLogRecord>>(_emailLogs.Where(l => entityType is null || (l.EntityType == entityType && l.EntityId == entityId)).OrderByDescending(l => l.SentAt).Take(limit).ToList());

    // ---- Scheduler (mirrors PostgresSbomStore.Scheduler.cs semantics) ----
    private readonly ConcurrentDictionary<string, ScheduledJobRecord> _schedJobs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (string By, DateTimeOffset Until)> _leases = new(StringComparer.Ordinal);
    private readonly List<JobRunRecord> _runs = [];
    private readonly ConcurrentDictionary<string, string> _settings = new(StringComparer.Ordinal) { ["mttr.start"] = "EarliestOfDisclosedOrFound" };
    private long _runSeq;

    public Task DeleteThreatIntelFeedAsync(string providerKey, CancellationToken ct = default)
    {
        _feeds.TryRemove(providerKey, out _);
        _schedJobs.TryRemove($"feed:{providerKey}", out _);
        return Task.CompletedTask;
    }
    public Task<IReadOnlyList<ScheduledJobRecord>> ListScheduledJobsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ScheduledJobRecord>>(_schedJobs.Values.OrderBy(j => j.JobType).ThenBy(j => j.DisplayName).ToList());
    public Task<ScheduledJobRecord?> GetScheduledJobAsync(string key, CancellationToken ct = default) => Task.FromResult(_schedJobs.GetValueOrDefault(key));
    public Task EnsureScheduledJobAsync(ScheduledJobRecord job, CancellationToken ct = default)
    {
        _schedJobs.AddOrUpdate(job.Key, job, (_, cur) => cur with { DisplayName = job.DisplayName, JobType = job.JobType, Target = job.Target });
        return Task.CompletedTask;
    }
    public Task UpdateScheduledJobScheduleAsync(string key, string cron, string timeZone, bool isEnabled, DateTimeOffset? nextRunAt, string updatedBy, CancellationToken ct = default)
    {
        if (_schedJobs.TryGetValue(key, out var j))
            _schedJobs[key] = j with { CronExpression = cron, TimeZone = timeZone, IsEnabled = isEnabled, NextRunAt = nextRunAt, UpdatedBy = updatedBy, UpdatedAt = DateTimeOffset.UtcNow };
        return Task.CompletedTask;
    }
    public Task DeleteScheduledJobAsync(string key, CancellationToken ct = default) { _schedJobs.TryRemove(key, out _); return Task.CompletedTask; }
    public Task RequestScheduledJobRunAsync(string key, string requestedBy, CancellationToken ct = default)
    {
        if (_schedJobs.TryGetValue(key, out var j)) _schedJobs[key] = j with { RunRequested = true, UpdatedBy = requestedBy };
        return Task.CompletedTask;
    }
    public Task<ScheduledJobRecord?> TryClaimScheduledJobAsync(string key, string instanceId, DateTimeOffset now, TimeSpan lease, CancellationToken ct = default)
    {
        lock (_leases)
        {
            if (!_schedJobs.TryGetValue(key, out var j)) return Task.FromResult<ScheduledJobRecord?>(null);
            var due = j.RunRequested || (j.IsEnabled && j.NextRunAt.HasValue && j.NextRunAt.Value <= now);
            var free = !_leases.TryGetValue(key, out var l) || l.Until < now;
            if (!due || !free) return Task.FromResult<ScheduledJobRecord?>(null);
            _leases[key] = (instanceId, now + lease);
            return Task.FromResult<ScheduledJobRecord?>(j);
        }
    }
    public Task<long> StartJobRunAsync(string key, string trigger, string triggeredBy, CancellationToken ct = default)
    {
        if (_schedJobs.TryGetValue(key, out var j)) _schedJobs[key] = j with { RunRequested = false };
        var id = Interlocked.Increment(ref _runSeq);
        lock (_runs) _runs.Add(new JobRunRecord(id, key, trigger, triggeredBy, DateTimeOffset.UtcNow, null, "Running", null));
        return Task.FromResult(id);
    }
    public Task CompleteJobRunAsync(long runId, string key, string status, string? message, int durationMs, DateTimeOffset? nextRunAt, CancellationToken ct = default)
    {
        lock (_runs)
        {
            var i = _runs.FindIndex(r => r.Id == runId);
            if (i >= 0) _runs[i] = _runs[i] with { FinishedAt = DateTimeOffset.UtcNow, Status = status, Message = message };
        }
        if (_schedJobs.TryGetValue(key, out var j))
            _schedJobs[key] = j with { LastRunAt = DateTimeOffset.UtcNow, LastStatus = status, LastMessage = message, LastDurationMs = durationMs, NextRunAt = nextRunAt };
        _leases.TryRemove(key, out _);
        return Task.CompletedTask;
    }
    public Task<IReadOnlyList<JobRunRecord>> ListJobRunsAsync(string? key, int limit, CancellationToken ct = default)
    {
        lock (_runs)
            return Task.FromResult<IReadOnlyList<JobRunRecord>>(_runs.Where(r => key is null || r.JobKey == key).OrderByDescending(r => r.Id).Take(limit).ToList());
    }
    public Task<string?> GetAppSettingAsync(string key, CancellationToken ct = default) => Task.FromResult(_settings.TryGetValue(key, out var v) ? v : null);
    public Task SetAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default) { _settings[key] = value; return Task.CompletedTask; }
    public Task<bool> TryAddAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default) => Task.FromResult(_settings.TryAdd(key, value));
}
