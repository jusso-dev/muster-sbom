using SbomTracker.Api.Services.Metrics;
using SbomTracker.Api.Security;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.AzureDevOps;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;

namespace SbomTracker.Api.Services.Workers;

public sealed record QueuedScanRequest(Guid JobId, bool ForceRescan);

public sealed class ScanJobQueue
{
    private readonly Channel<QueuedScanRequest> _channel = Channel.CreateUnbounded<QueuedScanRequest>(
        new UnboundedChannelOptions { SingleReader = false, SingleWriter = false });

    public ValueTask EnqueueAsync(QueuedScanRequest req, CancellationToken ct = default) =>
        _channel.Writer.WriteAsync(req, ct);

    public IAsyncEnumerable<QueuedScanRequest> ReadAllAsync(CancellationToken ct) =>
        _channel.Reader.ReadAllAsync(ct);
}

/// <summary>
/// Bounded-concurrency background worker executing repository shallow clone, SBOM generation,
/// diff computation, vulnerability scanning, threat-intel enrichment, auto-ticketing & KEV alerts,
/// with exponential backoff retries and per-job structured logs.
/// </summary>
public sealed class ScanWorkerService(
    ScanJobQueue queue,
    ISbomStore store,
    ResolutionVerificationService verification,
    AzureDevOpsClient azDoClient,
    ScannerOrchestrator scannerOrchestrator,
    ThreatIntelEnrichmentService threatIntelService,
    TicketingService ticketingService,
    INotificationDispatcher notifications,
    IOptions<ScannerOptions> scannerOptions,
    IOptions<WorkerOptions> workerOptions,
    ILogger<ScanWorkerService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!workerOptions.Value.EnableBackgroundWorkers) return;

        // The queue lives in memory: recover jobs left behind by a restart so a repository is never stuck
        // "Queued" (which would also block manual rescans) or "Running" with no worker.
        try
        {
            foreach (var orphan in await store.ListScanJobsAsync(null, 500, stoppingToken))
            {
                if (orphan.Status == "Queued")
                    await queue.EnqueueAsync(new QueuedScanRequest(orphan.Id, orphan.TriggerType == "ForceRescan"), stoppingToken);
                else if (orphan.Status == "Running")
                    await store.UpdateScanJobAsync(orphan with
                    {
                        Status = "Failed",
                        ErrorMessage = "Interrupted by a service restart.",
                        CompletedAt = DateTimeOffset.UtcNow
                    }, stoppingToken);
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Could not recover scan jobs left from a previous run.");
        }

        var maxConcurrency = Math.Max(1, scannerOptions.Value.MaxConcurrentScans);
        using var sem = new SemaphoreSlim(maxConcurrency, maxConcurrency);
        var activeTasks = new List<Task>();

        await foreach (var req in queue.ReadAllAsync(stoppingToken))
        {
            await sem.WaitAsync(stoppingToken);
            var task = Task.Run(async () =>
            {
                try
                {
                    await ProcessJobWithRetryAsync(req, stoppingToken);
                }
                finally
                {
                    sem.Release();
                }
            }, stoppingToken);

            lock (activeTasks)
            {
                activeTasks.RemoveAll(t => t.IsCompleted);
                activeTasks.Add(task);
            }
        }

        await Task.WhenAll(activeTasks);
    }

    public async Task ProcessJobWithRetryAsync(QueuedScanRequest req, CancellationToken ct)
    {
        var job = await store.GetScanJobAsync(req.JobId, ct);
        if (job is null) return;

        var repo = await store.GetRepositoryByIdAsync(job.RepositoryId, ct);
        if (repo is null)
        {
            await store.UpdateScanJobAsync(job with { Status = "Failed", ErrorMessage = "Repository not found", CompletedAt = DateTimeOffset.UtcNow }, ct);
            return;
        }

        var org = await store.GetAzureDevOpsOrgAsync(repo.OrgId, ct);
        if (org is null)
        {
            await store.UpdateScanJobAsync(job with { Status = "Failed", ErrorMessage = "Source connection not found", CompletedAt = DateTimeOffset.UtcNow }, ct);
            return;
        }

        // Honour disable decisions at dequeue time, so manual, forced and already-queued jobs never use a
        // disabled connection's credential (audit X-00e47b35e3 / X-b942db778f).
        if (!org.IsEnabled || !repo.IsEnabled)
        {
            await store.UpdateScanJobAsync(job with
            {
                Status = "Skipped",
                ErrorMessage = !org.IsEnabled ? "Source connection is disabled." : "Repository is disabled.",
                CompletedAt = DateTimeOffset.UtcNow
            }, ct);
            return;
        }

        var maxAttempts = Math.Max(1, job.MaxAttempts);
        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            job = job with { Status = "Running", AttemptCount = attempt, StartedAt = job.StartedAt ?? DateTimeOffset.UtcNow, ErrorMessage = null };
            await store.UpdateScanJobAsync(job, ct);
            await store.AppendScanJobLogAsync(job.Id, "Info", $"Starting scan attempt {attempt}/{maxAttempts} for {repo.ProjectName}/{repo.Name} ({repo.DefaultBranch})", ct);

            try
            {
                // Skip unchanged commit SHA unless forced
                if (!req.ForceRescan && !string.IsNullOrEmpty(job.CommitSha) &&
                    string.Equals(job.CommitSha, repo.LastScannedCommitSha, StringComparison.OrdinalIgnoreCase))
                {
                    await store.AppendScanJobLogAsync(job.Id, "Info", $"Commit {job.CommitSha} already scanned; skipping.", ct);
                    await store.UpdateScanJobAsync(job with { Status = "Skipped", CompletedAt = DateTimeOffset.UtcNow }, ct);
                    return;
                }

                using var workspace = new IsolatedScanWorkspace(scannerOptions.Value.ScratchRootPath);
                await store.AppendScanJobLogAsync(job.Id, "Info", $"Shallow-cloning {repo.RemoteUrl} (branch {repo.DefaultBranch}) into isolated workspace.", ct);

                var resolvedSha = await azDoClient.ShallowCloneAsync(org, repo, workspace.RootPath, ct);
                if (!req.ForceRescan && string.Equals(resolvedSha, repo.LastScannedCommitSha, StringComparison.OrdinalIgnoreCase))
                {
                    await store.AppendScanJobLogAsync(job.Id, "Info", $"Cloned HEAD {resolvedSha} matches last scanned SHA; skipping.", ct);
                    await store.UpdateScanJobAsync(job with { Status = "Skipped", CommitSha = resolvedSha, CompletedAt = DateTimeOffset.UtcNow }, ct);
                    return;
                }

                var symlinks = workspace.RemoveAllSymlinks();
                if (symlinks > 0)
                    await store.AppendScanJobLogAsync(job.Id, "Warning", $"Removed {symlinks} symbolic link(s) from the clone before scanning.", ct);

                var scanCtx = new SbomScanContext(workspace.RootPath, repo.Name, repo.ProjectName, repo.DefaultBranch, resolvedSha);
                var sbomResult = await scannerOrchestrator.GenerateSbomAsync(scanCtx, ct);
                await store.AppendScanJobLogAsync(job.Id, "Info", $"Generated SBOM via {sbomResult.ScannerName}: {sbomResult.Components.Count} components discovered.", ct);

                var previousSnapshot = await store.GetLatestSnapshotForRepoAsync(repo.Id, ct);
                var prevComponents = previousSnapshot is not null
                    ? await store.ListComponentsForSnapshotAsync(previousSnapshot.Id, ct)
                    : [];

                var newSnapId = Guid.NewGuid();
                var ecosystems = sbomResult.Components.Select(c => c.Ecosystem).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(e => e).ToList();
                var compRecords = sbomResult.Components.Select(c => new SbomComponentRecord(
                    Guid.NewGuid(), newSnapId, c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, c.Sha256)).ToList();

                var diffs = SbomDiffEngine.ComputeDiff(newSnapId, previousSnapshot?.Id, prevComponents, compRecords);
                var snapshot = new SbomSnapshotRecord(
                    newSnapId, repo.Id, job.Id, resolvedSha, repo.DefaultBranch, sbomResult.ScannerName,
                    compRecords.Count, ecosystems, sbomResult.CycloneDxJson, sbomResult.SpdxJson, DateTimeOffset.UtcNow);

                await store.CreateSnapshotAsync(snapshot, compRecords, diffs, ct);
                await store.AppendScanJobLogAsync(job.Id, "Info", $"Persisted snapshot {newSnapId} with {diffs.Count} dependency diff(s).", ct);

                // Scan for vulnerabilities
                var detectedVulns = await scannerOrchestrator.ScanVulnerabilitiesAsync(
                    new VulnScanContext(workspace.RootPath, sbomResult.Components, sbomResult.CycloneDxJson), ct);

                var defaultTeam = repo.DefaultTeamId.HasValue ? await store.GetTeamByIdAsync(repo.DefaultTeamId.Value, ct) : null;
                var compByPurl = compRecords.GroupBy(c => c.Purl, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

                var kevAlerts = 0;
                var scanStartedAt = job.StartedAt ?? DateTimeOffset.UtcNow;
                var detectedKeys = detectedVulns.Select(v => ResolutionVerificationService.Key(v.CveId, v.PackagePurl)).ToHashSet();
                foreach (var v in detectedVulns)
                {
                    compByPurl.TryGetValue(v.PackagePurl, out var comp);
                    var enriched = await threatIntelService.EnrichAndBuildFindingAsync(repo, newSnapId, comp, v, defaultTeam, ct);
                    var persisted = await store.UpsertFindingAsync(enriched, ct);
                    await ticketingService.EvaluateAutoTicketRulesAsync(persisted, repo, ct);
                    if (persisted.IsKev) kevAlerts++;
                }

                if (kevAlerts > 0)
                {
                    await notifications.DispatchAsync(
                        NotificationEventType.KevAlert,
                        $"CISA KEV Alert: {kevAlerts} exploited vulnerability(ies) in {repo.ProjectName}/{repo.Name}",
                        $"Scan of commit {resolvedSha[..Math.Min(8, resolvedSha.Length)]} found {kevAlerts} CISA KEV finding(s) across {detectedVulns.Count} total findings.",
                        SeverityLevels.Critical,
                        ct: ct);
                }

                // Proof of remediation: verify claimed fixes that are now gone, reopen claims that are still detected.
                var (verifiedFixes, rejectedFixes) = await verification.ApplyScanEvidenceAsync(repo.Id, resolvedSha, scanStartedAt, detectedKeys, ct);
                if (verifiedFixes + rejectedFixes > 0)
                    await store.AppendScanJobLogAsync(job.Id, "Info", $"Fix verification: {verifiedFixes} claimed fix(es) verified, {rejectedFixes} reopened (still detected).", ct);

                await store.UpdateRepositoryScanStateAsync(repo.Id, resolvedSha, DateTimeOffset.UtcNow, "Succeeded", ct);
                await store.UpdateScanJobAsync(job with { Status = "Succeeded", CommitSha = resolvedSha, CompletedAt = DateTimeOffset.UtcNow }, ct);
                await store.AppendScanJobLogAsync(job.Id, "Info", $"Scan succeeded: {compRecords.Count} components, {detectedVulns.Count} vulnerabilities ({kevAlerts} KEV).", ct);

                // Trigger OSV & EPSS enrichment so newly discovered components/CVEs get real-time advisories & EPSS immediately
                try
                {
                    await threatIntelService.SyncFeedAsync("osv", ct);
                    await threatIntelService.SyncFeedAsync("epss", ct);
                }
                catch (Exception intelEx)
                {
                    logger.LogDebug(intelEx, "Post-scan OSV/EPSS enrichment skipped or partial.");
                }
                return;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Scan job {JobId} attempt {Attempt} failed.", job.Id, attempt);
                await store.AppendScanJobLogAsync(job.Id, "Error", $"Attempt {attempt} failed: {ex.Message}", ct);

                if (attempt < maxAttempts)
                {
                    var backoff = TimeSpan.FromSeconds(Math.Pow(2, attempt) * 5);
                    await store.AppendScanJobLogAsync(job.Id, "Info", $"Retrying in {backoff.TotalSeconds:0}s...", ct);
                    await Task.Delay(backoff, ct);
                }
                else
                {
                    await store.UpdateRepositoryScanStateAsync(repo.Id, null, DateTimeOffset.UtcNow, "Failed", ct);
                    await store.UpdateScanJobAsync(job with { Status = "Failed", ErrorMessage = ex.Message, CompletedAt = DateTimeOffset.UtcNow }, ct);
                }
            }
        }
    }
}

/// <summary>
/// The work behind every scheduled job: repo polling, threat-intel feed fetches, ticket sync, SLA checks and emails.
/// When each runs is decided by <see cref="JobSchedulerService"/> (Settings → Schedules), not by this class.
/// </summary>
public sealed class PeriodicSyncWorkerService(
    ISbomStore store,
    AzureDevOpsClient azDoClient,
    ScanJobQueue scanQueue,
    ThreatIntelEnrichmentService threatIntelService,
    TicketingService ticketingService,
    INotificationDispatcher notifications,
    EmailEscalationService emailEscalation,
    ILogger<PeriodicSyncWorkerService> logger,
    IServiceProvider? services = null)
{

    /// <summary>
    /// Runs one scheduled job (called by <see cref="JobSchedulerService"/>, the Azure Functions timers and the CLI).
    /// Returns a short human-readable result for the Schedules page.
    /// </summary>
    public async Task<string> ExecuteJobAsync(ScheduledJobRecord job, CancellationToken ct)
    {
        switch (job.JobType)
        {
            case ScheduledJobTypes.RepoPoll:
            {
                var queued = 0;
                var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).Where(o => o.IsEnabled).ToList();
                var failures = new List<string>();
                foreach (var org in orgs)
                {
                    try { queued += await PollOrganisationAsync(org, false, "scheduler", ct); }
                    catch (Exception ex) { failures.Add($"{org.Name}: {ex.Message}"); }
                }
                var msg = $"Polled {orgs.Count} source connection(s); queued {queued} scan(s).";
                if (failures.Count > 0)
                    throw new InvalidOperationException(msg + " Failed: " + string.Join("; ", failures));
                return msg;
            }
            case ScheduledJobTypes.FeedSync:
            {
                if (string.IsNullOrWhiteSpace(job.Target)) throw new InvalidOperationException("Feed job has no target feed.");
                var feed = await store.GetThreatIntelFeedByKeyAsync(job.Target, ct)
                    ?? throw new InvalidOperationException($"Feed '{job.Target}' no longer exists.");
                if (!feed.IsEnabled) return "Feed is disabled; nothing fetched.";
                var (records, reEvaluated) = await threatIntelService.SyncFeedAsync(job.Target, ct);
                return $"Fetched {records} record(s); re-evaluated {reEvaluated} finding(s).";
            }
            case ScheduledJobTypes.TicketSync:
                await ticketingService.SyncAllLinkedTicketsAsync(ct);
                return "Ticket status synced.";
            case ScheduledJobTypes.SlaCheck:
                await CheckApproachingOrBreachedSlasAsync(ct);
                return "SLA and risk-acceptance expiry checked.";
            case ScheduledJobTypes.Nag:
                return $"Sent {await emailEscalation.RunAutomatedNaggingCycleAsync(ct)} reminder email(s).";
            case ScheduledJobTypes.WeeklyDigest:
            {
                var sent = 0;
                var teams = await store.ListTeamsAsync(ct);
                foreach (var t in teams)
                {
                    var log = await emailEscalation.SendNudgeAsync(
                        new SendEmailNudgeRequest(t.Id, null, null, "weekly-team-digest", null, null), "scheduler:weekly-digest", ct);
                    if (log.Status == "Sent") sent++;
                }
                return $"Sent {sent}/{teams.Count} weekly digest email(s).";
            }
            case ScheduledJobTypes.VerifyResolutions:
            {
                // Rescan every enabled repo that has a claimed fix waiting for proof, so claims are verified (or
                // reopened) without waiting for the next commit-triggered scan.
                var pendingRepoIds = (await store.ListFindingsAsync(ct))
                    .Where(f => f.VerificationState == VerificationStates.Pending && f.Status == FindingStatuses.Resolved)
                    .Select(f => f.RepositoryId).Distinct().ToList();
                var queued = 0;
                foreach (var repoId in pendingRepoIds)
                {
                    var repo = await store.GetRepositoryByIdAsync(repoId, ct);
                    if (repo is null || !repo.IsEnabled) continue;
                    var recent = await store.ListScanJobsAsync(repo.Id, 5, ct);
                    if (recent.Any(j => j.Status is "Queued" or "Running")) continue;
                    var scanJob = await store.CreateScanJobAsync(new ScanJobRecord(
                        Guid.NewGuid(), repo.Id, "VerifyFix", "scheduler:verify-resolutions",
                        "Queued", null, 0, 3, null, null, null, DateTimeOffset.UtcNow), ct);
                    await scanQueue.EnqueueAsync(new QueuedScanRequest(scanJob.Id, true), ct);
                    queued++;
                }
                return $"{pendingRepoIds.Count} repo(s) have fixes waiting for proof; queued {queued} verification scan(s).";
            }
            case ScheduledJobTypes.SessionPurge:
                await store.PurgeExpiredSessionsAsync(ct);
                return "Expired sessions purged.";
            case ScheduledJobTypes.AuditCheckpoint:
            {
                var chain = Resolve<SbomTracker.Api.Services.Audit.AuditChainService>();
                var cp = await chain.CreateCheckpointAsync(ct);
                return cp is null
                    ? "No new audit entries since the last checkpoint."
                    : $"Signed checkpoint {cp.Id} at entry {cp.LastEntryId} ({cp.EntryCount} entries, head {cp.HeadHash[..12]}…).";
            }
            case ScheduledJobTypes.SiemForward:
                return await Resolve<SbomTracker.Api.Services.Siem.SiemForwarder>().ForwardAllAsync(ct);
            default:
                throw new NotSupportedException($"Unknown job type '{job.JobType}'.");
        }
    }

    private T Resolve<T>() where T : notnull =>
        (services ?? throw new InvalidOperationException($"{typeof(T).Name} is not available in this host."))
            .GetService(typeof(T)) is T t ? t : throw new InvalidOperationException($"{typeof(T).Name} is not registered in this host.");

    public async Task<int> PollOrganisationAsync(AzureDevOpsOrgRecord org, bool forceScan, string triggeredBy, CancellationToken ct)
    {
        try
        {
            var discovered = await azDoClient.DiscoverRepositoriesAsync(org, ct);
            var enqueued = 0;

            foreach (var d in discovered)
            {
                var repo = await store.UpsertRepositoryAsync(new RepositoryRecord(
                    Guid.NewGuid(), org.Id, d.ExternalRepoId, d.ProjectName, d.Name, d.DefaultBranch,
                    d.RemoteUrl, d.Tags, null, null, null, "NeverScanned", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

                if (!repo.IsEnabled) continue;

                // Skip if commit SHA unchanged and not forced
                if (!forceScan && !string.IsNullOrEmpty(d.HeadCommitSha) &&
                    string.Equals(d.HeadCommitSha, repo.LastScannedCommitSha, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var job = await store.CreateScanJobAsync(new ScanJobRecord(
                    Guid.NewGuid(), repo.Id, forceScan ? "ForceRescan" : "Scheduled", triggeredBy,
                    "Queued", d.HeadCommitSha, 0, 3, null, null, null, DateTimeOffset.UtcNow), ct);
                await scanQueue.EnqueueAsync(new QueuedScanRequest(job.Id, forceScan), ct);
                enqueued++;
            }

            await store.UpdateOrgPollStatusAsync(org.Id, DateTimeOffset.UtcNow, null, ct);
            return enqueued;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Azure DevOps polling failed for org {Org}", org.Name);
            // Never persist URLs with embedded credentials (proxy or git) into the admin-visible lastError.
            var safeMessage = System.Text.RegularExpressions.Regex.Replace(ex.Message, @"(https?://)[^/\s@]+@", "$1[REDACTED]@");
            await store.UpdateOrgPollStatusAsync(org.Id, DateTimeOffset.UtcNow, safeMessage, ct);
            throw;
        }
    }

    public async Task CheckApproachingOrBreachedSlasAsync(CancellationToken ct)
    {
        // Risk acceptances are time-boxed: reopen any whose expiry has passed (audit X-a6b975e830).
        var nowUtc = DateTimeOffset.UtcNow;
        foreach (var expired in (await store.ListFindingsAsync(ct)).Where(f =>
                     f.Status == FindingStatuses.AcceptedRisk && f.RiskExpiresAt.HasValue && f.RiskExpiresAt.Value <= nowUtc))
        {
            await store.UpdateFindingAsync(expired with
            {
                Status = FindingStatuses.Assigned,
                ResolvedAt = null,
                UpdatedAt = nowUtc
            }, ct);
            await store.AddAuditLogAsync(null, "system:risk-expiry", "RiskAcceptanceExpired", "Finding", expired.Id.ToString(),
                $"{{\"expiredAt\":\"{expired.RiskExpiresAt!.Value:O}\",\"approvedBy\":\"{AuditJson.S(expired.RiskApprovedBy)}\"}}", ct);
        }

        var findings = await store.ListFindingsAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var breached = findings.Where(f => !FindingStatuses.IsClosed(f.Status) && f.SlaDueAt.HasValue && f.SlaDueAt.Value <= now).ToList();
        if (breached.Count > 0)
        {
            await notifications.DispatchAsync(
                NotificationEventType.SlaApproachingOrBreached,
                $"SLA Breach Alert: {breached.Count} overdue vulnerability finding(s)",
                $"There are currently {breached.Count} open findings past their SLA target date (including {breached.Count(f => f.IsKev)} CISA KEV items).",
                SeverityLevels.High,
                ct: ct);
        }
    }
}
