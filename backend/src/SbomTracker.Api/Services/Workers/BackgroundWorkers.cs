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
            await store.UpdateScanJobAsync(job with { Status = "Failed", ErrorMessage = "Azure DevOps org not found", CompletedAt = DateTimeOffset.UtcNow }, ct);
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
/// Periodic scheduler for Azure DevOps org polling, threat-intel feed refreshes, ticket status sync, and SLA checks.
/// </summary>
public sealed class PeriodicSyncWorkerService(
    ISbomStore store,
    AzureDevOpsClient azDoClient,
    ScanJobQueue scanQueue,
    ThreatIntelEnrichmentService threatIntelService,
    TicketingService ticketingService,
    INotificationDispatcher notifications,
    EmailEscalationService emailEscalation,
    IOptions<WorkerOptions> workerOptions,
    ILogger<PeriodicSyncWorkerService> logger) : BackgroundService
{
    private DateTimeOffset _lastTicketSync = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSlaCheck = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!workerOptions.Value.EnableBackgroundWorkers) return;

        // Small startup delay to let HTTP server bind immediately
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollDueAzureDevOpsOrgsAsync(stoppingToken);
                await SyncDueThreatIntelFeedsAsync(stoppingToken);

                var now = DateTimeOffset.UtcNow;
                if (now - _lastTicketSync >= TimeSpan.FromSeconds(workerOptions.Value.TicketSyncTickSeconds))
                {
                    _lastTicketSync = now;
                    await ticketingService.SyncAllLinkedTicketsAsync(stoppingToken);
                }

                if (now - _lastSlaCheck >= TimeSpan.FromSeconds(workerOptions.Value.SlaCheckTickSeconds))
                {
                    _lastSlaCheck = now;
                    await CheckApproachingOrBreachedSlasAsync(stoppingToken);
                    await emailEscalation.RunAutomatedNaggingCycleAsync(stoppingToken);
                }

                await store.PurgeExpiredSessionsAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "Periodic background sync cycle encountered an error.");
            }

            await Task.Delay(TimeSpan.FromSeconds(Math.Max(15, workerOptions.Value.RepoPollerTickSeconds)), stoppingToken);
        }
    }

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
            await store.UpdateOrgPollStatusAsync(org.Id, DateTimeOffset.UtcNow, ex.Message, ct);
            throw;
        }
    }

    private async Task PollDueAzureDevOpsOrgsAsync(CancellationToken ct)
    {
        var orgs = await store.ListAzureDevOpsOrgsAsync(ct);
        var now = DateTimeOffset.UtcNow;
        foreach (var org in orgs.Where(o => o.IsEnabled))
        {
            if (org.LastPolledAt.HasValue && now - org.LastPolledAt.Value < TimeSpan.FromMinutes(Math.Max(5, org.PollIntervalMinutes)))
                continue;
            try
            {
                await PollOrganisationAsync(org, false, "scheduler", ct);
            }
            catch
            {
                // Logged and persisted on org record
            }
        }
    }

    private async Task SyncDueThreatIntelFeedsAsync(CancellationToken ct)
    {
        var feeds = await store.ListThreatIntelFeedsAsync(ct);
        var now = DateTimeOffset.UtcNow;
        foreach (var feed in feeds.Where(f => f.IsEnabled))
        {
            if (feed.LastSyncedAt.HasValue && now - feed.LastSyncedAt.Value < TimeSpan.FromMinutes(Math.Max(15, feed.SyncIntervalMinutes)))
                continue;
            try
            {
                await threatIntelService.SyncFeedAsync(feed.ProviderKey, ct);
            }
            catch
            {
                // Logged and persisted on feed record
            }
        }
    }

    private async Task CheckApproachingOrBreachedSlasAsync(CancellationToken ct)
    {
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
