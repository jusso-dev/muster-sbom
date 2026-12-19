using SbomTracker.Api.Services.Metrics;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Api.Endpoints;

public static class InventoryEndpoints
{
    public static void MapInventoryEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthenticated();

        // Dashboard Summary — Outstanding Remediation, MTTR (Global & Per-Team) & Project-Isolated Scope
        api.MapGet("/dashboard", async (HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, ResolutionVerificationService verification, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var allRepos = await store.ListRepositoriesAsync(ct);
            var visibleRepos = allRepos.Where(r => scope.CanViewRepository(r, user)).ToList();
            var visibleRepoIds = visibleRepos.Select(r => r.Id).ToHashSet();

            var allFindings = await store.ListFindingsAsync(ct);
            var visibleRepoLookup = visibleRepos.ToDictionary(r => r.Id);
            var visibleFindings = allFindings.Where(f =>
                visibleRepoLookup.TryGetValue(f.RepositoryId, out var fr) && scope.CanViewFinding(f, fr, user)).ToList();

            var allReports = await store.ListReportsAsync(ct);
            var visibleRepoMap = visibleRepos.ToDictionary(r => r.Id);
            var visibleReports = allReports.Where(r => visibleRepoMap.TryGetValue(r.RepositoryId, out var repo) && scope.CanViewReport(r, repo, user)).ToList();

            var teams = await store.ListTeamsAsync(ct);
            var visibleTeams = user.HasGlobalVisibility
                ? teams
                : teams.Where(t => user.CanViewTeam(t.Id)).ToList();

            var now = DateTimeOffset.UtcNow;
            var openFindings = visibleFindings.Where(f => !FindingStatuses.IsClosed(f.Status)).ToList();
            // "Remediated" means a verified fix; claims waiting for proof are not counted yet.
            var remediated = visibleFindings.Where(MttrCalculator.IsVerifiedFix).ToList();
            var remediated30d = remediated.Count(f => (f.ResolvedAt ?? f.UpdatedAt) >= now.AddDays(-30));

            var totalComponents = 0;
            var ecoCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var repo in visibleRepos)
            {
                var snap = await store.GetLatestSnapshotForRepoAsync(repo.Id, ct);
                if (snap is null) continue;
                totalComponents += snap.ComponentCount;
                var comps = await store.ListComponentsForSnapshotAsync(snap.Id, ct);
                foreach (var c in comps)
                {
                    ecoCounts[c.Ecosystem] = ecoCounts.GetValueOrDefault(c.Ecosystem) + 1;
                }
            }

            // Aging buckets for outstanding findings
            int lt7 = 0, d7to30 = 0, d30to90 = 0, gt90 = 0;
            double totalOpenAgeHours = 0;
            foreach (var f in openFindings)
            {
                var ageHours = Math.Max(0, (now - f.FirstSeenAt).TotalHours);
                totalOpenAgeHours += ageHours;
                var ageDays = ageHours / 24.0;
                if (ageDays < 7) lt7++;
                else if (ageDays < 30) d7to30++;
                else if (ageDays < 90) d30to90++;
                else gt90++;
            }
            var avgOpenAgeHours = openFindings.Count == 0 ? 0.0 : Math.Round(totalOpenAgeHours / openFindings.Count, 1);
            var remediationRate = visibleFindings.Count == 0
                ? 100.0
                : Math.Round((double)remediated.Count / visibleFindings.Count * 100.0, 1);

            var mttrMode = MttrCalculator.NormalizeMode(await store.GetAppSettingAsync("mttr.start", ct));
            var overallMttr = MttrCalculator.ComputeHours(visibleFindings, mttrMode);
            var criticalMttr = MttrCalculator.ComputeHours(visibleFindings.Where(f => f.Severity == SeverityLevels.Critical), mttrMode);
            var highMttr = MttrCalculator.ComputeHours(visibleFindings.Where(f => f.Severity == SeverityLevels.High), mttrMode);
            var kevMttr = MttrCalculator.ComputeHours(visibleFindings.Where(f => f.IsKev), mttrMode);
            var verificationPolicy = await verification.GetPolicyAsync(ct);
            var reviewWindow = await verification.GetReviewWindowAsync(ct);
            var awaiting = visibleFindings.Where(f => f.AcknowledgedAt is null && !FindingStatuses.IsClosed(f.Status)).ToList();
            var pendingClaims = visibleFindings.Where(f => f.VerificationState == VerificationStates.Pending).ToList();
            var mttrDefinition = new MttrDefinitionDto(
                mttrMode, MttrCalculator.Describe(mttrMode, verificationPolicy),
                visibleFindings.Count(f => f.AcknowledgedAt.HasValue),
                awaiting.Count,
                awaiting.Count == 0 ? null : Math.Round(awaiting.Average(f => Math.Max(0, (now - MttrCalculator.StartOf(f, mttrMode)).TotalHours)), 1),
                verificationPolicy,
                visibleFindings.Count(MttrCalculator.IsVerifiedFix),
                pendingClaims.Count,
                pendingClaims.Count(f => f.ResolutionClaimedAt is { } c && now - c > reviewWindow),
                visibleFindings.Count(f => f.VerificationState == VerificationStates.Rejected && f.VerifiedAt is { } r && r >= now.AddDays(-30)),
                MttrCalculator.ComputeAcknowledgeHours(visibleFindings, mttrMode));

            var teamSla = visibleTeams.Select(t =>
            {
                var tf = visibleFindings.Where(f => f.AssignedTeamId == t.Id).ToList();
                var open = tf.Where(f => !FindingStatuses.IsClosed(f.Status)).ToList();
                var overdue = open.Count(f => f.SlaDueAt.HasValue && f.SlaDueAt.Value < now);
                var resolved = tf.Count(MttrCalculator.IsVerifiedFix);
                var teamMttr = MttrCalculator.ComputeHours(tf, mttrMode);
                var teamAvgOpenAge = open.Count == 0
                    ? 0.0
                    : Math.Round(open.Average(f => Math.Max(0, (now - f.FirstSeenAt).TotalHours)), 1);
                var totalEvaluated = tf.Count;
                var compliant = totalEvaluated == 0 ? 100.0 : Math.Round((double)(totalEvaluated - overdue) / totalEvaluated * 100.0, 1);
                return new TeamSlaSummaryDto(
                    t.Id, t.Name, open.Count,
                    open.Count(f => f.Severity == SeverityLevels.Critical),
                    open.Count(f => f.IsKev),
                    overdue, resolved, teamMttr, teamAvgOpenAge, compliant, t.NotificationEmails,
                    open.Count(f => f.AcknowledgedAt is null));
            }).ToList();

            var repoNameById = allRepos.ToDictionary(r => r.Id, r => $"{r.ProjectName}/{r.Name}");
            var jobs = (await store.ListScanJobsAsync(limit: 20, ct: ct))
                .Where(j => visibleRepoIds.Contains(j.RepositoryId))
                .Take(10)
                .Select(j => ToScanJobSummary(j, repoNameById.GetValueOrDefault(j.RepositoryId, j.RepositoryId.ToString())))
                .ToList();

            return Results.Ok(new DashboardSummaryResponse(
                TotalRepositories: visibleRepos.Count,
                ScannedRepositories: visibleRepos.Count(r => r.LastScannedAt.HasValue),
                TotalComponents: totalComponents,
                OpenFindings: openFindings.Count,
                KevFindings: openFindings.Count(f => f.IsKev),
                CriticalFindings: openFindings.Count(f => f.Severity == SeverityLevels.Critical),
                HighFindings: openFindings.Count(f => f.Severity == SeverityLevels.High),
                MediumFindings: openFindings.Count(f => f.Severity == SeverityLevels.Medium),
                LowFindings: openFindings.Count(f => f.Severity == SeverityLevels.Low),
                PwnWatchHits: openFindings.Count(f => f.PwnWatchActive),
                CveNowHits: openFindings.Count(f => f.CveNowActive),
                OverdueFindings: openFindings.Count(f => f.SlaDueAt.HasValue && f.SlaDueAt.Value < now),
                OpenReports: visibleReports.Count(r => !FindingStatuses.IsClosed(r.Status)),
                OverallMttrHours: overallMttr,
                CriticalMttrHours: criticalMttr,
                HighMttrHours: highMttr,
                KevMttrHours: kevMttr,
                AvgOpenAgeHours: avgOpenAgeHours,
                RemediatedCount: remediated.Count,
                RemediatedLast30Days: remediated30d,
                RemediationRatePercent: remediationRate,
                OutstandingByAge:
                [
                    new AgingBucketDto("< 7d", lt7),
                    new AgingBucketDto("7-30d", d7to30),
                    new AgingBucketDto("30-90d", d30to90),
                    new AgingBucketDto("> 90d", gt90)
                ],
                TeamSlaCompliance: teamSla,
                RecentScans: jobs,
                EcosystemBreakdown: ecoCounts.OrderByDescending(kv => kv.Value).Select(kv => new EcosystemCountDto(kv.Key, kv.Value)).ToList(),
                Mttr: mttrDefinition));
        });

        // List Repositories (strictly project-isolated)
        api.MapGet("/repositories", async (string? search, string? ecosystem, Guid? teamId, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).ToDictionary(o => o.Id, o => o.Name);
            var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var allFindings = await store.ListFindingsAsync(ct);
            var repos = (await store.ListRepositoriesAsync(ct)).Where(r => scope.CanViewRepository(r, user)).ToList();
            var repoById = repos.ToDictionary(r => r.Id);
            var findingsByRepo = allFindings
                .Where(f => !FindingStatuses.IsClosed(f.Status) &&
                            repoById.TryGetValue(f.RepositoryId, out var fr) && scope.CanViewFinding(f, fr, user))
                .GroupBy(f => f.RepositoryId).ToDictionary(g => g.Key, g => g.ToList());
            var list = new List<RepositoryListItemDto>();

            foreach (var r in repos)
            {
                if (teamId.HasValue && r.DefaultTeamId != teamId.Value) continue;
                if (!string.IsNullOrWhiteSpace(search) &&
                    !r.Name.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                    !r.ProjectName.Contains(search, StringComparison.OrdinalIgnoreCase))
                    continue;

                var snap = await store.GetLatestSnapshotForRepoAsync(r.Id, ct);
                var ecos = snap?.Ecosystems ?? [];
                if (!string.IsNullOrWhiteSpace(ecosystem) && !ecos.Contains(ecosystem, StringComparer.OrdinalIgnoreCase))
                    continue;

                var repoFindings = findingsByRepo.GetValueOrDefault(r.Id) ?? [];
                list.Add(new RepositoryListItemDto(
                    r.Id, r.OrgId, orgs.GetValueOrDefault(r.OrgId, "Unknown Org"), r.ProjectName, r.Name,
                    r.DefaultBranch, r.RemoteUrl, r.Tags, r.DefaultTeamId,
                    r.DefaultTeamId.HasValue ? teams.GetValueOrDefault(r.DefaultTeamId.Value) : null,
                    r.LastScannedCommitSha, r.LastScannedAt, r.LastScanStatus, r.IsEnabled,
                    snap?.ComponentCount ?? 0, ecos, repoFindings.Count,
                    repoFindings.Count(f => f.IsKev), repoFindings.Count(f => f.Severity == SeverityLevels.Critical)));
            }

            return Results.Ok(list);
        });

        // Repository Detail
        api.MapGet("/repositories/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            if (!scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden: you do not have access to this project.");

            var org = await store.GetAzureDevOpsOrgAsync(repo.OrgId, ct);
            var team = repo.DefaultTeamId.HasValue ? await store.GetTeamByIdAsync(repo.DefaultTeamId.Value, ct) : null;
            var snapshots = await store.ListSnapshotsForRepoAsync(repo.Id, 15, ct);
            var latest = snapshots.FirstOrDefault();
            var repoFindings = (await store.ListFindingsAsync(ct)).Where(f => f.RepositoryId == repo.Id && !FindingStatuses.IsClosed(f.Status) && scope.CanViewFinding(f, repo, user)).ToList();
            var jobs = (await store.ListScanJobsAsync(repo.Id, 15, ct))
                .Select(j => ToScanJobSummary(j, $"{repo.ProjectName}/{repo.Name}")).ToList();

            var summary = new RepositoryListItemDto(
                repo.Id, repo.OrgId, org?.Name ?? "Unknown Org", repo.ProjectName, repo.Name,
                repo.DefaultBranch, repo.RemoteUrl, repo.Tags, repo.DefaultTeamId, team?.Name,
                repo.LastScannedCommitSha, repo.LastScannedAt, repo.LastScanStatus, repo.IsEnabled,
                latest?.ComponentCount ?? 0, latest?.Ecosystems ?? [], repoFindings.Count,
                repoFindings.Count(f => f.IsKev), repoFindings.Count(f => f.Severity == SeverityLevels.Critical));

            var snapDtos = snapshots.Select(s => new SbomSnapshotSummaryDto(
                s.Id, s.RepositoryId, s.CommitSha, s.Branch, s.ScannerName, s.ComponentCount, s.Ecosystems, s.CreatedAt)).ToList();

            return Results.Ok(new RepositoryDetailDto(summary, snapDtos.FirstOrDefault(), snapDtos, jobs));
        });

        // Update Repo default team / enabled
        api.MapPatch("/repositories/{id:guid}", async (Guid id, UpdateRepositoryRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            await store.UpdateRepositorySettingsAsync(id, req.DefaultTeamId, req.IsEnabled, ct);
            // Findings follow the repository to its new team, so the old team stops receiving its tickets and
            // reminder emails (audit X-6baa0567b7). Findings already reassigned elsewhere by an analyst stay put.
            if (req.DefaultTeamId.HasValue && req.DefaultTeamId != repo.DefaultTeamId)
                await store.ReassignRepositoryFindingsTeamAsync(id, repo.DefaultTeamId, req.DefaultTeamId, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "RepositoryUpdated", "Repository", id.ToString(), "{}", ct);
            return Results.Ok(new OperationStatusResponse("Updated", "Repository updated.", id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Trigger On-Demand Manual / Force Scan
        api.MapPost("/repositories/{id:guid}/scan", async (Guid id, TriggerScanRequest? req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, ScanJobQueue queue, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            if (!scope.CanManageRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var org = await store.GetAzureDevOpsOrgAsync(repo.OrgId, ct);
            if (!repo.IsEnabled || org is null || !org.IsEnabled)
                return ApiResults.Error(409, "This repository or its source connection is disabled.");

            // One pending scan per repository: refuse while a job is already queued or running.
            var recent = await store.ListScanJobsAsync(repo.Id, 10, ct);
            if (recent.Any(j => j.Status is "Queued" or "Running"))
                return ApiResults.Error(409, "A scan for this repository is already queued or running.");

            var force = req?.Force ?? true;
            var job = await store.CreateScanJobAsync(new ScanJobRecord(
                Guid.NewGuid(), repo.Id, force ? "ForceRescan" : "Manual", user.Email,
                "Queued", null, 0, 3, null, null, null, DateTimeOffset.UtcNow), ct);
            await queue.EnqueueAsync(new QueuedScanRequest(job.Id, force), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ScanTriggered", "Repository", repo.Id.ToString(), $"{{\"jobId\":\"{job.Id}\",\"force\":{(force ? "true" : "false")}}}", ct);
            return Results.Accepted($"/api/jobs/{job.Id}/logs", new OperationStatusResponse("Queued", "Repository scan queued.", job.Id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Snapshot Components
        api.MapGet("/snapshots/{id:guid}/components", async (Guid id, string? search, string? ecosystem, bool? directOnly, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var comps = await store.ListComponentsForSnapshotAsync(id, ct);
            var filtered = comps.Where(c =>
                (string.IsNullOrWhiteSpace(search) || c.Name.Contains(search, StringComparison.OrdinalIgnoreCase) || c.Purl.Contains(search, StringComparison.OrdinalIgnoreCase)) &&
                (string.IsNullOrWhiteSpace(ecosystem) || c.Ecosystem.Equals(ecosystem, StringComparison.OrdinalIgnoreCase)) &&
                (directOnly != true || c.IsDirect)).ToList();

            return Results.Ok(filtered);
        });

        // Snapshot Diffs
        api.MapGet("/snapshots/{id:guid}/diffs", async (Guid id, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            return Results.Ok(await store.ListDiffsForSnapshotAsync(id, ct));
        });

        // One-Click SBOM Export (CycloneDX JSON, SPDX JSON, CSV, Printable HTML/PDF)
        api.MapGet("/snapshots/{id:guid}/export", async (Guid id, string? format, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var fmt = (format ?? "cyclonedx").ToLowerInvariant();
            var safeName = $"{repo.Name}-{snap.CommitSha[..Math.Min(8, snap.CommitSha.Length)]}";

            if (fmt == "cyclonedx")
            {
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}.cdx.json\"";
                return Results.Content(snap.CycloneDxJson, "application/vnd.cyclonedx+json; charset=utf-8");
            }
            if (fmt == "spdx")
            {
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}.spdx.json\"";
                return Results.Content(snap.SpdxJson, "application/spdx+json; charset=utf-8");
            }
            if (fmt == "csv")
            {
                var comps = await store.ListComponentsForSnapshotAsync(id, ct);
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}-components.csv\"";
                return Results.Content(ReportExporter.BuildComponentsCsv(comps), "text/csv; charset=utf-8");
            }
            if (fmt == "html")
            {
                var comps = await store.ListComponentsForSnapshotAsync(id, ct);
                var findings = (await store.ListFindingsAsync(ct)).Where(f => f.RepositoryId == repo.Id && scope.CanViewFinding(f, repo, user)).ToList();
                var team = repo.DefaultTeamId.HasValue ? await store.GetTeamByIdAsync(repo.DefaultTeamId.Value, ct) : null;
                var html = ReportExporter.BuildPrintableHtmlSummary($"SBOM Summary — {repo.Name}", repo, snap, team, comps, findings);
                return Results.Content(html, "text/html; charset=utf-8");
            }

            return Results.BadRequest(new ApiErrorResponse("Supported formats: cyclonedx, spdx, csv, html."));
        });

        // Scan Jobs & Logs
        api.MapGet("/jobs", async (Guid? repositoryId, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var repos = (await store.ListRepositoriesAsync(ct)).Where(r => scope.CanViewRepository(r, user)).ToList();
            var visibleIds = repos.Select(r => r.Id).ToHashSet();
            var nameMap = repos.ToDictionary(r => r.Id, r => $"{r.ProjectName}/{r.Name}");

            var jobs = (await store.ListScanJobsAsync(repositoryId, 50, ct))
                .Where(j => visibleIds.Contains(j.RepositoryId))
                .Select(j => ToScanJobSummary(j, nameMap.GetValueOrDefault(j.RepositoryId, j.RepositoryId.ToString())))
                .ToList();
            return Results.Ok(jobs);
        });

        api.MapGet("/jobs/{id:guid}/logs", async (Guid id, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var job = await store.GetScanJobAsync(id, ct);
            if (job is null) return Results.NotFound(new ApiErrorResponse("Scan job not found."));
            var repo = await store.GetRepositoryByIdAsync(job.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            return Results.Ok(await store.ListScanJobLogsAsync(id, ct));
        });
    }

    private static ScanJobSummaryDto ToScanJobSummary(ScanJobRecord j, string repoName) => new(
        j.Id, j.RepositoryId, repoName, j.TriggerType, j.TriggeredBy, j.Status,
        j.CommitSha, j.AttemptCount, j.StartedAt, j.CompletedAt, j.ErrorMessage, j.CreatedAt);
}
