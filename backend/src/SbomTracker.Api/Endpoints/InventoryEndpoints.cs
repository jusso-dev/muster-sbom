using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Api.Endpoints;

public static class InventoryEndpoints
{
    public static void MapInventoryEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthenticated();

        // Dashboard Summary (role + team scoped)
        api.MapGet("/dashboard", async (HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var allRepos = await store.ListRepositoriesAsync(ct);
            var visibleRepos = FilterReposForUser(allRepos, user);
            var visibleRepoIds = visibleRepos.Select(r => r.Id).ToHashSet();

            var allFindings = await store.ListFindingsAsync(ct);
            var visibleFindings = FilterFindingsForUser(allFindings, visibleRepoIds, user);

            var allReports = await store.ListReportsAsync(ct);
            var visibleReports = user.HasGlobalVisibility
                ? allReports
                : allReports.Where(r => user.CanViewTeam(r.AssignedTeamId)).ToList();

            var teams = await store.ListTeamsAsync(ct);
            var visibleTeams = user.HasGlobalVisibility
                ? teams
                : teams.Where(t => user.CanViewTeam(t.Id)).ToList();

            var now = DateTimeOffset.UtcNow;
            var openFindings = visibleFindings.Where(f => !FindingStatuses.IsClosed(f.Status)).ToList();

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

            var teamSla = visibleTeams.Select(t =>
            {
                var tf = visibleFindings.Where(f => f.AssignedTeamId == t.Id).ToList();
                var open = tf.Where(f => !FindingStatuses.IsClosed(f.Status)).ToList();
                var overdue = open.Count(f => f.SlaDueAt.HasValue && f.SlaDueAt.Value < now);
                var resolved = tf.Count(f => FindingStatuses.IsClosed(f.Status));
                var totalEvaluated = tf.Count;
                var compliant = totalEvaluated == 0 ? 100.0 : Math.Round((double)(totalEvaluated - overdue) / totalEvaluated * 100.0, 1);
                return new TeamSlaSummaryDto(t.Id, t.Name, open.Count, overdue, resolved, compliant);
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
                TeamSlaCompliance: teamSla,
                RecentScans: jobs,
                EcosystemBreakdown: ecoCounts.OrderByDescending(kv => kv.Value).Select(kv => new EcosystemCountDto(kv.Key, kv.Value)).ToList()));
        });

        // List Repositories
        api.MapGet("/repositories", async (string? search, string? ecosystem, Guid? teamId, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).ToDictionary(o => o.Id, o => o.Name);
            var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var allFindings = await store.ListFindingsAsync(ct);
            var findingsByRepo = allFindings.Where(f => !FindingStatuses.IsClosed(f.Status)).GroupBy(f => f.RepositoryId).ToDictionary(g => g.Key, g => g.ToList());

            var repos = FilterReposForUser(await store.ListRepositoriesAsync(ct), user);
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
        api.MapGet("/repositories/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            if (!CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var org = await store.GetAzureDevOpsOrgAsync(repo.OrgId, ct);
            var team = repo.DefaultTeamId.HasValue ? await store.GetTeamByIdAsync(repo.DefaultTeamId.Value, ct) : null;
            var snapshots = await store.ListSnapshotsForRepoAsync(repo.Id, 15, ct);
            var latest = snapshots.FirstOrDefault();
            var repoFindings = (await store.ListFindingsAsync(ct)).Where(f => f.RepositoryId == repo.Id && !FindingStatuses.IsClosed(f.Status)).ToList();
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
            await store.AddAuditLogAsync(user.UserId, user.Email, "RepositoryUpdated", "Repository", id.ToString(), "{}", ct);
            return Results.Ok(new OperationStatusResponse("Updated", "Repository updated.", id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Trigger On-Demand Manual / Force Scan
        api.MapPost("/repositories/{id:guid}/scan", async (Guid id, TriggerScanRequest? req, HttpContext ctx, ISbomStore store, ScanJobQueue queue, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));

            var allowed = user.HasGlobalVisibility ||
                          (repo.DefaultTeamId.HasValue && user.CanManageTeam(repo.DefaultTeamId.Value));
            if (!allowed) return ApiResults.Error(403, "Forbidden.");

            var force = req?.Force ?? true;
            var job = await store.CreateScanJobAsync(new ScanJobRecord(
                Guid.NewGuid(), repo.Id, force ? "ForceRescan" : "Manual", user.Email,
                "Queued", null, 0, 3, null, null, null, DateTimeOffset.UtcNow), ct);
            await queue.EnqueueAsync(new QueuedScanRequest(job.Id, force), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ScanTriggered", "Repository", repo.Id.ToString(), $"{{\"jobId\":\"{job.Id}\",\"force\":{(force ? "true" : "false")}}}", ct);
            return Results.Accepted($"/api/jobs/{job.Id}/logs", new OperationStatusResponse("Queued", "Repository scan queued.", job.Id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Snapshot Components
        api.MapGet("/snapshots/{id:guid}/components", async (Guid id, string? search, string? ecosystem, bool? directOnly, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var comps = await store.ListComponentsForSnapshotAsync(id, ct);
            var filtered = comps.Where(c =>
                (string.IsNullOrWhiteSpace(search) || c.Name.Contains(search, StringComparison.OrdinalIgnoreCase) || c.Purl.Contains(search, StringComparison.OrdinalIgnoreCase)) &&
                (string.IsNullOrWhiteSpace(ecosystem) || c.Ecosystem.Equals(ecosystem, StringComparison.OrdinalIgnoreCase)) &&
                (directOnly != true || c.IsDirect)).ToList();

            return Results.Ok(filtered);
        });

        // Snapshot Diffs
        api.MapGet("/snapshots/{id:guid}/diffs", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            return Results.Ok(await store.ListDiffsForSnapshotAsync(id, ct));
        });

        // One-Click SBOM Export (CycloneDX JSON, SPDX JSON, CSV, Printable HTML/PDF)
        api.MapGet("/snapshots/{id:guid}/export", async (Guid id, string? format, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var snap = await store.GetSnapshotByIdAsync(id, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Snapshot not found."));
            var repo = await store.GetRepositoryByIdAsync(snap.RepositoryId, ct);
            if (repo is null || !CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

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
                var findings = (await store.ListFindingsAsync(ct)).Where(f => f.RepositoryId == repo.Id).ToList();
                var team = repo.DefaultTeamId.HasValue ? await store.GetTeamByIdAsync(repo.DefaultTeamId.Value, ct) : null;
                var html = ReportExporter.BuildPrintableHtmlSummary($"SBOM Summary — {repo.Name}", repo, snap, team, comps, findings);
                return Results.Content(html, "text/html; charset=utf-8");
            }

            return Results.BadRequest(new ApiErrorResponse("Supported formats: cyclonedx, spdx, csv, html."));
        });

        // Scan Jobs & Logs
        api.MapGet("/jobs", async (Guid? repositoryId, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repos = FilterReposForUser(await store.ListRepositoriesAsync(ct), user);
            var visibleIds = repos.Select(r => r.Id).ToHashSet();
            var nameMap = repos.ToDictionary(r => r.Id, r => $"{r.ProjectName}/{r.Name}");

            var jobs = (await store.ListScanJobsAsync(repositoryId, 50, ct))
                .Where(j => visibleIds.Contains(j.RepositoryId))
                .Select(j => ToScanJobSummary(j, nameMap.GetValueOrDefault(j.RepositoryId, j.RepositoryId.ToString())))
                .ToList();
            return Results.Ok(jobs);
        });

        api.MapGet("/jobs/{id:guid}/logs", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var job = await store.GetScanJobAsync(id, ct);
            if (job is null) return Results.NotFound(new ApiErrorResponse("Scan job not found."));
            var repo = await store.GetRepositoryByIdAsync(job.RepositoryId, ct);
            if (repo is null || !CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            return Results.Ok(await store.ListScanJobLogsAsync(id, ct));
        });
    }

    internal static bool CanViewRepository(RepositoryRecord repo, AuthenticatedUser user) =>
        user.HasGlobalVisibility || (repo.DefaultTeamId.HasValue && user.CanViewTeam(repo.DefaultTeamId.Value));

    internal static List<RepositoryRecord> FilterReposForUser(IReadOnlyList<RepositoryRecord> repos, AuthenticatedUser user) =>
        user.HasGlobalVisibility
            ? repos.ToList()
            : repos.Where(r => r.DefaultTeamId.HasValue && user.CanViewTeam(r.DefaultTeamId.Value)).ToList();

    internal static List<VulnerabilityFindingRecord> FilterFindingsForUser(
        IReadOnlyList<VulnerabilityFindingRecord> findings,
        HashSet<Guid> visibleRepoIds,
        AuthenticatedUser user) =>
        user.HasGlobalVisibility
            ? findings.ToList()
            : findings.Where(f =>
                (f.AssignedTeamId.HasValue && user.CanViewTeam(f.AssignedTeamId.Value)) ||
                visibleRepoIds.Contains(f.RepositoryId)).ToList();

    private static ScanJobSummaryDto ToScanJobSummary(ScanJobRecord j, string repoName) => new(
        j.Id, j.RepositoryId, repoName, j.TriggerType, j.TriggeredBy, j.Status,
        j.CommitSha, j.AttemptCount, j.StartedAt, j.CompletedAt, j.ErrorMessage, j.CreatedAt);
}
