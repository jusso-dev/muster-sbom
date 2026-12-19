using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;

namespace SbomTracker.Api.Endpoints;

public static class FindingsAndReportsEndpoints
{
    public static void MapFindingsAndReportsEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthenticated();

        // Filterable Findings Table (strictly project-isolated)
        api.MapGet("/findings", async (
            string? search, string? severity, string? ecosystem, string? status,
            bool? kevOnly, bool? pwnWatchOnly, bool? cveNowOnly, double? minEpss,
            Guid? teamId, Guid? repositoryId, bool? hasTicket,
            HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var repos = await store.ListRepositoriesAsync(ct);
            var visibleRepoIds = repos.Where(r => scope.CanViewRepository(r, user)).Select(r => r.Id).ToHashSet();
            var repoMap = repos.ToDictionary(r => r.Id);
            var teamMap = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var ticketsByFinding = (await store.ListLinkedTicketsAsync(ct: ct))
                .Where(t => t.FindingId.HasValue)
                .GroupBy(t => t.FindingId!.Value)
                .ToDictionary(g => g.Key, g => (IReadOnlyList<LinkedTicketRecord>)g.ToList());

            var findings = (await store.ListFindingsAsync(ct)).Where(f =>
                visibleRepoIds.Contains(f.RepositoryId) &&
                (user.HasGlobalVisibility ||
                 !f.AssignedTeamId.HasValue ||
                 user.CanViewTeam(f.AssignedTeamId.Value) ||
                 (repoMap.TryGetValue(f.RepositoryId, out var r) && scope.HasExplicitGrantForRepository(r)))).ToList();
            var now = DateTimeOffset.UtcNow;

            var filtered = findings.Where(f =>
            {
                if (repositoryId.HasValue && f.RepositoryId != repositoryId.Value) return false;
                if (teamId.HasValue && f.AssignedTeamId != teamId.Value) return false;
                if (kevOnly == true && !f.IsKev) return false;
                if (pwnWatchOnly == true && !f.PwnWatchActive) return false;
                if (cveNowOnly == true && !f.CveNowActive) return false;
                if (minEpss.HasValue && f.EpssScore < minEpss.Value) return false;
                if (!string.IsNullOrWhiteSpace(severity) && !f.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase)) return false;
                if (!string.IsNullOrWhiteSpace(ecosystem) && !f.Ecosystem.Equals(ecosystem, StringComparison.OrdinalIgnoreCase)) return false;
                if (!string.IsNullOrWhiteSpace(status) && !f.Status.Equals(status, StringComparison.OrdinalIgnoreCase)) return false;
                if (hasTicket.HasValue)
                {
                    var linked = ticketsByFinding.ContainsKey(f.Id);
                    if (hasTicket.Value != linked) return false;
                }
                if (!string.IsNullOrWhiteSpace(search))
                {
                    var match = f.CveId.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                                f.PackageName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                                f.Title.Contains(search, StringComparison.OrdinalIgnoreCase);
                    if (!match) return false;
                }
                return true;
            }).Select(f => ToFindingDto(f, repoMap, teamMap, ticketsByFinding, now)).ToList();

            return Results.Ok(filtered);
        });

        // Finding Detail
        api.MapGet("/findings/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var finding = await store.GetFindingByIdAsync(id, ct);
            if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
            var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");
            if (!user.HasGlobalVisibility && finding.AssignedTeamId.HasValue && !user.CanViewTeam(finding.AssignedTeamId.Value) && !scope.HasExplicitGrantForRepository(repo))
                return ApiResults.Error(403, "Forbidden.");

            var repos = (await store.ListRepositoriesAsync(ct)).ToDictionary(r => r.Id);
            var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var tickets = await store.ListLinkedTicketsAsync(findingId: id, ct: ct);
            var ticketsMap = new Dictionary<Guid, IReadOnlyList<LinkedTicketRecord>> { [id] = tickets };
            var comments = await store.ListCommentsAsync(findingId: id, reportId: null, ct: ct);
            var audit = await store.ListAuditLogsAsync("Finding", id.ToString(), 50, ct);
            var breakdown = PriorityScoringEngine.ComputeBreakdown(
                finding.Severity, finding.CvssScore, finding.IsKev, finding.KevRansomwareUse,
                finding.PwnWatchActive, finding.CveNowActive, finding.EpssScore, finding.IsDirect);

            return Results.Ok(new FindingDetailDto(ToFindingDto(finding, repos, teams, ticketsMap, DateTimeOffset.UtcNow), comments, audit, breakdown));
        });

        // Update Finding Triage / Status / Risk Acceptance
        api.MapPatch("/findings/{id:guid}", async (Guid id, UpdateFindingTriageRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var finding = await store.GetFindingByIdAsync(id, ct);
            if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
            var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
            if (repo is null || !scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var (ok, errorResult) = AuthorizeFindingMutation(user, scope, repo, finding, req);
            if (!ok) return errorResult!;

            var nextStatus = string.IsNullOrWhiteSpace(req.Status) ? finding.Status : req.Status;
            if (!FindingStatuses.IsValid(nextStatus))
                return Results.BadRequest(new ApiErrorResponse($"Invalid finding status '{nextStatus}'."));

            string? riskReason = finding.RiskAcceptanceReason;
            string? riskApprovedBy = finding.RiskApprovedBy;
            DateTimeOffset? riskExpires = finding.RiskExpiresAt;

            if (nextStatus == FindingStatuses.AcceptedRisk)
            {
                if (string.IsNullOrWhiteSpace(req.RiskAcceptanceReason) || !req.RiskExpiresAt.HasValue)
                    return Results.BadRequest(new ApiErrorResponse("AcceptedRisk requires both riskAcceptanceReason and riskExpiresAt."));
                if (req.RiskExpiresAt.Value <= DateTimeOffset.UtcNow)
                    return Results.BadRequest(new ApiErrorResponse("Risk acceptance expiry date must be in the future."));
                riskReason = req.RiskAcceptanceReason.Trim();
                riskApprovedBy = user.Email;
                riskExpires = req.RiskExpiresAt;
            }

            var resolvedAt = nextStatus is FindingStatuses.Mitigated or FindingStatuses.Resolved
                ? (finding.ResolvedAt ?? DateTimeOffset.UtcNow)
                : (FindingStatuses.IsClosed(nextStatus) ? finding.ResolvedAt : null);

            var updated = finding with
            {
                Status = nextStatus,
                AssignedTeamId = req.AssignedTeamId ?? finding.AssignedTeamId,
                AssignedUserId = req.AssignedUserId ?? finding.AssignedUserId,
                SlaDueAt = req.SlaDueAt ?? finding.SlaDueAt,
                RiskAcceptanceReason = riskReason,
                RiskApprovedBy = riskApprovedBy,
                RiskExpiresAt = riskExpires,
                ResolvedAt = resolvedAt,
                UpdatedAt = DateTimeOffset.UtcNow
            };

            await store.UpdateFindingAsync(updated, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "FindingTriaged", "Finding", finding.Id.ToString(),
                $"{{\"from\":\"{finding.Status}\",\"to\":\"{updated.Status}\",\"teamId\":\"{updated.AssignedTeamId}\"}}", ct);

            return Results.Ok(new OperationStatusResponse("Updated", "Finding updated.", finding.Id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead, AppRoles.TeamMember);

        // Bulk Triage (atomic pre-authorization across every finding's project & team scope)
        api.MapPost("/findings/bulk-triage", async (BulkTriageRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (!FindingStatuses.IsValid(req.Status))
                return Results.BadRequest(new ApiErrorResponse($"Invalid status '{req.Status}'."));
            if (req.Status == FindingStatuses.AcceptedRisk)
                return Results.BadRequest(new ApiErrorResponse("Risk acceptance must be approved individually with justification and expiry date."));

            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var reposById = (await store.ListRepositoriesAsync(ct)).ToDictionary(r => r.Id);
            var triageReq = new UpdateFindingTriageRequest(req.Status, req.AssignedTeamId, null, null, null, null);
            var validatedFindings = new List<VulnerabilityFindingRecord>();

            // Pre-validate ALL requested findings before mutating any of them (fail-closed)
            foreach (var fid in req.FindingIds)
            {
                var finding = await store.GetFindingByIdAsync(fid, ct);
                if (finding is null) continue;
                if (!reposById.TryGetValue(finding.RepositoryId, out var repo))
                    return ApiResults.Error(403, $"Not authorized to update finding {fid}.");
                var (ok, err) = AuthorizeFindingMutation(user, scope, repo, finding, triageReq);
                if (!ok) return err ?? ApiResults.Error(403, $"Not authorized to update finding {fid}.");
                validatedFindings.Add(finding);
            }

            var updatedCount = 0;
            foreach (var finding in validatedFindings)
            {
                var resolvedAt = req.Status is FindingStatuses.Mitigated or FindingStatuses.Resolved
                    ? (finding.ResolvedAt ?? DateTimeOffset.UtcNow)
                    : (FindingStatuses.IsClosed(req.Status) ? finding.ResolvedAt : null);

                await store.UpdateFindingAsync(finding with
                {
                    Status = req.Status,
                    AssignedTeamId = req.AssignedTeamId ?? finding.AssignedTeamId,
                    ResolvedAt = resolvedAt,
                    UpdatedAt = DateTimeOffset.UtcNow
                }, ct);
                if (!string.IsNullOrWhiteSpace(req.Note))
                {
                    await store.AddCommentAsync(new FindingCommentRecord(Guid.NewGuid(), finding.Id, null, user.UserId, user.DisplayName, req.Note, DateTimeOffset.UtcNow), ct);
                }
                await store.AddAuditLogAsync(user.UserId, user.Email, "BulkTriaged", "Finding", finding.Id.ToString(), $"{{\"status\":\"{req.Status}\"}}", ct);
                updatedCount++;
            }

            return Results.Ok(new OperationStatusResponse("Updated", $"Updated {updatedCount} finding(s)."));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead, AppRoles.TeamMember);

        // Add Comment to Finding
        api.MapPost("/findings/{id:guid}/comments", async (Guid id, CreateCommentRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (string.IsNullOrWhiteSpace(req.Body)) return Results.BadRequest(new ApiErrorResponse("Comment body is required."));
            var finding = await store.GetFindingByIdAsync(id, ct);
            if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
            var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (repo is null || !scope.CanContributeToRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var created = await store.AddCommentAsync(new FindingCommentRecord(
                Guid.NewGuid(), id, null, user.UserId, user.DisplayName, req.Body.Trim(), DateTimeOffset.UtcNow), ct);
            return Results.Ok(created);
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead, AppRoles.TeamMember);

        // =====================================================================
        // Assigned SBOM Reports (Team Workflow)
        // =====================================================================

        api.MapGet("/reports", async (Guid? teamId, string? status, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var allReports = await store.ListReportsAsync(ct);
            var allRepos = await store.ListRepositoriesAsync(ct);
            var visibleRepoIds = allRepos.Where(r => scope.CanViewRepository(r, user)).Select(r => r.Id).ToHashSet();
            var repos = allRepos.ToDictionary(r => r.Id);
            var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var allFindings = (await store.ListFindingsAsync(ct)).ToDictionary(f => f.Id);
            var ticketsByReport = (await store.ListLinkedTicketsAsync(ct: ct))
                .Where(t => t.ReportId.HasValue)
                .GroupBy(t => t.ReportId!.Value)
                .ToDictionary(g => g.Key, g => (IReadOnlyList<LinkedTicketRecord>)g.ToList());

            var visible = allReports.Where(r =>
                repos.TryGetValue(r.RepositoryId, out var repo) &&
                scope.CanViewReport(r, repo, user) &&
                (!teamId.HasValue || r.AssignedTeamId == teamId.Value) &&
                (string.IsNullOrWhiteSpace(status) || r.Status.Equals(status, StringComparison.OrdinalIgnoreCase))).ToList();

            var now = DateTimeOffset.UtcNow;
            var result = new List<SbomReportListItemDto>();
            foreach (var r in visible)
            {
                var fids = await store.ListReportFindingIdsAsync(r.Id, ct);
                var rf = fids.Where(allFindings.ContainsKey).Select(fid => allFindings[fid]).ToList();
                result.Add(ToReportDto(r, repos, teams, rf, ticketsByReport.GetValueOrDefault(r.Id) ?? [], now));
            }
            return Results.Ok(result);
        });

        api.MapGet("/reports/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var report = await store.GetReportByIdAsync(id, ct);
            if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
            var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
            if (repo is null || !scope.CanViewReport(report, repo, user)) return ApiResults.Error(403, "Forbidden.");

            var repos = (await store.ListRepositoriesAsync(ct)).ToDictionary(r => r.Id);
            var teams = (await store.ListTeamsAsync(ct)).ToDictionary(t => t.Id, t => t.Name);
            var fids = (await store.ListReportFindingIdsAsync(id, ct)).ToHashSet();
            var allFindings = await store.ListFindingsAsync(ct);
            var reportFindings = allFindings.Where(f => fids.Contains(f.Id)).ToList();
            var allTickets = await store.ListLinkedTicketsAsync(ct: ct);
            var ticketsByFinding = allTickets.Where(t => t.FindingId.HasValue).GroupBy(t => t.FindingId!.Value).ToDictionary(g => g.Key, g => (IReadOnlyList<LinkedTicketRecord>)g.ToList());
            var reportTickets = allTickets.Where(t => t.ReportId == id).ToList();
            var comments = await store.ListCommentsAsync(null, id, ct);
            var audit = await store.ListAuditLogsAsync("Report", id.ToString(), 50, ct);
            var now = DateTimeOffset.UtcNow;

            var summary = ToReportDto(report, repos, teams, reportFindings, reportTickets, now);
            var findingDtos = reportFindings.Select(f => ToFindingDto(f, repos, teams, ticketsByFinding, now)).ToList();
            return Results.Ok(new SbomReportDetailDto(summary, findingDtos, comments, audit));
        });

        // Create & Assign SBOM Report (SecurityAdmin & SecurityAnalyst) — optionally creates ServiceNow/Jira ticket in one step
        api.MapPost("/reports", async (
            CreateSbomReportRequest req,
            HttpContext ctx,
            ISbomStore store,
            TicketingService ticketing,
            INotificationDispatcher notifications,
            EmailEscalationService emailEscalation,
            CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repo = await store.GetRepositoryByIdAsync(req.RepositoryId, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            var team = await store.GetTeamByIdAsync(req.AssignedTeamId, ct);
            if (team is null) return Results.NotFound(new ApiErrorResponse("Assigned team not found."));

            var snapshot = req.SnapshotId.HasValue
                ? await store.GetSnapshotByIdAsync(req.SnapshotId.Value, ct)
                : await store.GetLatestSnapshotForRepoAsync(repo.Id, ct);
            if (snapshot is null) return Results.BadRequest(new ApiErrorResponse("Repository has no SBOM snapshot yet."));

            var repoFindings = (await store.ListFindingsAsync(ct)).Where(f => f.RepositoryId == repo.Id).ToList();
            List<VulnerabilityFindingRecord> selectedFindings;
            if (req.FindingIds is { Count: > 0 })
            {
                var set = req.FindingIds.ToHashSet();
                selectedFindings = repoFindings.Where(f => set.Contains(f.Id)).ToList();
            }
            else
            {
                selectedFindings = repoFindings.Where(f =>
                    !FindingStatuses.IsClosed(f.Status) &&
                    (!req.OnlyKev || f.IsKev) &&
                    (string.IsNullOrWhiteSpace(req.MinSeverity) || SeverityLevels.Rank(f.Severity) >= SeverityLevels.Rank(req.MinSeverity))).ToList();
            }

            var hasKev = selectedFindings.Any(f => f.IsKev);
            var highestSev = selectedFindings.OrderByDescending(f => SeverityLevels.Rank(f.Severity)).FirstOrDefault()?.Severity ?? SeverityLevels.Medium;
            var slaDue = req.SlaDueAt ?? PriorityScoringEngine.ComputeSlaDueAt(highestSev, hasKev, team);

            var report = await store.CreateReportAsync(new SbomReportRecord(
                Guid.NewGuid(),
                string.IsNullOrWhiteSpace(req.Title) ? $"{repo.Name} SBOM Remediation ({DateTimeOffset.UtcNow:yyyy-MM-dd})" : req.Title.Trim(),
                repo.Id, snapshot.Id, team.Id, req.AssignedOwnerId, user.Email,
                FindingStatuses.Assigned, slaDue, req.Notes ?? "", "{}", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow),
                selectedFindings.Select(f => f.Id).ToList(), ct);

            // Assign bundled findings to target team & SLA
            foreach (var f in selectedFindings)
            {
                await store.UpdateFindingAsync(f with
                {
                    AssignedTeamId = team.Id,
                    AssignedUserId = req.AssignedOwnerId ?? f.AssignedUserId,
                    Status = f.Status == FindingStatuses.New ? FindingStatuses.Assigned : f.Status,
                    SlaDueAt = f.SlaDueAt ?? slaDue,
                    UpdatedAt = DateTimeOffset.UtcNow
                }, ct);
            }

            await store.AddAuditLogAsync(user.UserId, user.Email, "ReportAssigned", "Report", report.Id.ToString(),
                $"{{\"team\":\"{team.Name}\",\"findingCount\":{selectedFindings.Count}}}", ct);

            // Optionally raise ServiceNow / Jira ticket in one step
            if (req.CreateTicket && req.TicketConnectorId.HasValue)
            {
                await ticketing.CreateTicketForReportAsync(req.TicketConnectorId.Value, report, repo, selectedFindings, user.Email, ct: ct);
            }

            await notifications.DispatchAsync(
                NotificationEventType.ReportAssigned,
                $"SBOM Report Assigned to {team.Name}: {report.Title}",
                $"{selectedFindings.Count} finding(s) assigned by {user.DisplayName} (KEV: {selectedFindings.Count(f => f.IsKev)}). SLA due {slaDue:yyyy-MM-dd}.",
                hasKev ? SeverityLevels.Critical : highestSev,
                ct: ct);

            // Also send ACS themed assignment email if ACS is configured
            try
            {
                await emailEscalation.SendNudgeAsync(new SendEmailNudgeRequest(
                    TeamId: team.Id, ReportId: report.Id, FindingId: null,
                    TemplateSlug: "report-assigned", OverrideRecipients: null, CustomNote: req.Notes), user.Email, ct);
            }
            catch { }

            return Results.Created($"/api/reports/{report.Id}", new OperationStatusResponse("Created", "SBOM report assigned.", report.Id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Update Report Status / Owner
        api.MapPatch("/reports/{id:guid}", async (Guid id, UpdateSbomReportRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var report = await store.GetReportByIdAsync(id, ct);
            if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
            var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (repo is null || !scope.CanManageReport(report, repo, user)) return ApiResults.Error(403, "Forbidden.");

            if (req.AssignedTeamId.HasValue && req.AssignedTeamId != report.AssignedTeamId && !user.HasGlobalVisibility)
                return ApiResults.Error(403, "Only Security Admins/Analysts can reassign reports to another team.");

            var nextStatus = string.IsNullOrWhiteSpace(req.Status) ? report.Status : req.Status;
            if (!FindingStatuses.IsValid(nextStatus))
                return Results.BadRequest(new ApiErrorResponse($"Invalid status '{nextStatus}'."));

            await store.UpdateReportAsync(report with
            {
                Status = nextStatus,
                AssignedTeamId = req.AssignedTeamId ?? report.AssignedTeamId,
                AssignedOwnerId = req.AssignedOwnerId ?? report.AssignedOwnerId,
                SlaDueAt = req.SlaDueAt ?? report.SlaDueAt,
                Notes = req.Notes ?? report.Notes,
                UpdatedAt = DateTimeOffset.UtcNow
            }, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ReportUpdated", "Report", id.ToString(), $"{{\"status\":\"{nextStatus}\"}}", ct);
            return Results.Ok(new OperationStatusResponse("Updated", "Report updated.", id));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Add Comment to Report
        api.MapPost("/reports/{id:guid}/comments", async (Guid id, CreateCommentRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (string.IsNullOrWhiteSpace(req.Body)) return Results.BadRequest(new ApiErrorResponse("Comment body is required."));
            var report = await store.GetReportByIdAsync(id, ct);
            if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
            var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (repo is null || !scope.CanContributeToReport(report, repo, user)) return ApiResults.Error(403, "Forbidden.");

            var created = await store.AddCommentAsync(new FindingCommentRecord(
                Guid.NewGuid(), null, id, user.UserId, user.DisplayName, req.Body.Trim(), DateTimeOffset.UtcNow), ct);
            return Results.Ok(created);
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead, AppRoles.TeamMember);

        // Export Assigned Report (CycloneDX JSON, SPDX JSON, CSV, Printable HTML/PDF)
        api.MapGet("/reports/{id:guid}/export", async (Guid id, string? format, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            var report = await store.GetReportByIdAsync(id, ct);
            if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
            var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
            if (repo is null || !scope.CanViewReport(report, repo, user)) return ApiResults.Error(403, "Forbidden.");

            var snap = await store.GetSnapshotByIdAsync(report.SnapshotId, ct);
            if (snap is null) return Results.NotFound(new ApiErrorResponse("Report snapshot not found."));

            var fmt = (format ?? "html").ToLowerInvariant();
            var safeName = $"report-{repo.Name}-{report.Id.ToString()[..8]}";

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

            var fids = (await store.ListReportFindingIdsAsync(id, ct)).ToHashSet();
            var findings = (await store.ListFindingsAsync(ct)).Where(f => fids.Contains(f.Id)).ToList();

            if (fmt == "csv")
            {
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}-findings.csv\"";
                return Results.Content(ReportExporter.BuildFindingsCsv(findings), "text/csv; charset=utf-8");
            }

            var comps = await store.ListComponentsForSnapshotAsync(snap.Id, ct);
            var team = await store.GetTeamByIdAsync(report.AssignedTeamId, ct);
            var html = ReportExporter.BuildPrintableHtmlSummary(report.Title, repo, snap, team, comps, findings, report.Notes, report.SlaDueAt);
            return Results.Content(html, "text/html; charset=utf-8");
        });

        // =====================================================================
        // Ticketing Actions & Inbound Two-Way Sync Webhooks
        // =====================================================================

        api.MapPost("/tickets", async (CreateTicketRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, TicketingService ticketing, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (req.FindingId.HasValue)
            {
                var finding = await store.GetFindingByIdAsync(req.FindingId.Value, ct);
                if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
                var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
                if (repo is null || !scope.CanManageRepository(repo, user))
                    return ApiResults.Error(403, "Forbidden.");
                var ticket = await ticketing.CreateTicketForFindingAsync(req.ConnectorId, finding, repo, user.Email, req.SummaryOverride, req.DescriptionOverride, ct);
                return Results.Ok(ticket);
            }
            if (req.ReportId.HasValue)
            {
                var report = await store.GetReportByIdAsync(req.ReportId.Value, ct);
                if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
                var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
                if (repo is null || !scope.CanManageReport(report, repo, user))
                    return ApiResults.Error(403, "Forbidden.");
                var fids = (await store.ListReportFindingIdsAsync(report.Id, ct)).ToHashSet();
                var findings = (await store.ListFindingsAsync(ct)).Where(f => fids.Contains(f.Id)).ToList();
                var ticket = await ticketing.CreateTicketForReportAsync(req.ConnectorId, report, repo, findings, user.Email, req.SummaryOverride, req.DescriptionOverride, ct);
                return Results.Ok(ticket);
            }

            return Results.BadRequest(new ApiErrorResponse("Provide either findingId or reportId."));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Manual ACS Email Reminder / Escalation (strictly scoped to caller's projects & teams)
        api.MapPost("/emails/nudge", async (SendEmailNudgeRequest req, HttpContext ctx, ISbomStore store, ProjectAccessResolver projectAccess, EmailEscalationService escalation, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (!user.HasGlobalVisibility)
            {
                if (!req.TeamId.HasValue && !req.ReportId.HasValue && !req.FindingId.HasValue)
                    return ApiResults.Error(403, "Forbidden: global email notifications require SecurityAdmin or SecurityAnalyst role.");

                var scope = await projectAccess.ResolveForUserAsync(user, ct);
                if (req.FindingId.HasValue)
                {
                    var finding = await store.GetFindingByIdAsync(req.FindingId.Value, ct);
                    if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
                    var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
                    if (repo is null || !scope.CanManageRepository(repo, user))
                        return ApiResults.Error(403, "Forbidden: you cannot send notifications for another project's finding.");
                }
                if (req.ReportId.HasValue)
                {
                    var report = await store.GetReportByIdAsync(req.ReportId.Value, ct);
                    if (report is null) return Results.NotFound(new ApiErrorResponse("Report not found."));
                    var repo = await store.GetRepositoryByIdAsync(report.RepositoryId, ct);
                    if (repo is null || !scope.CanManageReport(report, repo, user))
                        return ApiResults.Error(403, "Forbidden: you cannot send notifications for another project's report.");
                }
                if (req.TeamId.HasValue && !user.CanManageTeam(req.TeamId.Value))
                    return ApiResults.Error(403, "Forbidden: you cannot send notifications for another team.");
            }

            var log = await escalation.SendNudgeAsync(req, user.Email, ct);
            return Results.Ok(log);
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Inbound Two-Way Sync Webhooks (verified by connector webhook secret)
        app.MapPost("/api/webhooks/servicenow/{connectorId:guid}", async (
            Guid connectorId, HttpContext ctx, ISbomStore store, ISecretProtector protector, TicketingService ticketing, CancellationToken ct) =>
        {
            var (valid, rawBody) = await VerifyWebhookSecretAsync(connectorId, ctx, store, protector, ct);
            if (!valid) return Results.Unauthorized();

            var payload = JsonSerializer.Deserialize(rawBody, AppJsonSerializerContext.Default.ServiceNowWebhookPayload);
            if (payload is null || string.IsNullOrWhiteSpace(payload.SysId))
                return Results.BadRequest(new ApiErrorResponse("Invalid ServiceNow webhook payload."));

            var ticket = await store.FindLinkedTicketByExternalIdAsync(connectorId, payload.SysId, ct);
            if (ticket is not null)
                await ticketing.ApplyInboundTicketStatusAsync(ticket, "ServiceNow", payload.State, ct);
            return Results.Ok(new OperationStatusResponse("Processed", "ServiceNow status synced."));
        });

        app.MapPost("/api/webhooks/jira/{connectorId:guid}", async (
            Guid connectorId, HttpContext ctx, ISbomStore store, ISecretProtector protector, TicketingService ticketing, CancellationToken ct) =>
        {
            var (valid, rawBody) = await VerifyWebhookSecretAsync(connectorId, ctx, store, protector, ct);
            if (!valid) return Results.Unauthorized();

            var payload = JsonSerializer.Deserialize(rawBody, AppJsonSerializerContext.Default.JiraWebhookPayload);
            var issue = payload?.Issue;
            if (issue is null || string.IsNullOrWhiteSpace(issue.Id))
                return Results.BadRequest(new ApiErrorResponse("Invalid Jira webhook payload."));

            var ticket = await store.FindLinkedTicketByExternalIdAsync(connectorId, issue.Id, ct)
                ?? await store.FindLinkedTicketByExternalIdAsync(connectorId, issue.Key, ct);
            var statusName = issue.Fields?.Status?.Name;
            if (ticket is not null && !string.IsNullOrWhiteSpace(statusName))
                await ticketing.ApplyInboundTicketStatusAsync(ticket, "Jira", statusName, ct);
            return Results.Ok(new OperationStatusResponse("Processed", "Jira status synced."));
        });
    }

    private static async Task<(bool Valid, string RawBody)> VerifyWebhookSecretAsync(
        Guid connectorId, HttpContext ctx, ISbomStore store, ISecretProtector protector, CancellationToken ct)
    {
        var connector = await store.GetTicketingConnectorAsync(connectorId, ct);
        if (connector is null || !connector.IsEnabled) return (false, "");

        using var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8);
        var rawBody = await sr.ReadToEndAsync(ct);

        if (string.IsNullOrWhiteSpace(connector.WebhookSecretEncrypted))
            return (true, rawBody);

        var expected = await protector.UnprotectAsync(connector.WebhookSecretEncrypted, ct);
        if (ctx.Request.Headers.TryGetValue("X-Webhook-Secret", out var direct) &&
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(direct.ToString()), Encoding.UTF8.GetBytes(expected)))
        {
            return (true, rawBody);
        }

        if (ctx.Request.Headers.TryGetValue("X-Hub-Signature-256", out var sigHeader))
        {
            var expectedSig = "sha256=" + Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(rawBody))).ToLowerInvariant();
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(sigHeader.ToString()), Encoding.UTF8.GetBytes(expectedSig)))
                return (true, rawBody);
        }

        return (false, "");
    }

    private static (bool Ok, IResult? Error) AuthorizeFindingMutation(
        AuthenticatedUser user,
        ResolvedProjectAccess scope,
        RepositoryRecord repo,
        VulnerabilityFindingRecord finding,
        UpdateFindingTriageRequest req)
    {
        if (user.HasGlobalVisibility) return (true, null);

        // Enforce strict project-level isolation AND contributor role/grant
        if (!scope.CanContributeToRepository(repo, user))
            return (false, ApiResults.Error(403, "Forbidden: finding belongs to a project or scope you cannot modify."));

        // Risk acceptance requires SecurityAnalyst or SecurityAdmin
        if (string.Equals(req.Status, FindingStatuses.AcceptedRisk, StringComparison.OrdinalIgnoreCase))
            return (false, ApiResults.Error(403, "Only Security Analysts or Security Admins may approve risk acceptances."));

        // Cross-team reassignment requires global security role
        if (req.AssignedTeamId.HasValue && req.AssignedTeamId != finding.AssignedTeamId)
            return (false, ApiResults.Error(403, "Only Security Analysts or Security Admins may reassign findings across teams."));

        // Within-team owner reassignment, SLA overrides, or FalsePositive triage require Lead access on this project
        if (!scope.CanManageRepository(repo, user))
        {
            if (req.AssignedUserId.HasValue || req.SlaDueAt.HasValue ||
                string.Equals(req.Status, FindingStatuses.FalsePositive, StringComparison.OrdinalIgnoreCase))
            {
                return (false, ApiResults.Error(403, "TeamLead (with project Lead access) or Security role is required for reassignment or FalsePositive triage."));
            }
        }

        return (true, null);
    }

    private static FindingListItemDto ToFindingDto(
        VulnerabilityFindingRecord f,
        Dictionary<Guid, RepositoryRecord> repos,
        Dictionary<Guid, string> teams,
        Dictionary<Guid, IReadOnlyList<LinkedTicketRecord>> ticketsByFinding,
        DateTimeOffset now)
    {
        repos.TryGetValue(f.RepositoryId, out var repo);
        var isOverdue = !FindingStatuses.IsClosed(f.Status) && f.SlaDueAt.HasValue && f.SlaDueAt.Value < now;
        return new FindingListItemDto(
            f.Id, f.RepositoryId, repo?.Name ?? "Unknown", repo?.ProjectName ?? "",
            f.SnapshotId, f.CveId, f.AdvisoryId, f.Title, f.Description,
            f.PackagePurl, f.PackageName, f.PackageVersion, f.Ecosystem, f.FixedVersion, f.IsDirect,
            f.Severity, f.CvssScore, f.EpssScore, f.EpssPercentile,
            f.IsKev, f.KevDateAdded, f.KevDueDate, f.KevRansomwareUse,
            f.PwnWatchActive, f.PwnWatchUrl, f.CveNowActive, f.CveNowUrl,
            f.PriorityScore, f.Status, f.AssignedTeamId,
            f.AssignedTeamId.HasValue ? teams.GetValueOrDefault(f.AssignedTeamId.Value) : null,
            f.AssignedUserId, f.SlaDueAt, isOverdue,
            f.RiskAcceptanceReason, f.RiskApprovedBy, f.RiskExpiresAt,
            ticketsByFinding.GetValueOrDefault(f.Id) ?? [],
            f.FirstSeenAt, f.LastSeenAt, f.UpdatedAt);
    }

    private static SbomReportListItemDto ToReportDto(
        SbomReportRecord r,
        Dictionary<Guid, RepositoryRecord> repos,
        Dictionary<Guid, string> teams,
        IReadOnlyList<VulnerabilityFindingRecord> findings,
        IReadOnlyList<LinkedTicketRecord> tickets,
        DateTimeOffset now)
    {
        repos.TryGetValue(r.RepositoryId, out var repo);
        return new SbomReportListItemDto(
            r.Id, r.Title, r.RepositoryId, repo?.Name ?? "Unknown", repo?.ProjectName ?? "",
            r.SnapshotId, r.AssignedTeamId, teams.GetValueOrDefault(r.AssignedTeamId, "Unknown Team"),
            r.AssignedOwnerId, r.AssignedBy, r.Status, r.SlaDueAt,
            !FindingStatuses.IsClosed(r.Status) && r.SlaDueAt < now,
            r.Notes, findings.Count,
            findings.Count(f => !FindingStatuses.IsClosed(f.Status)),
            findings.Count(f => f.IsKev),
            findings.Count(f => f.Severity == SeverityLevels.Critical),
            tickets, r.CreatedAt, r.UpdatedAt);
    }
}
