using System.Globalization;
using System.Text;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.Audit;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Siem;

namespace SbomTracker.Api.Endpoints;

/// <summary>
/// Enterprise controls: tamper-evident audit log, SIEM forwarding, session governance, API tokens and VEX.
/// Reading the audit log is open to SecurityAdmin and SecurityAnalyst; every change here is SecurityAdmin only.
/// API tokens are refused on /api/admin/* by the auth middleware.
/// </summary>
public static class EnterpriseEndpoints
{
    public static void MapEnterpriseEndpoints(this WebApplication app)
    {
        var admin = app.MapGroup("/api/admin").RequireAuthenticated();
        var api = app.MapGroup("/api").RequireAuthenticated();

        // ---------------- Audit log ----------------
        admin.MapGet("/audit-logs", async (string? actor, string? action, string? entityType, string? entityId,
            DateTimeOffset? from, DateTimeOffset? to, long? beforeId, int? limit, ISbomStore store, CancellationToken ct) =>
        {
            var size = Math.Clamp(limit ?? 100, 1, 500);
            var items = await store.SearchAuditLogsAsync(new AuditLogQuery(actor, action, entityType, entityId, from, to, beforeId, size + 1), ct);
            var page = items.Take(size).ToList();
            return Results.Ok(new AuditLogPageDto(page, items.Count > size ? page[^1].Id : null));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapGet("/audit-logs/export", async (string? format, string? actor, string? action, string? entityType,
            DateTimeOffset? from, DateTimeOffset? to, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var fmt = (format ?? "jsonl").ToLowerInvariant();
            if (fmt is not ("jsonl" or "csv")) return Results.BadRequest(new ApiErrorResponse("Supported formats: jsonl, csv."));

            // Newest-first pages, then emitted oldest-first so the file reads as a chain. Capped at 100,000 entries.
            var rows = new List<AuditLogRecord>();
            long? before = null;
            while (rows.Count < 100_000)
            {
                var page = await store.SearchAuditLogsAsync(new AuditLogQuery(actor, action, entityType, null, from, to, before, 5000), ct);
                if (page.Count == 0) break;
                rows.AddRange(page);
                before = page[^1].Id;
                if (page.Count < 5000) break;
            }
            rows.Reverse();
            await store.AddAuditLogAsync(user.UserId, user.Email, "AuditLogExported", "AuditLog", "export",
                $"{{\"format\":\"{fmt}\",\"entries\":{rows.Count}}}", ct);

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"muster-audit-{stamp}.{fmt}\"";
            if (fmt == "csv")
            {
                var sb = new StringBuilder("id,created_at,actor_email,actor_id,action,entity_type,entity_id,details_json,prev_hash,entry_hash\n");
                foreach (var e in rows)
                    sb.Append(string.Join(',', e.Id.ToString(CultureInfo.InvariantCulture), AuditChain.FormatTimestamp(e.CreatedAt),
                        ReportExporter.Csv(e.ActorEmail), e.ActorId?.ToString() ?? "", ReportExporter.Csv(e.Action), ReportExporter.Csv(e.EntityType),
                        ReportExporter.Csv(e.EntityId), ReportExporter.Csv(e.DetailsJson), e.PrevHash ?? "", e.EntryHash ?? "")).Append('\n');
                return Results.Content(sb.ToString(), "text/csv; charset=utf-8");
            }
            // JSON Lines: the same wire shape the webhook destination uses, one entry per line.
            var lines = new StringBuilder();
            foreach (var e in rows) lines.Append(SiemPayloads.WebhookBody([e])).Append('\n');
            return Results.Content(lines.ToString(), "application/x-ndjson; charset=utf-8");
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapGet("/audit-logs/verify", async (HttpContext ctx, AuditChainService chain, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var r = await chain.VerifyAsync(ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, r.Valid ? "AuditChainVerified" : "AuditChainTamperDetected", "AuditLog", "chain",
                $"{{\"valid\":{(r.Valid ? "true" : "false")},\"entries\":{r.EntriesChecked},\"brokenAt\":{(r.BrokenAtEntryId?.ToString(CultureInfo.InvariantCulture) ?? "null")}}}", ct);
            return Results.Ok(ToIntegrityDto(r));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/audit-logs/checkpoint", async (AuditChainService chain, CancellationToken ct) =>
        {
            var cp = await chain.CreateCheckpointAsync(ct);
            return cp is null
                ? Results.Ok(new OperationStatusResponse("Unchanged", "No new audit entries since the last checkpoint."))
                : Results.Ok(ToCheckpointDto(cp));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // ---------------- SIEM destinations ----------------
        admin.MapGet("/siem-destinations", async (ISbomStore store, CancellationToken ct) =>
        {
            var head = await store.GetAuditHeadAsync(ct);
            var list = await store.ListSiemDestinationsAsync(ct);
            return Results.Ok(list.Select(d => ToSiemDto(d, head?.LastId ?? 0)).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/siem-destinations", async (UpsertSiemDestinationRequest req, HttpContext ctx, ISbomStore store,
            ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var error = ValidateSiem(req, existing: null);
            if (error is not null) return Results.BadRequest(new ApiErrorResponse(error));
            var head = await store.GetAuditHeadAsync(ct);
            var startCursor = string.Equals(req.StartFrom, "Beginning", StringComparison.OrdinalIgnoreCase) ? 0 : head?.LastId ?? 0;
            var saved = await store.UpsertSiemDestinationAsync(await BuildSiemRecord(req, null, protector, user.Email, startCursor, ct), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SiemDestinationCreated", "SiemDestination", saved.Id.ToString(),
                $"{{\"name\":\"{AuditJson.S(saved.Name)}\",\"kind\":\"{saved.Kind}\",\"auth\":\"{saved.AuthMode}\",\"startFrom\":{startCursor}}}", ct);
            return Results.Ok(ToSiemDto(saved, head?.LastId ?? 0));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/siem-destinations/{id:guid}", async (Guid id, UpsertSiemDestinationRequest req, HttpContext ctx, ISbomStore store,
            ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetSiemDestinationAsync(id, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("SIEM destination not found."));
            var error = ValidateSiem(req, existing);
            if (error is not null) return Results.BadRequest(new ApiErrorResponse(error));
            var saved = await store.UpsertSiemDestinationAsync(await BuildSiemRecord(req, existing, protector, user.Email, existing.CursorAuditId, ct), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SiemDestinationUpdated", "SiemDestination", id.ToString(),
                $"{{\"name\":\"{AuditJson.S(saved.Name)}\",\"enabled\":{(saved.IsEnabled ? "true" : "false")},\"secretChanged\":{(!string.IsNullOrEmpty(req.Secret) ? "true" : "false")}}}", ct);
            var head = await store.GetAuditHeadAsync(ct);
            return Results.Ok(ToSiemDto(saved, head?.LastId ?? 0));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/siem-destinations/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetSiemDestinationAsync(id, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("SIEM destination not found."));
            await store.DeleteSiemDestinationAsync(id, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SiemDestinationDeleted", "SiemDestination", id.ToString(),
                $"{{\"name\":\"{AuditJson.S(existing.Name)}\"}}", ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "SIEM destination removed.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/siem-destinations/test", async (UpsertSiemDestinationRequest req, SiemForwarder forwarder, CancellationToken ct) =>
        {
            var error = ValidateSiem(req, existing: null);
            if (error is not null) return Results.Ok(new SiemTestResultDto(false, error, null));
            var draft = await BuildSiemRecord(req, null, null, "test", 0, ct);
            return Results.Ok(await forwarder.TestAsync(draft, req.Secret, ct));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/siem-destinations/{id:guid}/test", async (Guid id, ISbomStore store, ISecretProtector protector,
            SiemForwarder forwarder, CancellationToken ct) =>
        {
            var d = await store.GetSiemDestinationAsync(id, ct);
            if (d is null) return Results.NotFound(new ApiErrorResponse("SIEM destination not found."));
            var secret = string.IsNullOrWhiteSpace(d.SecretEncrypted) ? null : await protector.UnprotectAsync(d.SecretEncrypted, ct);
            return Results.Ok(await forwarder.TestAsync(d, secret, ct));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/siem-destinations/{id:guid}/send-now", async (Guid id, ISbomStore store, SiemForwarder forwarder, CancellationToken ct) =>
        {
            var d = await store.GetSiemDestinationAsync(id, ct);
            if (d is null) return Results.NotFound(new ApiErrorResponse("SIEM destination not found."));
            if (!d.IsEnabled) return ApiResults.Error(409, "This destination is disabled.");
            var (sent, error) = await forwarder.ForwardAsync(d, ct);
            return error is null
                ? Results.Ok(new OperationStatusResponse("Sent", $"Delivered {sent} event(s)."))
                : ApiResults.Error(502, $"Delivered {sent} event(s), then failed.", error);
        }).RequireRoles(AppRoles.SecurityAdmin);

        // ---------------- Sessions ----------------
        admin.MapGet("/sessions", async (HttpContext ctx, ISbomStore store, AuthSessionService sessions, CancellationToken ct) =>
        {
            var current = ctx.GetCurrentSessionId();
            var (idle, _) = await sessions.GetSessionPolicyAsync(ct);
            var list = await store.ListActiveSessionsAsync(ct);
            return Results.Ok(list.Select(x =>
            {
                var last = x.Session.LastSeenAt ?? x.Session.CreatedAt;
                var idleExpiry = idle > 0 ? Min(last.AddMinutes(idle), x.Session.ExpiresAt) : x.Session.ExpiresAt;
                return new ActiveSessionDto(x.Session.Id, x.User.Id, x.User.Email, x.User.DisplayName, x.Session.AuthMethod,
                    x.Session.IpAddress, x.Session.UserAgent, x.Session.CreatedAt, last, x.Session.ExpiresAt, idleExpiry, x.Session.Id == current);
            }).Where(s => s.IdleExpiresAt > DateTimeOffset.UtcNow).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/sessions/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var session = await store.GetSessionByIdAsync(id, ct);
            if (session is null) return Results.NotFound(new ApiErrorResponse("Session not found or already ended."));
            await store.DeleteSessionByIdAsync(id, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SessionRevoked", "User", session.UserId.ToString(),
                $"{{\"sessionId\":\"{id}\",\"ip\":\"{AuditJson.S(session.IpAddress)}\"}}", ct);
            return Results.Ok(new OperationStatusResponse("Revoked", "Session revoked.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/users/{userId:guid}/revoke-sessions", async (Guid userId, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var target = await store.GetUserByIdAsync(userId, ct);
            if (target is null) return Results.NotFound(new ApiErrorResponse("User not found."));
            var removed = await store.DeleteSessionsForUserAsync(userId, ct);
            // Offboarding: tokens the user created stop working too.
            var tokens = (await store.ListApiTokensAsync(ct)).Where(t => t.UserId == userId && t.RevokedAt is null).ToList();
            foreach (var t in tokens) await store.RevokeApiTokenAsync(t.Id, user.Email, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "UserSessionsRevoked", "User", userId.ToString(),
                $"{{\"email\":\"{AuditJson.S(target.Email)}\",\"sessions\":{removed},\"apiTokens\":{tokens.Count}}}", ct);
            return Results.Ok(new OperationStatusResponse("Revoked",
                $"Signed {target.Email} out of {removed} session(s){(tokens.Count > 0 ? $" and revoked {tokens.Count} API token(s) they created" : "")}.", userId));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapGet("/session-policy", async (AuthSessionService sessions, Microsoft.Extensions.Options.IOptions<SbomTracker.Api.Configuration.AuthOptions> auth, CancellationToken ct) =>
        {
            var (idle, max) = await sessions.GetSessionPolicyAsync(ct);
            return Results.Ok(new SessionPolicyDto(idle, max, Math.Max(1, auth.Value.SessionLifetimeHours)));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/session-policy", async (UpdateSessionPolicyRequest req, HttpContext ctx, ISbomStore store, AuthSessionService sessions,
            Microsoft.Extensions.Options.IOptions<SbomTracker.Api.Configuration.AuthOptions> auth, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (req.IdleTimeoutMinutes is { } idle && idle != 0 && (idle < 5 || idle > 1440))
                return Results.BadRequest(new ApiErrorResponse("Idle timeout must be 0 (off) or between 5 and 1440 minutes."));
            if (req.MaxConcurrentSessions is { } max && (max < 0 || max > 20))
                return Results.BadRequest(new ApiErrorResponse("Maximum concurrent sessions must be between 0 (unlimited) and 20."));
            if (req.IdleTimeoutMinutes is { } i)
                await store.SetAppSettingAsync(AuthSessionService.IdleTimeoutSetting, i.ToString(CultureInfo.InvariantCulture), user.Email, ct);
            if (req.MaxConcurrentSessions is { } m)
                await store.SetAppSettingAsync(AuthSessionService.MaxConcurrentSetting, m.ToString(CultureInfo.InvariantCulture), user.Email, ct);
            sessions.InvalidateSessionPolicyCache();
            var (newIdle, newMax) = await sessions.GetSessionPolicyAsync(ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SessionPolicyUpdated", "Settings", "session",
                $"{{\"idleTimeoutMinutes\":{newIdle},\"maxConcurrentSessions\":{newMax}}}", ct);
            return Results.Ok(new SessionPolicyDto(newIdle, newMax, Math.Max(1, auth.Value.SessionLifetimeHours)));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // ---------------- API tokens ----------------
        admin.MapGet("/api-tokens", async (ISbomStore store, CancellationToken ct) =>
        {
            var users = (await store.ListUsersAsync(ct)).ToDictionary(u => u.Id);
            var now = DateTimeOffset.UtcNow;
            return Results.Ok((await store.ListApiTokensAsync(ct)).Select(t => ToTokenDto(t, users, now)).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/api-tokens", async (CreateApiTokenRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var name = req.Name?.Trim() ?? "";
            if (name.Length is < 3 or > 80) return Results.BadRequest(new ApiErrorResponse("Name must be 3 to 80 characters."));
            if (req.Role is not (AppRoles.ReadOnly or AppRoles.TeamMember or AppRoles.TeamLead or AppRoles.SecurityAnalyst))
                return Results.BadRequest(new ApiErrorResponse("Role must be ReadOnly, TeamMember, TeamLead or SecurityAnalyst. Tokens can't be SecurityAdmin."));
            if (req.ExpiresInDays is < 1 or > 365)
                return Results.BadRequest(new ApiErrorResponse("Tokens expire after 1 to 365 days."));
            var teamIds = (req.TeamIds ?? []).Distinct().ToList();
            if (req.Role is AppRoles.TeamMember or AppRoles.TeamLead && teamIds.Count == 0)
                return Results.BadRequest(new ApiErrorResponse("Team roles need at least one team."));
            var known = (await store.ListTeamsAsync(ct)).Select(t => t.Id).ToHashSet();
            if (teamIds.Any(t => !known.Contains(t))) return Results.BadRequest(new ApiErrorResponse("Unknown team."));
            if (req.Role == AppRoles.SecurityAnalyst) teamIds = [];

            var secret = AuthSessionService.NewApiTokenSecret();
            var created = await store.CreateApiTokenAsync(new ApiTokenRecord(Guid.NewGuid(), name, secret[..12],
                AuthSessionService.HashToken(secret), user.UserId, req.Role, teamIds, user.Email, DateTimeOffset.UtcNow,
                DateTimeOffset.UtcNow.AddDays(req.ExpiresInDays), null, null, null), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ApiTokenCreated", "ApiToken", created.Id.ToString(),
                $"{{\"name\":\"{AuditJson.S(name)}\",\"role\":\"{req.Role}\",\"teams\":{teamIds.Count},\"expiresAt\":\"{created.ExpiresAt:O}\"}}", ct);
            var users = (await store.ListUsersAsync(ct)).ToDictionary(u => u.Id);
            return Results.Ok(new CreateApiTokenResponse(ToTokenDto(created, users, DateTimeOffset.UtcNow), secret));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/api-tokens/{id:guid}/revoke", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var token = (await store.ListApiTokensAsync(ct)).FirstOrDefault(t => t.Id == id);
            if (token is null) return Results.NotFound(new ApiErrorResponse("API token not found."));
            await store.RevokeApiTokenAsync(id, user.Email, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ApiTokenRevoked", "ApiToken", id.ToString(),
                $"{{\"name\":\"{AuditJson.S(token.Name)}\"}}", ct);
            return Results.Ok(new OperationStatusResponse("Revoked", "API token revoked.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // ---------------- VEX ----------------
        api.MapPut("/findings/{id:guid}/vex", async (Guid id, UpdateFindingVexRequest req, HttpContext ctx, ISbomStore store,
            ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var finding = await store.GetFindingByIdAsync(id, ct);
            if (finding is null) return Results.NotFound(new ApiErrorResponse("Finding not found."));
            var repo = await store.GetRepositoryByIdAsync(finding.RepositoryId, ct);
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (repo is null || !scope.CanViewFinding(finding, repo, user)) return ApiResults.Error(403, "Forbidden.");
            // A "not affected" statement is published to customers, so it needs Lead access on the project or a security role.
            if (!user.HasGlobalVisibility && !scope.CanManageFinding(finding, repo, user))
                return ApiResults.Error(403, "A TeamLead for this project or a security role is required to publish a VEX statement.");

            var justification = string.IsNullOrWhiteSpace(req.Justification) ? null : req.Justification.Trim();
            if (justification is not null && !VexJustifications.IsValid(justification))
                return Results.BadRequest(new ApiErrorResponse("Unknown justification.", string.Join(", ", VexJustifications.All)));
            var impact = string.IsNullOrWhiteSpace(req.ImpactStatement) ? null : req.ImpactStatement.Trim();
            if (impact is { Length: > 2000 }) return Results.BadRequest(new ApiErrorResponse("Impact statement is limited to 2000 characters."));

            await store.UpsertFindingVexAsync(new FindingVexRecord(id, justification, impact, user.Email, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "VexStatementUpdated", "Finding", id.ToString(),
                $"{{\"justification\":\"{AuditJson.S(justification)}\",\"hasImpactStatement\":{(impact is null ? "false" : "true")}}}", ct);
            var saved = await store.GetFindingVexAsync(id, ct);
            return Results.Ok(new FindingVexDto(saved!.Justification, saved.ImpactStatement, saved.UpdatedBy, saved.UpdatedAt));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        api.MapGet("/repositories/{id:guid}/vex", async (Guid id, string? format, HttpContext ctx, ISbomStore store,
            ProjectAccessResolver projectAccess, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var repo = await store.GetRepositoryByIdAsync(id, ct);
            var scope = await projectAccess.ResolveForUserAsync(user, ct);
            if (repo is null) return Results.NotFound(new ApiErrorResponse("Repository not found."));
            if (!scope.CanViewRepository(repo, user)) return ApiResults.Error(403, "Forbidden.");

            var snapshot = await store.GetLatestSnapshotForRepoAsync(id, ct);
            var vexByFinding = (await store.ListFindingVexAsync(ct)).ToDictionary(v => v.FindingId);
            var items = (await store.ListFindingsAsync(ct))
                .Where(f => f.RepositoryId == id && scope.CanViewFinding(f, repo, user))
                .Select(f => new VexExporter.VexItem(f, vexByFinding.GetValueOrDefault(f.Id)))
                .ToList();
            var now = DateTimeOffset.UtcNow;
            var safeName = string.Concat(repo.Name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-'));
            var fmt = (format ?? "openvex").ToLowerInvariant();
            if (fmt == "openvex")
            {
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}.openvex.json\"";
                return Results.Content(VexExporter.BuildOpenVex(repo, snapshot, items, "Muster", now), "application/json; charset=utf-8");
            }
            if (fmt == "cyclonedx")
            {
                ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"{safeName}.vex.cdx.json\"";
                return Results.Content(VexExporter.BuildCycloneDxVex(repo, snapshot, items, now), "application/vnd.cyclonedx+json; charset=utf-8");
            }
            return Results.BadRequest(new ApiErrorResponse("Supported formats: openvex, cyclonedx."));
        });
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

    private static AuditCheckpointDto ToCheckpointDto(AuditCheckpointRecord c) =>
        new(c.Id, c.LastEntryId, c.HeadHash, c.EntryCount, c.KeyId, c.CreatedAt);

    private static AuditIntegrityDto ToIntegrityDto(AuditVerificationResult r) =>
        new(r.Valid, r.EntriesChecked, r.HeadEntryId, r.HeadHash, r.BrokenAtEntryId, r.Problem, r.CheckpointsChecked,
            r.LatestCheckpoint is null ? null : ToCheckpointDto(r.LatestCheckpoint), r.VerifiedAt);

    private static SiemDestinationDto ToSiemDto(SiemDestinationRecord d, long headId) => new(
        d.Id, d.Name, d.Kind, d.EndpointUrl, d.AuthMode, d.AzureCloud, d.TenantId, d.ClientId, d.DcrImmutableId, d.StreamName,
        d.SplunkIndex, d.SplunkSourceType, !string.IsNullOrWhiteSpace(d.SecretEncrypted), d.IsEnabled, d.CursorAuditId,
        d.EventsDelivered, Math.Max(0, headId - d.CursorAuditId), d.LastDeliveryAt, d.LastError, d.CreatedAt);

    private static ApiTokenDto ToTokenDto(ApiTokenRecord t, Dictionary<Guid, UserRecord> users, DateTimeOffset now) => new(
        t.Id, t.Name, t.TokenPrefix, t.UserId, users.TryGetValue(t.UserId, out var u) ? u.Email : "", t.Role, t.TeamIds,
        t.CreatedBy, t.CreatedAt, t.ExpiresAt, t.LastUsedAt, t.RevokedAt, t.RevokedBy,
        t.RevokedAt is not null ? "Revoked" : t.ExpiresAt <= now ? "Expired" : "Active");

    private static readonly System.Text.RegularExpressions.Regex DcrIdPattern =
        new("^dcr-[0-9a-f]{32}$", System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
    private static readonly System.Text.RegularExpressions.Regex StreamPattern =
        new("^Custom-[A-Za-z0-9_]{1,100}$|^Microsoft-[A-Za-z0-9_]{1,100}$", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1));

    /// <summary>Returns a user-facing error, or null when the request is valid.</summary>
    public static string? ValidateSiem(UpsertSiemDestinationRequest req, SiemDestinationRecord? existing)
    {
        if (string.IsNullOrWhiteSpace(req.Name) || req.Name.Trim().Length > 80) return "Name is required (up to 80 characters).";
        if (!Uri.TryCreate(req.EndpointUrl?.Trim(), UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps)
            return "The endpoint must be an absolute https:// URL.";
        if (!string.IsNullOrEmpty(url.UserInfo)) return "Put credentials in the secret field, not in the URL.";
        var hasNewSecret = !string.IsNullOrWhiteSpace(req.Secret);
        // Changing where or how events go invalidates the stored secret, so a stored credential can't be redirected.
        var bindingChanged = existing is not null &&
            (!string.Equals(existing.EndpointUrl, url.AbsoluteUri, StringComparison.Ordinal) || existing.Kind != req.Kind || existing.AuthMode != req.AuthMode);
        var hasSecret = hasNewSecret || (existing is not null && !bindingChanged && !string.IsNullOrWhiteSpace(existing.SecretEncrypted));

        if (req.Kind != SiemKinds.Sentinel && SiemNetwork.IsInternalHost(url.Host))
            return "SIEM endpoints must be public hosts, not localhost, link-local or private network addresses.";

        switch (req.Kind)
        {
            case SiemKinds.Sentinel:
                if (req.AuthMode is not (SiemAuthModes.ManagedIdentity or SiemAuthModes.ClientSecret))
                    return "Sentinel uses ManagedIdentity or ClientSecret authentication.";
                // The Azure Monitor token is only ever sent to Azure Monitor ingestion hosts for the chosen cloud.
                if (!SiemNetwork.IsAzureMonitorIngestionHost(url.Host, req.AzureCloud ?? "Public"))
                    return "The Sentinel endpoint must be an Azure Monitor logs ingestion endpoint (…ingest.monitor.azure.com, .azure.us or .azure.cn for the chosen cloud).";
                if (string.IsNullOrWhiteSpace(req.DcrImmutableId) || !DcrIdPattern.IsMatch(req.DcrImmutableId.Trim()))
                    return "Enter the DCR immutable ID (dcr- followed by 32 hex characters), from the data collection rule's overview page.";
                if (string.IsNullOrWhiteSpace(req.StreamName) || !StreamPattern.IsMatch(req.StreamName.Trim()))
                    return "Enter the DCR stream name, for example Custom-MusterAudit.";
                if (req.AzureCloud is not (null or "Public" or "USGovernment" or "China")) return "Azure cloud must be Public, USGovernment or China.";
                if (req.AuthMode == SiemAuthModes.ClientSecret)
                {
                    if (!Guid.TryParse(req.TenantId, out _) || !Guid.TryParse(req.ClientId, out _))
                        return "Client secret authentication needs the tenant ID and client ID (GUIDs).";
                    if (!hasSecret) return bindingChanged ? "The endpoint or auth changed: enter the client secret again." : "Enter the client secret.";
                }
                else if (!string.IsNullOrWhiteSpace(req.ClientId) && !Guid.TryParse(req.ClientId, out _))
                    return "The user-assigned managed identity client ID must be a GUID (leave blank for the system-assigned identity).";
                return null;
            case SiemKinds.Splunk:
                if (req.AuthMode != SiemAuthModes.HecToken) return "Splunk uses an HTTP Event Collector token.";
                if (!url.AbsolutePath.Contains("/services/collector", StringComparison.OrdinalIgnoreCase))
                    return "Use the HEC event endpoint, for example https://splunk.example.com:8088/services/collector/event.";
                if (!hasSecret) return bindingChanged ? "The endpoint changed: enter the HEC token again." : "Enter the HEC token.";
                return null;
            case SiemKinds.Webhook:
                if (req.AuthMode != SiemAuthModes.HmacSecret) return "Webhooks are signed with an HMAC secret.";
                if (!hasSecret) return bindingChanged ? "The endpoint changed: enter the signing secret again." : "Enter a signing secret.";
                if (hasNewSecret && req.Secret!.Length < 16) return "The signing secret must be at least 16 characters.";
                return null;
            default:
                return "Kind must be Sentinel, Splunk or Webhook.";
        }
    }

    private static async Task<SiemDestinationRecord> BuildSiemRecord(UpsertSiemDestinationRequest req, SiemDestinationRecord? existing,
        ISecretProtector? protector, string actor, long cursor, CancellationToken ct)
    {
        var url = new Uri(req.EndpointUrl.Trim()).AbsoluteUri;
        var bindingChanged = existing is not null &&
            (!string.Equals(existing.EndpointUrl, url, StringComparison.Ordinal) || existing.Kind != req.Kind || existing.AuthMode != req.AuthMode);
        string secretEncrypted;
        if (req.AuthMode == SiemAuthModes.ManagedIdentity) secretEncrypted = "";
        else if (!string.IsNullOrWhiteSpace(req.Secret)) secretEncrypted = protector is null ? "" : await protector.ProtectAsync(req.Secret, ct);
        else secretEncrypted = existing is not null && !bindingChanged ? existing.SecretEncrypted : "";

        var isSentinel = req.Kind == SiemKinds.Sentinel;
        return new SiemDestinationRecord(
            existing?.Id ?? Guid.NewGuid(), req.Name.Trim(), req.Kind, url, req.AuthMode,
            isSentinel ? req.AzureCloud ?? "Public" : "Public",
            isSentinel && req.AuthMode == SiemAuthModes.ClientSecret ? req.TenantId?.Trim() : null,
            isSentinel && !string.IsNullOrWhiteSpace(req.ClientId) ? req.ClientId.Trim() : null,
            isSentinel ? req.DcrImmutableId?.Trim() : null,
            isSentinel ? req.StreamName?.Trim() : null,
            req.Kind == SiemKinds.Splunk && !string.IsNullOrWhiteSpace(req.SplunkIndex) ? req.SplunkIndex.Trim() : null,
            req.Kind == SiemKinds.Splunk && !string.IsNullOrWhiteSpace(req.SplunkSourceType) ? req.SplunkSourceType.Trim() : null,
            secretEncrypted, req.IsEnabled, cursor, existing?.EventsDelivered ?? 0, existing?.LastDeliveryAt, existing?.LastError,
            existing?.CreatedBy ?? actor, existing?.CreatedAt ?? DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
    }
}
