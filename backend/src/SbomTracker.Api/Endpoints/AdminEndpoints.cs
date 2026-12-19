using System.Text.RegularExpressions;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Api.Endpoints;

public static class AdminEndpoints
{
    public static void MapAdminEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthenticated();

        // Shared reference endpoints (scoped by user visibility)
        api.MapGet("/teams", async (HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var teams = await store.ListTeamsAsync(ct);
            return Results.Ok(user.HasGlobalVisibility ? teams : teams.Where(t => user.CanViewTeam(t.Id)).ToList());
        });

        api.MapGet("/users", async (HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var all = await store.ListUsersAsync(ct);
            if (user.HasGlobalVisibility) return Results.Ok(all);
            // Non-global TeamLeads only see themselves (prevents enterprise-wide user/email enumeration across teams)
            return Results.Ok(all.Where(u => u.Id == user.UserId).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // Connector list visible to Analysts & TeamLeads so they can pick a connector when creating tickets
        api.MapGet("/ticketing-connectors", async (ISbomStore store, CancellationToken ct) =>
        {
            var list = await store.ListTicketingConnectorsAsync(ct);
            return Results.Ok(list.Where(c => c.IsEnabled).Select(ToConnectorDto).ToList());
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst, AppRoles.TeamLead);

        // =====================================================================
        // SecurityAdmin Configuration Group
        // =====================================================================
        var admin = app.MapGroup("/api/admin").RequireAuthenticated();

        // Teams CRUD
        admin.MapPost("/teams", async (CreateTeamRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (string.IsNullOrWhiteSpace(req.Name)) return Results.BadRequest(new ApiErrorResponse("Team name is required."));
            var slug = Regex.Replace(req.Name.Trim().ToLowerInvariant(), @"[^a-z0-9]+", "-").Trim('-');
            var created = await store.UpsertTeamAsync(new TeamRecord(
                Guid.NewGuid(), req.Name.Trim(), slug, req.Description ?? "", req.EntraGroupId,
                req.DefaultSlaKevDays, req.DefaultSlaCriticalDays, req.DefaultSlaHighDays,
                req.DefaultSlaMediumDays, req.DefaultSlaLowDays, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
                req.NotificationEmails ?? ""), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "TeamCreated", "Team", created.Id.ToString(), $"{{\"name\":\"{AuditJson.S(created.Name)}\"}}", ct);
            return Results.Ok(created);
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/teams/{id:guid}", async (Guid id, CreateTeamRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetTeamByIdAsync(id, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("Team not found."));
            var slug = Regex.Replace(req.Name.Trim().ToLowerInvariant(), @"[^a-z0-9]+", "-").Trim('-');
            var saved = await store.UpsertTeamAsync(existing with
            {
                Name = req.Name.Trim(),
                Slug = slug,
                Description = req.Description ?? "",
                EntraGroupId = req.EntraGroupId,
                DefaultSlaKevDays = req.DefaultSlaKevDays,
                DefaultSlaCriticalDays = req.DefaultSlaCriticalDays,
                DefaultSlaHighDays = req.DefaultSlaHighDays,
                DefaultSlaMediumDays = req.DefaultSlaMediumDays,
                DefaultSlaLowDays = req.DefaultSlaLowDays,
                NotificationEmails = req.NotificationEmails ?? existing.NotificationEmails
            }, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "TeamUpdated", "Team", saved.Id.ToString(), "{}", ct);
            return Results.Ok(saved);
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/teams/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            await store.DeleteTeamAsync(id, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "TeamDeleted", "Team", id.ToString(), "{}", ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Team deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // SAML 2.0 Settings
        admin.MapGet("/saml", async (ISbomStore store, CancellationToken ct) =>
        {
            var s = await store.GetSamlSettingsAsync(ct);
            return Results.Ok(ToSamlDto(s));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/saml", async (UpdateSamlSettingsRequest req, HttpContext ctx, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetSamlSettingsAsync(ct);
            var encSpKey = !string.IsNullOrWhiteSpace(req.SpSigningKeyPem)
                ? await protector.ProtectAsync(req.SpSigningKeyPem, ct)
                : existing.SpSigningKeyEncrypted;
            var encGraphSecret = !string.IsNullOrWhiteSpace(req.GraphClientSecret)
                ? await protector.ProtectAsync(req.GraphClientSecret, ct)
                : existing.GraphClientSecretEncrypted;

            var saved = await store.SaveSamlSettingsAsync(new SamlSettingsRecord(
                req.EntityId, req.AcsUrl, req.SlsUrl, req.IdpEntityId, req.IdpSsoUrl, req.IdpSloUrl,
                req.IdpSigningCertPem, encSpKey, req.SpSigningCertPem ?? existing.SpSigningCertPem,
                req.GroupClaimUri, req.GraphTenantId, req.GraphClientId, encGraphSecret,
                req.AllowIdpInitiated, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SamlSettingsUpdated", "SamlSettings", "1", "{}", ct);
            return Results.Ok(ToSamlDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // Entra Group-to-Role Mappings
        admin.MapGet("/group-mappings", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListGroupMappingsAsync(ct)))
            .RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/group-mappings", async (CreateGroupMappingRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (!AppRoles.IsValid(req.Role)) return Results.BadRequest(new ApiErrorResponse($"Invalid role '{req.Role}'."));
            if (string.IsNullOrWhiteSpace(req.EntraGroupId)) return Results.BadRequest(new ApiErrorResponse("EntraGroupId is required."));

            var created = await store.CreateGroupMappingAsync(req.EntraGroupId.Trim(), req.GroupDisplayName ?? "", req.Role, req.TeamId, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "GroupMappingCreated", "GroupMapping", created.Id.ToString(), $"{{\"role\":\"{AuditJson.S(req.Role)}\"}}", ct);
            return Results.Ok(created);
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/group-mappings/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteGroupMappingAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Group mapping deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // Azure DevOps Orgs
        admin.MapGet("/azdo-orgs", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok((await store.ListAzureDevOpsOrgsAsync(ct)).Select(ToOrgDto).ToList()))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/azdo-orgs", async (UpsertAzureDevOpsOrgRequest req, HttpContext ctx, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var invalid = ValidateSourceConnection(req, isCreate: true);
            if (invalid is not null) return Results.BadRequest(new ApiErrorResponse(invalid));
            var encSecret = !string.IsNullOrWhiteSpace(req.Secret) ? await protector.ProtectAsync(req.Secret, ct) : "";
            var saved = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
                Guid.NewGuid(), req.Name.Trim(), req.OrganizationUrl.Trim(), req.AuthType, encSecret,
                req.TenantId ?? "", req.ClientId ?? "", req.IncludeProjectsFilter ?? "", req.ExcludeProjectsFilter ?? "",
                req.IncludeReposFilter ?? "", req.ExcludeReposFilter ?? "", req.TagFilter ?? "",
                Math.Max(5, req.PollIntervalMinutes), req.IsEnabled, null, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
                NormalizeProvider(req.Provider)), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "SourceConnectionCreated", "SourceConnection", saved.Id.ToString(),
                $"{{\"name\":\"{AuditJson.S(saved.Name)}\",\"provider\":\"{AuditJson.S(saved.Provider)}\"}}", ct);
            return Results.Ok(ToOrgDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/azdo-orgs/{id:guid}", async (Guid id, UpsertAzureDevOpsOrgRequest req, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var existing = await store.GetAzureDevOpsOrgAsync(id, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("Org not found."));
            var invalid = ValidateSourceConnection(req with { Provider = req.Provider ?? existing.Provider }, isCreate: false);
            if (invalid is not null) return Results.BadRequest(new ApiErrorResponse(invalid));
            // A stored secret is bound to where it is sent: changing the host, provider, auth type or app identity
            // requires the secret to be entered again, so it can never be re-pointed at another server.
            static string Authority(string url) => Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var u) ? u.Authority.ToLowerInvariant() : "";
            var bindingChanged =
                Authority(req.OrganizationUrl) != Authority(existing.OrganizationUrl) ||
                !string.Equals(NormalizeProvider(req.Provider ?? existing.Provider), existing.Provider, StringComparison.Ordinal) ||
                !string.Equals(req.AuthType, existing.AuthType, StringComparison.Ordinal) ||
                !string.Equals((req.ClientId ?? "").Trim(), existing.ClientId, StringComparison.Ordinal) ||
                !string.Equals((req.TenantId ?? "").Trim(), existing.TenantId, StringComparison.Ordinal);
            if (bindingChanged && string.IsNullOrWhiteSpace(req.Secret) && !string.IsNullOrWhiteSpace(existing.SecretEncrypted))
                return Results.BadRequest(new ApiErrorResponse("Re-enter the secret when changing the URL host, provider, auth type, client ID or tenant/installation ID."));
            var encSecret = !string.IsNullOrWhiteSpace(req.Secret) ? await protector.ProtectAsync(req.Secret, ct) : existing.SecretEncrypted;
            var saved = await store.UpsertAzureDevOpsOrgAsync(existing with
            {
                Name = req.Name.Trim(),
                OrganizationUrl = req.OrganizationUrl.Trim(),
                AuthType = req.AuthType,
                SecretEncrypted = encSecret,
                TenantId = req.TenantId ?? "",
                ClientId = req.ClientId ?? "",
                IncludeProjectsFilter = req.IncludeProjectsFilter ?? "",
                ExcludeProjectsFilter = req.ExcludeProjectsFilter ?? "",
                IncludeReposFilter = req.IncludeReposFilter ?? "",
                ExcludeReposFilter = req.ExcludeReposFilter ?? "",
                TagFilter = req.TagFilter ?? "",
                PollIntervalMinutes = Math.Max(5, req.PollIntervalMinutes),
                IsEnabled = req.IsEnabled,
                Provider = NormalizeProvider(req.Provider ?? existing.Provider)
            }, ct);
            return Results.Ok(ToOrgDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/azdo-orgs/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteAzureDevOpsOrgAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Azure DevOps organisation deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/azdo-orgs/{id:guid}/poll", async (Guid id, bool? force, HttpContext ctx, ISbomStore store, PeriodicSyncWorkerService poller, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var org = await store.GetAzureDevOpsOrgAsync(id, ct);
            if (org is null) return Results.NotFound(new ApiErrorResponse("Org not found."));
            if (!org.IsEnabled) return ApiResults.Error(409, "This source connection is disabled. Enable it before polling.");
            try
            {
                var queued = await poller.PollOrganisationAsync(org, force == true, user.Email, ct);
                return Results.Ok(new OperationStatusResponse("Polled", $"Discovered repositories and queued {queued} scan(s).", id));
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or NotSupportedException or TaskCanceledException)
            {
                // The sanitised reason is stored on the connection (lastError); the client gets a generic 502.
                return ApiResults.Error(502, "Polling the source failed. See the connection's last error in Settings.");
            }
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Threat Intel Feeds
        admin.MapGet("/threat-feeds", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok((await store.ListThreatIntelFeedsAsync(ct)).Select(ToFeedDto).ToList()))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/threat-feeds", async (UpsertThreatIntelFeedRequest req, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var existing = await store.GetThreatIntelFeedByKeyAsync(req.ProviderKey, ct);
            var encKey = !string.IsNullOrWhiteSpace(req.ApiKey)
                ? await protector.ProtectAsync(req.ApiKey, ct)
                : existing?.ApiKeyEncrypted ?? "";

            var saved = await store.UpsertThreatIntelFeedAsync(new ThreatIntelFeedRecord(
                existing?.Id ?? Guid.NewGuid(), req.ProviderKey.Trim(), req.DisplayName.Trim(), req.FeedType.Trim(),
                req.EndpointUrl.Trim(), encKey, Math.Max(15, req.SyncIntervalMinutes), req.IsEnabled,
                existing?.LastSyncedAt, existing?.LastRecordCount ?? 0, existing?.LastError,
                string.IsNullOrWhiteSpace(req.ConfigJson) ? "{}" : req.ConfigJson, DateTimeOffset.UtcNow), ct);
            return Results.Ok(ToFeedDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/threat-feeds/{providerKey}/sync", async (string providerKey, ThreatIntelEnrichmentService intelSvc, CancellationToken ct) =>
        {
            try
            {
                var (records, reEvaluated) = await intelSvc.SyncFeedAsync(providerKey, ct);
                return Results.Ok(new OperationStatusResponse("Synced", $"Synced {records} records; re-evaluated {reEvaluated} findings."));
            }
            catch (Exception ex)
            {
                return ApiResults.Error(502, $"Feed sync failed for '{providerKey}'.", ex.Message);
            }
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Ticketing Connectors & Auto-Ticket Rules
        admin.MapGet("/ticketing-connectors", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok((await store.ListTicketingConnectorsAsync(ct)).Select(ToConnectorDto).ToList()))
            .RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/ticketing-connectors", async (UpsertTicketingConnectorRequest req, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var encSecret = !string.IsNullOrWhiteSpace(req.Secret) ? await protector.ProtectAsync(req.Secret, ct) : "";
            var encWh = !string.IsNullOrWhiteSpace(req.WebhookSecret) ? await protector.ProtectAsync(req.WebhookSecret, ct) : "";
            var saved = await store.UpsertTicketingConnectorAsync(new TicketingConnectorRecord(
                Guid.NewGuid(), req.Provider, req.Name.Trim(), req.BaseUrl.Trim(), req.AuthType, req.Username ?? "",
                encSecret, string.IsNullOrWhiteSpace(req.ConfigJson) ? "{}" : req.ConfigJson, encWh,
                req.IsEnabled, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);
            return Results.Ok(ToConnectorDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/ticketing-connectors/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteTicketingConnectorAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Ticketing connector deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapGet("/auto-ticket-rules", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListAutoTicketRulesAsync(ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/auto-ticket-rules", async (CreateAutoTicketRuleRequest req, ISbomStore store, CancellationToken ct) =>
        {
            var saved = await store.CreateAutoTicketRuleAsync(new AutoTicketRuleRecord(
                Guid.NewGuid(), req.Name.Trim(), req.ConnectorId, req.TriggerOnKev, req.TriggerOnPwnWatch,
                SeverityLevels.Normalize(req.MinSeverity), req.TeamId, req.IsEnabled, DateTimeOffset.UtcNow), ct);
            return Results.Ok(saved);
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/auto-ticket-rules/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteAutoTicketRuleAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Auto-ticket rule deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // Notification Channels
        admin.MapGet("/notification-channels", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok((await store.ListNotificationChannelsAsync(ct)).Select(ToChannelDto).ToList()))
            .RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/notification-channels", async (UpsertNotificationChannelRequest req, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var encSecret = !string.IsNullOrWhiteSpace(req.Secret) ? await protector.ProtectAsync(req.Secret, ct) : "";
            var saved = await store.UpsertNotificationChannelAsync(new NotificationChannelRecord(
                Guid.NewGuid(), req.ChannelType, req.Name.Trim(), req.EndpointOrHost.Trim(), encSecret,
                string.IsNullOrWhiteSpace(req.ConfigJson) ? "{}" : req.ConfigJson,
                req.NotifyOnAssignment, req.NotifyOnKev, req.NotifyOnSlaBreach, req.IsEnabled, DateTimeOffset.UtcNow), ct);
            return Results.Ok(ToChannelDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/notification-channels/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteNotificationChannelAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Notification channel deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // =====================================================================
        // Project-Level Access Isolation (Assign Users / Entra Groups / Teams)
        // =====================================================================
        admin.MapGet("/projects", async (ISbomStore store, CancellationToken ct) =>
        {
            var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).ToDictionary(o => o.Id, o => o.Name);
            var repos = await store.ListRepositoriesAsync(ct);
            var findings = await store.ListFindingsAsync(ct);
            var openByRepo = findings.Where(f => !FindingStatuses.IsClosed(f.Status)).GroupBy(f => f.RepositoryId).ToDictionary(g => g.Key, g => g.Count());
            var grants = await store.ListProjectAccessGrantsAsync(ct);

            var projects = repos
                .GroupBy(r => (r.OrgId, ProjectName: r.ProjectName))
                .OrderBy(g => g.Key.ProjectName)
                .Select(g =>
                {
                    var pGrants = grants.Where(gr => gr.OrgId == g.Key.OrgId && gr.ProjectName.Equals(g.Key.ProjectName, StringComparison.OrdinalIgnoreCase)).ToList();
                    var openCount = g.Sum(r => openByRepo.GetValueOrDefault(r.Id));
                    return new ProjectSummaryDto(
                        g.Key.OrgId,
                        orgs.GetValueOrDefault(g.Key.OrgId, "Unknown Org"),
                        g.Key.ProjectName,
                        g.Count(),
                        openCount,
                        pGrants.Count,
                        pGrants);
                })
                .ToList();

            return Results.Ok(projects);
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/project-grants", async (CreateProjectAccessGrantRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (req.PrincipalType is not ("User" or "EntraGroup" or "Team"))
                return Results.BadRequest(new ApiErrorResponse("PrincipalType must be User, EntraGroup, or Team."));
            if (req.AccessLevel is not ("Lead" or "Contributor" or "ReadOnly"))
                return Results.BadRequest(new ApiErrorResponse("AccessLevel must be Lead, Contributor, or ReadOnly."));
            if (string.IsNullOrWhiteSpace(req.ProjectName) || string.IsNullOrWhiteSpace(req.PrincipalId))
                return Results.BadRequest(new ApiErrorResponse("ProjectName and PrincipalId are required."));

            // User grants are stored against the immutable user id, never an email (audit X-1b2a5802a3).
            var principalId = req.PrincipalId.Trim();
            var displayName = string.IsNullOrWhiteSpace(req.PrincipalDisplayName) ? principalId : req.PrincipalDisplayName.Trim();
            if (req.PrincipalType == "User")
            {
                var users = await store.ListUsersAsync(ct);
                var match = users.FirstOrDefault(u => u.Id.ToString().Equals(principalId, StringComparison.OrdinalIgnoreCase) ||
                                                      u.EntraOid.Equals(principalId, StringComparison.OrdinalIgnoreCase))
                            ?? users.SingleOrDefault(u => u.Email.Equals(principalId, StringComparison.OrdinalIgnoreCase));
                if (match is null)
                    return Results.BadRequest(new ApiErrorResponse("User not found. The user must sign in once before they can be granted a project."));
                principalId = match.Id.ToString();
                if (string.IsNullOrWhiteSpace(req.PrincipalDisplayName)) displayName = $"{match.DisplayName} <{match.Email}>";
            }

            var created = await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(
                Guid.NewGuid(), req.OrgId, req.ProjectName.Trim(), req.PrincipalType, principalId,
                displayName,
                req.AccessLevel, user.Email, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ProjectAccessGranted", "Project", req.ProjectName,
                $"{{\"principalType\":\"{AuditJson.S(req.PrincipalType)}\",\"principalId\":\"{AuditJson.S(req.PrincipalId)}\",\"level\":\"{AuditJson.S(req.AccessLevel)}\"}}", ct);
            return Results.Ok(created);
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapDelete("/project-grants/{id:guid}", async (Guid id, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            await store.DeleteProjectAccessGrantAsync(id, ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "ProjectAccessRevoked", "ProjectGrant", id.ToString(), "{}", ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Project access grant removed.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        // =====================================================================
        // Azure Communication Services Email & Custom Themed Templates
        // =====================================================================
        admin.MapGet("/acs-email", async (ISbomStore store, CancellationToken ct) =>
        {
            var s = await store.GetAcsEmailSettingsAsync(ct);
            return Results.Ok(new AcsEmailSettingsDto(
                s.EndpointUrl, !string.IsNullOrWhiteSpace(s.AccessKeyEncrypted), s.SenderAddress,
                s.SenderDisplayName, s.IsEnabled, s.NagEnabled, s.NagIntervalHours,
                s.NagOverdueOnly, s.NagKevIntervalHours, s.DefaultEscalationEmails, s.UpdatedAt));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/acs-email", async (UpdateAcsEmailSettingsRequest req, HttpContext ctx, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            var existing = await store.GetAcsEmailSettingsAsync(ct);

            var endpoint = req.EndpointUrl?.Trim() ?? existing.EndpointUrl;
            var rawKey = req.AccessKey?.Trim();
            if (!string.IsNullOrWhiteSpace(req.ConnectionString))
            {
                var (parsedEp, parsedKey) = AzureCommunicationEmailClient.ParseConnectionString(req.ConnectionString);
                if (!string.IsNullOrWhiteSpace(parsedEp)) endpoint = parsedEp;
                if (!string.IsNullOrWhiteSpace(parsedKey)) rawKey = parsedKey;
            }

            var encKey = !string.IsNullOrWhiteSpace(rawKey)
                ? await protector.ProtectAsync(rawKey, ct)
                : existing.AccessKeyEncrypted;

            var saved = await store.SaveAcsEmailSettingsAsync(new AcsEmailSettingsRecord(
                endpoint, encKey, req.SenderAddress.Trim(),
                string.IsNullOrWhiteSpace(req.SenderDisplayName) ? "Muster Security" : req.SenderDisplayName.Trim(),
                req.IsEnabled, req.NagEnabled, Math.Max(1, req.NagIntervalHours),
                req.NagOverdueOnly, Math.Max(1, req.NagKevIntervalHours),
                req.DefaultEscalationEmails?.Trim() ?? "", DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "AcsEmailSettingsUpdated", "AcsEmail", "1", "{}", ct);

            return Results.Ok(new AcsEmailSettingsDto(
                saved.EndpointUrl, !string.IsNullOrWhiteSpace(saved.AccessKeyEncrypted), saved.SenderAddress,
                saved.SenderDisplayName, saved.IsEnabled, saved.NagEnabled, saved.NagIntervalHours,
                saved.NagOverdueOnly, saved.NagKevIntervalHours, saved.DefaultEscalationEmails, saved.UpdatedAt));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapGet("/email-templates", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListEmailTemplatesAsync(ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapPost("/email-templates", async (UpsertEmailTemplateRequest req, HttpContext ctx, ISbomStore store, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser()!;
            if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.SubjectTemplate))
                return Results.BadRequest(new ApiErrorResponse("Template name and subjectTemplate are required."));
            var slug = string.IsNullOrWhiteSpace(req.Slug)
                ? Regex.Replace(req.Name.Trim().ToLowerInvariant(), @"[^a-z0-9]+", "-").Trim('-')
                : Regex.Replace(req.Slug.Trim().ToLowerInvariant(), @"[^a-z0-9-]+", "-").Trim('-');
            var saved = await store.UpsertEmailTemplateAsync(new EmailTemplateRecord(
                req.Id ?? Guid.NewGuid(), slug, req.Name.Trim(),
                string.IsNullOrWhiteSpace(req.EventType) ? "Custom" : req.EventType,
                req.SubjectTemplate, req.HeaderTitle ?? "Muster Security Notice",
                req.BodyHtmlTemplate, req.FooterText ?? "Sent by Muster",
                req.PrimaryColor ?? "#4F46E5", req.AccentColor ?? "#22D3EE",
                req.BackgroundColor ?? "#0F172A", req.LogoUrl ?? "",
                req.Tone ?? "Firm", req.IsDefault, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "EmailTemplateSaved", "EmailTemplate", saved.Slug, "{}", ct);
            return Results.Ok(saved);
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapDelete("/email-templates/{id:guid}", async (Guid id, ISbomStore store, CancellationToken ct) =>
        {
            await store.DeleteEmailTemplateAsync(id, ct);
            return Results.Ok(new OperationStatusResponse("Deleted", "Email template deleted.", id));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPost("/email-templates/preview", (EmailTemplatePreviewRequest req) =>
        {
            var sampleTemplate = new EmailTemplateRecord(
                Guid.Empty, "preview", "Preview", "SlaNag",
                req.SubjectTemplate, req.HeaderTitle, req.BodyHtmlTemplate, req.FooterText,
                req.PrimaryColor, req.AccentColor, req.BackgroundColor, req.LogoUrl, req.Tone, false, DateTimeOffset.UtcNow);
            var sampleFindings = new List<VulnerabilityFindingRecord>
            {
                new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), null, "CVE-2026-48710", "GHSA-demo",
                    "Starlette RCE", "", "pkg:pypi/starlette@0.37.2", "starlette", "0.37.2", "pypi", "1.0.1", true,
                    SeverityLevels.Critical, 9.8, 0.74, 0.99, true, null, DateOnly.FromDateTime(DateTime.UtcNow.AddDays(3)), true,
                    true, null, false, null, 92, FindingStatuses.Assigned, null, null, DateTimeOffset.UtcNow.AddDays(-2),
                    null, null, null, DateTimeOffset.UtcNow.AddDays(-9), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow)
            };
            var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["team_name"] = "Platform Engineering",
                ["project_name"] = "CorePlatform",
                ["repo_name"] = "edge-api-gateway",
                ["report_title"] = "Q4 Edge Gateway SBOM Remediation",
                ["open_count"] = "12",
                ["kev_count"] = "1",
                ["overdue_count"] = "3",
                ["sla_due"] = DateTimeOffset.UtcNow.AddDays(3).ToString("yyyy-MM-dd"),
                ["first_reported"] = DateTimeOffset.UtcNow.AddDays(-9).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'"),
                ["last_reported"] = DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'"),
                ["last_notified"] = DateTimeOffset.UtcNow.AddDays(-1).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'"),
                ["mttr_display"] = "18.4h",
                ["nag_count"] = "2",
                ["portal_url"] = "https://muster.example.com/reports"
            };
            var (subj, html, _) = EmailTemplateRenderer.Render(sampleTemplate, vars, sampleFindings);
            return Results.Ok(new EmailTemplatePreviewResponse(subj, html));
        }).RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        admin.MapGet("/email-logs", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListEmailDispatchLogsAsync(limit: 100, ct: ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);

        // Audit Logs
        admin.MapGet("/audit-logs", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListAuditLogsAsync(limit: 150, ct: ct)))
            .RequireRoles(AppRoles.SecurityAdmin, AppRoles.SecurityAnalyst);
    }

    private static SamlSettingsDto ToSamlDto(SamlSettingsRecord s) => new(
        s.EntityId, s.AcsUrl, s.SlsUrl, s.IdpEntityId, s.IdpSsoUrl, s.IdpSloUrl,
        s.IdpSigningCertPem, !string.IsNullOrWhiteSpace(s.SpSigningKeyEncrypted), s.SpSigningCertPem,
        s.GroupClaimUri, s.GraphTenantId, s.GraphClientId, !string.IsNullOrWhiteSpace(s.GraphClientSecretEncrypted),
        s.AllowIdpInitiated, s.UpdatedAt);

    private static AzureDevOpsOrgDto ToOrgDto(AzureDevOpsOrgRecord o) => new(
        o.Id, o.Name, o.OrganizationUrl, o.AuthType, !string.IsNullOrWhiteSpace(o.SecretEncrypted),
        o.TenantId, o.ClientId, o.IncludeProjectsFilter, o.ExcludeProjectsFilter,
        o.IncludeReposFilter, o.ExcludeReposFilter, o.TagFilter, o.PollIntervalMinutes,
        o.IsEnabled, o.LastPolledAt, o.LastError, o.CreatedAt, o.Provider);

    private static string NormalizeProvider(string? provider) =>
        string.Equals(provider, SourceProviders.GitHub, StringComparison.OrdinalIgnoreCase) ? SourceProviders.GitHub : SourceProviders.AzureDevOps;

    /// <summary>Returns an error message, or null when the source connection request is valid.</summary>
    private static string? ValidateSourceConnection(UpsertAzureDevOpsOrgRequest req, bool isCreate)
    {
        if (req.Provider is not null &&
            !string.Equals(req.Provider, SourceProviders.GitHub, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(req.Provider, SourceProviders.AzureDevOps, StringComparison.OrdinalIgnoreCase))
            return "Provider must be AzureDevOps or GitHub.";
        if (string.IsNullOrWhiteSpace(req.Name)) return "Name is required.";
        if (!Uri.TryCreate(req.OrganizationUrl?.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            return "Organisation URL must be an absolute https:// URL.";

        if (NormalizeProvider(req.Provider) == SourceProviders.GitHub)
        {
            if (req.AuthType is not ("Pat" or "GitHubApp")) return "GitHub connections use AuthType Pat or GitHubApp.";
            try { SbomTracker.Api.Services.GitHub.GitHubSourceClient.ParseOrganizationUrl(req.OrganizationUrl!); }
            catch (InvalidOperationException ex) { return ex.Message; }
            if (req.AuthType == "GitHubApp" && (string.IsNullOrWhiteSpace(req.ClientId) || !long.TryParse(req.TenantId, out _)))
                return "GitHub App connections need the App client ID and a numeric installation ID.";
        }
        else if (req.AuthType is not ("Pat" or "ServicePrincipal" or "WorkloadIdentity"))
        {
            return "Azure DevOps connections use AuthType Pat, ServicePrincipal or WorkloadIdentity.";
        }

        if (isCreate && (req.AuthType is "Pat" or "GitHubApp") && string.IsNullOrWhiteSpace(req.Secret))
            return req.AuthType == "GitHubApp" ? "A GitHub App private key (PEM) is required." : "A personal access token is required.";
        return null;
    }

    private static ThreatIntelFeedDto ToFeedDto(ThreatIntelFeedRecord f) => new(
        f.Id, f.ProviderKey, f.DisplayName, f.FeedType, f.EndpointUrl, !string.IsNullOrWhiteSpace(f.ApiKeyEncrypted),
        f.SyncIntervalMinutes, f.IsEnabled, f.LastSyncedAt, f.LastRecordCount, f.LastError, f.ConfigJson, f.UpdatedAt);

    private static TicketingConnectorDto ToConnectorDto(TicketingConnectorRecord c) => new(
        c.Id, c.Provider, c.Name, c.BaseUrl, c.AuthType, c.Username,
        !string.IsNullOrWhiteSpace(c.SecretEncrypted), !string.IsNullOrWhiteSpace(c.WebhookSecretEncrypted),
        c.ConfigJson, c.IsEnabled, c.LastSyncedAt, c.CreatedAt);

    private static NotificationChannelDto ToChannelDto(NotificationChannelRecord ch) => new(
        ch.Id, ch.ChannelType, ch.Name, ch.EndpointOrHost, !string.IsNullOrWhiteSpace(ch.SecretEncrypted),
        ch.ConfigJson, ch.NotifyOnAssignment, ch.NotifyOnKev, ch.NotifyOnSlaBreach, ch.IsEnabled, ch.CreatedAt);
}
