using System.Text.RegularExpressions;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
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

        api.MapGet("/users", async (ISbomStore store, CancellationToken ct) =>
            Results.Ok(await store.ListUsersAsync(ct)));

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
                req.DefaultSlaMediumDays, req.DefaultSlaLowDays, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "TeamCreated", "Team", created.Id.ToString(), $"{{\"name\":\"{created.Name}\"}}", ct);
            return Results.Ok(created);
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
            await store.AddAuditLogAsync(user.UserId, user.Email, "GroupMappingCreated", "GroupMapping", created.Id.ToString(), $"{{\"role\":\"{req.Role}\"}}", ct);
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
            var encSecret = !string.IsNullOrWhiteSpace(req.Secret) ? await protector.ProtectAsync(req.Secret, ct) : "";
            var saved = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
                Guid.NewGuid(), req.Name.Trim(), req.OrganizationUrl.Trim(), req.AuthType, encSecret,
                req.TenantId ?? "", req.ClientId ?? "", req.IncludeProjectsFilter ?? "", req.ExcludeProjectsFilter ?? "",
                req.IncludeReposFilter ?? "", req.ExcludeReposFilter ?? "", req.TagFilter ?? "",
                Math.Max(5, req.PollIntervalMinutes), req.IsEnabled, null, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);
            await store.AddAuditLogAsync(user.UserId, user.Email, "AzDoOrgCreated", "AzureDevOpsOrg", saved.Id.ToString(), $"{{\"name\":\"{saved.Name}\"}}", ct);
            return Results.Ok(ToOrgDto(saved));
        }).RequireRoles(AppRoles.SecurityAdmin);

        admin.MapPut("/azdo-orgs/{id:guid}", async (Guid id, UpsertAzureDevOpsOrgRequest req, ISbomStore store, ISecretProtector protector, CancellationToken ct) =>
        {
            var existing = await store.GetAzureDevOpsOrgAsync(id, ct);
            if (existing is null) return Results.NotFound(new ApiErrorResponse("Org not found."));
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
                IsEnabled = req.IsEnabled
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
            var queued = await poller.PollOrganisationAsync(org, force == true, user.Email, ct);
            return Results.Ok(new OperationStatusResponse("Polled", $"Discovered repositories and queued {queued} scan(s).", id));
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
        o.IsEnabled, o.LastPolledAt, o.LastError, o.CreatedAt);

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
