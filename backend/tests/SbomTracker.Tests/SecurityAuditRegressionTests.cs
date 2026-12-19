using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Ticketing;
using Xunit;

namespace SbomTracker.Tests;

/// <summary>
/// Regression tests for the 2026-12-19 security audit (cloudflare/security-audit-skill unit review).
/// Each test names the finding ID it pins.
/// </summary>
public sealed class SecurityAuditRegressionTests
{
    private static readonly MethodInfo CreateServer =
        typeof(ApiIntegrationAndRbacTests).GetMethod("CreateTestServerAsync", BindingFlags.NonPublic | BindingFlags.Static)!;

    private static Task<(WebApplication App, HttpClient Client, InMemorySbomStore Store)> StartAsync() =>
        (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;

    private static async Task<string> SessionForGroupsAsync(WebApplication app, string oid, params string[] groups)
    {
        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var (token, _) = await svc.CreateUserSessionAsync(oid, $"{oid}@contoso.dev", oid, groups);
        return token;
    }

    private static HttpRequestMessage Req(HttpMethod m, string url, string token, HttpContent? body = null)
    {
        var r = new HttpRequestMessage(m, url) { Content = body };
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    // F-8268be7712 / F-1e7cf3d113: Lead of team A + ReadOnly of team B must not be Lead on team B.
    [Fact]
    public async Task TeamRoles_AreBoundPerTeam_NotCombinedAcrossMappings()
    {
        var (app, _, store) = await StartAsync();
        await using var _ = app;
        var teams = await store.ListTeamsAsync();
        var platform = teams.First(t => t.Name == "Platform Engineering");
        var payments = teams.First(t => t.Name == "Payments Core");
        await store.CreateGroupMappingAsync("g-payments-readers", "Payments readers", AppRoles.ReadOnly, payments.Id);

        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var token = await SessionForGroupsAsync(app, "mixed-user", "00000000-0000-0000-0000-000000000010", "g-payments-readers");
        var user = (await svc.ValidateSessionTokenAsync(token))!;

        Assert.True(user.CanManageTeam(platform.Id));
        Assert.True(user.CanViewTeam(payments.Id));
        Assert.False(user.CanManageTeam(payments.Id));
        Assert.False(user.CanContributeToTeam(payments.Id));
    }

    // F-a32c51c432 / F-70c0717265: deleting a group mapping revokes access on the next request.
    [Fact]
    public async Task Sessions_ReResolveRoles_AfterGroupMappingIsDeleted()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var analystMapping = (await store.ListGroupMappingsAsync()).First(m => m.Role == AppRoles.SecurityAnalyst);
        var token = await SessionForGroupsAsync(app, "soon-demoted", analystMapping.EntraGroupId);

        using (var r = Req(HttpMethod.Get, "/api/findings", token))
        {
            var list = await (await client.SendAsync(r)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListFindingListItemDto);
            Assert.NotEmpty(list!);
        }

        await store.DeleteGroupMappingAsync(analystMapping.Id);

        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var user = (await svc.ValidateSessionTokenAsync(token))!;
        Assert.False(user.HasGlobalVisibility);
        using (var r = Req(HttpMethod.Get, "/api/findings", token))
        {
            var list = await (await client.SendAsync(r)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListFindingListItemDto);
            Assert.Empty(list!);
        }
    }

    // F-e9d5c0b1e0: a finding reassigned to another team can't be modified or commented on blind.
    [Fact]
    public async Task FindingReassignedToOtherTeam_CannotBeMutatedByOriginalTeam()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var teams = await store.ListTeamsAsync();
        var platform = teams.First(t => t.Name == "Platform Engineering");
        var payments = teams.First(t => t.Name == "Payments Core");
        var repos = await store.ListRepositoriesAsync();
        var platformRepo = repos.First(r => r.DefaultTeamId == platform.Id);
        var finding = (await store.ListFindingsAsync()).First(f => f.RepositoryId == platformRepo.Id);
        await store.UpdateFindingAsync(finding with { AssignedTeamId = payments.Id });

        var leadToken = await SessionForGroupsAsync(app, "platform-lead-x", "00000000-0000-0000-0000-000000000010");

        using (var r = Req(HttpMethod.Patch, $"/api/findings/{finding.Id}", leadToken,
                   JsonContent.Create(new UpdateFindingTriageRequest("Resolved", null, null, null, null, null), AppJsonSerializerContext.Default.UpdateFindingTriageRequest)))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);

        using (var r = Req(HttpMethod.Post, $"/api/findings/{finding.Id}/comments", leadToken,
                   JsonContent.Create(new CreateCommentRequest("closing this"), AppJsonSerializerContext.Default.CreateCommentRequest)))
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);

        Assert.NotEqual("Resolved", (await store.GetFindingByIdAsync(finding.Id))!.Status);
    }

    // F-0ae48288ba: webhook with no configured secret fails closed.
    [Fact]
    public async Task InboundWebhook_WithoutConnectorSecret_IsRejected()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var connector = await store.UpsertTicketingConnectorAsync(new TicketingConnectorRecord(
            Guid.NewGuid(), "Jira", "No-secret Jira", "https://jira.example", "Basic", "svc", "", "{}", "",
            true, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));

        var resp = await client.PostAsync($"/api/webhooks/jira/{connector.Id}",
            new StringContent("""{"issue":{"id":"1","key":"SEC-1","fields":{"status":{"name":"Done"}}}}""", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    // F-cad00a24f0: an external "won't fix" never becomes AcceptedRisk.
    [Fact]
    public void InboundJiraWontFix_DoesNotMapToAcceptedRisk()
    {
        Assert.NotEqual(FindingStatuses.AcceptedRisk, JiraTicketingIntegration.MapStatusToFindingStatus("Won't Fix"));
        Assert.NotEqual(FindingStatuses.AcceptedRisk, JiraTicketingIntegration.MapStatusToFindingStatus("Declined"));
    }

    // F-9fd6568fe6: CSV cells starting with formula characters are neutralised.
    [Theory]
    [InlineData("=HYPERLINK(\"http://x\",\"y\")")]
    [InlineData("+cmd")]
    [InlineData("-2+3")]
    [InlineData("@SUM(A1)")]
    public void CsvExport_NeutralisesFormulaPrefixes(string value)
    {
        var cell = ReportExporter.Csv(value);
        Assert.False(cell.TrimStart('"').StartsWith(value[0]));
        Assert.Contains("'" + value[0], cell);
    }

    // F-cc216f62f6: audit details can't be broken out of with quotes.
    [Fact]
    public void AuditJson_EscapesQuotesAndControlCharacters()
    {
        var escaped = AuditJson.S("Done\",\"mappedStatus\":\"Resolved");
        Assert.DoesNotContain("\",\"", escaped);
        var doc = System.Text.Json.JsonDocument.Parse($"{{\"s\":\"{escaped}\"}}");
        Assert.Equal("Done\",\"mappedStatus\":\"Resolved", doc.RootElement.GetProperty("s").GetString());
    }

    // Council review: editing a connection's host must not reuse (and re-send) the stored secret.
    [Fact]
    public async Task SourceConnectionEdit_ChangingHost_RequiresSecretReentry()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var admin = await SessionForGroupsAsync(app, "admin-x", "00000000-0000-0000-0000-000000000001");
        var org = (await store.ListAzureDevOpsOrgsAsync()).First();
        await store.UpsertAzureDevOpsOrgAsync(org with { SecretEncrypted = "enc-existing" });

        UpsertAzureDevOpsOrgRequest Body(string url, string? secret) => new(org.Name, url, "Pat", secret, "", "", "", "", "", "", "", 60, true);
        using (var r = Req(HttpMethod.Put, $"/api/admin/azdo-orgs/{org.Id}", admin,
                   JsonContent.Create(Body("https://attacker.example/x", null), AppJsonSerializerContext.Default.UpsertAzureDevOpsOrgRequest)))
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(r)).StatusCode);
        Assert.Equal(org.OrganizationUrl, (await store.GetAzureDevOpsOrgAsync(org.Id))!.OrganizationUrl);

        // Same host, no secret: allowed and the stored secret is kept.
        using (var r = Req(HttpMethod.Put, $"/api/admin/azdo-orgs/{org.Id}", admin,
                   JsonContent.Create(Body(org.OrganizationUrl, null), AppJsonSerializerContext.Default.UpsertAzureDevOpsOrgRequest)))
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(r)).StatusCode);
    }

    // Council review: a Team grant never exceeds the user's role in that team.
    [Fact]
    public async Task TeamProjectGrant_IsClampedToRoleInThatTeam()
    {
        var (app, _, store) = await StartAsync();
        await using var _ = app;
        var teams = await store.ListTeamsAsync();
        var platform = teams.First(t => t.Name == "Platform Engineering");
        var payments = teams.First(t => t.Name == "Payments Core");
        await store.CreateGroupMappingAsync("g-pay-ro", "Payments RO", AppRoles.ReadOnly, payments.Id);
        var finRepo = (await store.ListRepositoriesAsync()).First(r => r.DefaultTeamId == payments.Id);
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(Guid.NewGuid(), finRepo.OrgId, finRepo.ProjectName,
            "Team", payments.Id.ToString(), "Payments", "Lead", "test", DateTimeOffset.UtcNow));

        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var token = await SessionForGroupsAsync(app, "lead-a-ro-b", "00000000-0000-0000-0000-000000000010", "g-pay-ro");
        var user = (await svc.ValidateSessionTokenAsync(token))!;
        var scope = await app.Services.GetRequiredService<ProjectAccessResolver>().ResolveForUserAsync(user);

        Assert.True(scope.CanViewRepository(finRepo, user));
        Assert.False(scope.CanManageRepository(finRepo, user));
        Assert.False(scope.CanContributeToRepository(finRepo, user));
    }

    // Lifecycle X-5e1f7956d4: a contributor can't rewrite an existing risk acceptance with a status-less PATCH.
    [Fact]
    public async Task StatuslessPatch_CannotRewriteRiskAcceptance()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var platform = (await store.ListTeamsAsync()).First(t => t.Name == "Platform Engineering");
        var repo = (await store.ListRepositoriesAsync()).First(r => r.DefaultTeamId == platform.Id);
        var f = (await store.ListFindingsAsync()).First(x => x.RepositoryId == repo.Id);
        var exp = DateTimeOffset.UtcNow.AddDays(30);
        await store.UpdateFindingAsync(f with { Status = FindingStatuses.AcceptedRisk, AssignedTeamId = platform.Id,
            RiskAcceptanceReason = "analyst", RiskApprovedBy = "analyst@x", RiskExpiresAt = exp });

        var lead = await SessionForGroupsAsync(app, "lead-y", "00000000-0000-0000-0000-000000000010");
        using var r = Req(HttpMethod.Patch, $"/api/findings/{f.Id}", lead, JsonContent.Create(
            new UpdateFindingTriageRequest(null, null, null, null, "mine now", DateTimeOffset.UtcNow.AddYears(5)),
            AppJsonSerializerContext.Default.UpdateFindingTriageRequest));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(r)).StatusCode);
        var after = (await store.GetFindingByIdAsync(f.Id))!;
        Assert.Equal("analyst", after.RiskAcceptanceReason);
        Assert.Equal(exp, after.RiskExpiresAt);
    }

    // Lifecycle X-1416934743: dev persona sessions die when dev mode is off.
    [Fact]
    public async Task DevPersonaSession_IsRejected_WhenDevModeIsOff()
    {
        var (app, _, store) = await StartAsync();
        await using var _ = app;
        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var p = AuthSessionService.GetDevPersonas().First(x => x.Key == "security-admin");
        var (token, _) = await svc.CreateUserSessionAsync($"dev-oid-{p.Key}", p.Email, p.DisplayName, p.EntraGroups, p.Roles);
        Assert.NotNull(await svc.ValidateSessionTokenAsync(token));

        var off = new AuthSessionService(store,
            Microsoft.Extensions.Options.Options.Create(new SbomTracker.Api.Configuration.AuthOptions { EnableDevMode = false }),
            app.Services.GetRequiredService<Microsoft.Extensions.Hosting.IHostEnvironment>());
        Assert.Null(await off.ValidateSessionTokenAsync(token));
        Assert.Null(await svc.ValidateSessionTokenAsync(token)); // and it was deleted
    }

    // Lifecycle X-ed183f3b67: a connector only accepts webhooks on its own provider's route.
    [Fact]
    public async Task Webhook_OnWrongProviderRoute_IsRejected()
    {
        var (app, client, store) = await StartAsync();
        await using var _ = app;
        var protector = app.Services.GetRequiredService<ISecretProtector>();
        var sn = await store.UpsertTicketingConnectorAsync(new TicketingConnectorRecord(
            Guid.NewGuid(), "ServiceNow", "SN", "https://sn.example", "Basic", "svc", "", "{}", await protector.ProtectAsync("whsec"),
            true, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        using var req = new HttpRequestMessage(HttpMethod.Post, $"/api/webhooks/jira/{sn.Id}")
        {
            Content = new StringContent("""{"issue":{"id":"1","key":"X-1","fields":{"status":{"name":"Done"}}}}""", System.Text.Encoding.UTF8, "application/json")
        };
        req.Headers.Add("X-Webhook-Secret", "whsec");
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(req)).StatusCode);
    }
}
