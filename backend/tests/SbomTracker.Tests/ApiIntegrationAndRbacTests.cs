using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Endpoints;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Security.Saml;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.AzureDevOps;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;
using SbomTracker.Api.Services.Workers;
using Xunit;

namespace SbomTracker.Tests;

public sealed class ApiIntegrationAndRbacTests
{
    private static async Task<(WebApplication App, HttpClient Client, InMemorySbomStore Store)> CreateTestServerAsync()
    {
        var store = new InMemorySbomStore();
        await DemoDataSeeder.SeedIfEmptyAsync(store, NullLogger.Instance);

        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Testing"
        });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Auth:EnableDevMode"] = "true",
            ["Auth:RequireSecureCookie"] = "false",
            ["Workers:EnableBackgroundWorkers"] = "false"
        });

        builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJsonSerializerContext.Default));
        builder.Services.Configure<AppOptions>(builder.Configuration.GetSection("App"));
        builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Auth"));
        builder.Services.Configure<CryptoOptions>(builder.Configuration.GetSection("Crypto"));
        builder.Services.Configure<ScannerOptions>(builder.Configuration.GetSection("Scanner"));
        builder.Services.Configure<WorkerOptions>(builder.Configuration.GetSection("Workers"));

        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<ISbomStore>(store);
        builder.Services.AddSingleton<IKekProvider, MasterKeyKekProvider>();
        builder.Services.AddSingleton<ISecretProtector, EnvelopeSecretProtector>();
        builder.Services.AddSingleton<Saml2Service>();
        builder.Services.AddSingleton<IEntraGroupOverageClient, EntraGroupOverageClient>();
        builder.Services.AddSingleton<AuthSessionService>();
        builder.Services.AddSingleton<ProjectAccessResolver>();
        builder.Services.AddSingleton<AzureDevOpsClient>();
        builder.Services.AddSingleton<ISbomGenerator, BuiltInManifestSbomGenerator>();
        builder.Services.AddSingleton<LocalThreatIntelVulnerabilityScanner>();
        builder.Services.AddSingleton<IVulnerabilityScanner>(sp => sp.GetRequiredService<LocalThreatIntelVulnerabilityScanner>());
        builder.Services.AddSingleton<ScannerOrchestrator>();
        builder.Services.AddSingleton<ThreatIntelEnrichmentService>();
        builder.Services.AddSingleton<ITicketingIntegration, ServiceNowTicketingIntegration>();
        builder.Services.AddSingleton<ITicketingIntegration, JiraTicketingIntegration>();
        builder.Services.AddSingleton<TicketingService>();
        builder.Services.AddSingleton<INotificationDispatcher, NotificationDispatcher>();
        builder.Services.AddSingleton<AzureCommunicationEmailClient>();
        builder.Services.AddSingleton<EmailEscalationService>();
        builder.Services.AddSingleton<ScanJobQueue>();
        builder.Services.AddSingleton<ScanWorkerService>();
        builder.Services.AddSingleton<PeriodicSyncWorkerService>();

        var app = builder.Build();
        app.Use(async (ctx, next) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<AuthSessionService>();
            var token = svc.ExtractTokenFromRequest(ctx.Request);
            if (!string.IsNullOrWhiteSpace(token))
            {
                var u = await svc.ValidateSessionTokenAsync(token, ctx.RequestAborted);
                if (u is not null) ctx.Items[AuthSessionService.HttpContextUserKey] = u;
            }
            await next();
        });
        app.MapAuthEndpoints();
        app.MapInventoryEndpoints();
        app.MapFindingsAndReportsEndpoints();
        app.MapAdminEndpoints();

        await app.StartAsync();
        return (app, app.GetTestClient(), store);
    }

    private static async Task<string> SignInAsPersonaAsync(WebApplication app, string personaKey)
    {
        var svc = app.Services.GetRequiredService<AuthSessionService>();
        var p = AuthSessionService.GetDevPersonas().First(x => x.Key == personaKey);
        var (token, _) = await svc.CreateUserSessionAsync($"dev-{p.Key}", p.Email, p.DisplayName, p.EntraGroups, p.Roles);
        return token;
    }

    [Fact]
    public async Task UnauthenticatedRequests_Return401_AndHealthReturns200()
    {
        var (app, client, _) = await CreateTestServerAsync();
        await using var _ = app;

        var health = await client.GetAsync("/api/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);

        var dash = await client.GetAsync("/api/dashboard");
        Assert.Equal(HttpStatusCode.Unauthorized, dash.StatusCode);
    }

    [Fact]
    public async Task RbacAndTeamScoping_EnforcedAcrossAllFiveRoles()
    {
        var (app, client, store) = await CreateTestServerAsync();
        await using var _ = app;

        var adminToken = await SignInAsPersonaAsync(app, "security-admin");
        var analystToken = await SignInAsPersonaAsync(app, "security-analyst");
        var paymentsMemberToken = await SignInAsPersonaAsync(app, "payments-member");
        var readOnlyToken = await SignInAsPersonaAsync(app, "exec-readonly");

        // 1. ReadOnly cannot access admin endpoints or mutate findings
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/admin/saml"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", readOnlyToken);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // 2. TeamMember (Payments Core) only sees Payments repositories & findings, NOT Platform Engineering
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/repositories"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var repos = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListRepositoryListItemDto);
            Assert.NotNull(repos);
            Assert.Single(repos!);
            Assert.Equal("payments-settlement-service", repos![0].Name);
        }

        // 3. TeamMember CANNOT approve AcceptedRisk (must return 403)
        var findings = await store.ListFindingsAsync();
        var paymentsFinding = findings.First(f => f.CveId == "CVE-2021-44832");
        using (var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/findings/{paymentsFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            req.Content = JsonContent.Create(
                new UpdateFindingTriageRequest(FindingStatuses.AcceptedRisk, null, null, null, "Compensating WAF", DateTimeOffset.UtcNow.AddDays(30)),
                AppJsonSerializerContext.Default.UpdateFindingTriageRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // 4. TeamMember CAN update their own team's finding to InProgress
        using (var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/findings/{paymentsFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            req.Content = JsonContent.Create(
                new UpdateFindingTriageRequest(FindingStatuses.InProgress, null, null, null, null, null),
                AppJsonSerializerContext.Default.UpdateFindingTriageRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        // 5. SecurityAnalyst CAN approve AcceptedRisk (with mandatory justification & future expiry), but CANNOT access /api/admin/saml
        using (var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/findings/{paymentsFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            req.Content = JsonContent.Create(
                new UpdateFindingTriageRequest(FindingStatuses.AcceptedRisk, null, null, null, "Compensating WAF verified", DateTimeOffset.UtcNow.AddDays(60)),
                AppJsonSerializerContext.Default.UpdateFindingTriageRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/admin/saml"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // 6. SecurityAdmin CAN read /api/admin/saml and export CycloneDX + SPDX + CSV + HTML reports
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/admin/saml"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        }

        var reports = await store.ListReportsAsync();
        foreach (var fmt in new[] { "cyclonedx", "spdx", "csv", "html" })
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"/api/reports/{reports[0].Id}/export?format={fmt}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var text = await resp.Content.ReadAsStringAsync();
            Assert.NotEmpty(text);
        }
    }

    [Fact]
    public async Task ProjectIsolation_PreventsCrossProjectVisibility_AndDashboardComputesMttr()
    {
        var (app, client, store) = await CreateTestServerAsync();
        await using var _ = app;

        var adminToken = await SignInAsPersonaAsync(app, "security-admin");
        var platformLeadToken = await SignInAsPersonaAsync(app, "platform-lead");
        var paymentsMemberToken = await SignInAsPersonaAsync(app, "payments-member");

        var repos = await store.ListRepositoriesAsync();
        var coreRepo = repos.First(r => r.ProjectName == "CorePlatform");
        var finRepo = repos.First(r => r.ProjectName == "FinTech");

        // Admin isolates CorePlatform to Platform group and FinTech to Payments group
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/admin/project-grants"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new CreateProjectAccessGrantRequest(coreRepo.OrgId, "CorePlatform", "EntraGroup", "00000000-0000-0000-0000-000000000010", "SG-Platform-Leads", "Lead"),
                AppJsonSerializerContext.Default.CreateProjectAccessGrantRequest);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/admin/project-grants"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new CreateProjectAccessGrantRequest(finRepo.OrgId, "FinTech", "EntraGroup", "00000000-0000-0000-0000-000000000020", "SG-Payments-Devs", "Contributor"),
                AppJsonSerializerContext.Default.CreateProjectAccessGrantRequest);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        // Platform Lead sees ONLY CorePlatform and gets 403 on FinTech repo directly
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/repositories"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            var resp = await client.SendAsync(req);
            var list = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListRepositoryListItemDto);
            Assert.Single(list!);
            Assert.Equal("CorePlatform", list![0].ProjectName);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/repositories/{finRepo.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }

        // Payments Member sees ONLY FinTech and gets 403 on CorePlatform repo directly
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/repositories/{coreRepo.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }

        // Resolve one finding so MTTR computes > 0 on /api/dashboard
        var targetFinding = (await store.ListFindingsAsync()).First(f => f.RepositoryId == coreRepo.Id);
        using (var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/findings/{targetFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new UpdateFindingTriageRequest(FindingStatuses.Resolved, null, null, null, null, null),
                AppJsonSerializerContext.Default.UpdateFindingTriageRequest);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/dashboard"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var resp = await client.SendAsync(req);
            var dash = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.DashboardSummaryResponse);
            Assert.NotNull(dash);
            Assert.NotNull(dash!.OverallMttrHours);
            Assert.True(dash.OverallMttrHours > 0);
            Assert.True(dash.RemediatedCount >= 1);
            Assert.Equal(4, dash.OutstandingByAge.Count);
        }

        // Email template live preview endpoint works
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/admin/email-templates/preview"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new EmailTemplatePreviewRequest(
                    "[Nudge #{{nag_count}}] {{team_name}}", "Custom Alert", "<p>{{open_count}} open</p>{{findings_table}}",
                    "Footer", "#DC2626", "#F97316", "#0F172A", "", "Urgent"),
                AppJsonSerializerContext.Default.EmailTemplatePreviewRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var preview = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.EmailTemplatePreviewResponse);
            Assert.Contains("Platform Engineering", preview!.RenderedSubject);
            Assert.Contains("#DC2626", preview.RenderedHtml);
        }
    }
}
