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
        builder.Services.AddSingleton<SbomTracker.Api.Services.GitHub.GitHubSourceClient>();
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
        builder.Services.AddSingleton<SbomTracker.Api.Services.Metrics.ResolutionVerificationService>();
        builder.Services.AddSingleton<ScanWorkerService>();
        builder.Services.AddSingleton<PeriodicSyncWorkerService>();
        builder.Services.AddSingleton<JobSchedulerService>();
        builder.Services.AddSingleton<ConfigurableJsonThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed>(sp => sp.GetRequiredService<ConfigurableJsonThreatIntelFeed>());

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
        app.MapSchedulerEndpoints();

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

        // A claimed fix doesn't count towards MTTR until it is proven: none yet.
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/dashboard"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var pending = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.DashboardSummaryResponse);
            Assert.True(pending!.Mttr!.AwaitingVerification >= 1);
            Assert.Equal(0, pending.Mttr.VerifiedFixes);
        }

        // A different security user verifies it.
        var analystToken = await SignInAsPersonaAsync(app, "security-analyst");
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"/api/findings/{targetFinding.Id}/verify"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            req.Content = JsonContent.Create(new VerifyResolutionRequest(true, "Confirmed upgrade in prod."), AppJsonSerializerContext.Default.VerifyResolutionRequest);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/dashboard"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            var resp = await client.SendAsync(req);
            var dash = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.DashboardSummaryResponse);
            Assert.NotNull(dash);
            Assert.Equal(1, dash!.Mttr!.VerifiedFixes);
            Assert.NotNull(dash!.OverallMttrHours);
            Assert.True(dash.OverallMttrHours > 0);
            Assert.True(dash.RemediatedCount >= 1);
            Assert.Equal(4, dash.OutstandingByAge.Count);
        }

        // Email template live preview endpoint works (and includes First Reported / Last Reported)
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/admin/email-templates/preview"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new EmailTemplatePreviewRequest(
                    "[Reminder #{{nag_count}}] {{team_name}}", "Custom Alert", "<p>{{open_count}} open (First: {{first_reported}}, Last: {{last_reported}})</p>{{findings_table}}",
                    "Footer", "#DC2626", "#F97316", "#0F172A", "", "Urgent"),
                AppJsonSerializerContext.Default.EmailTemplatePreviewRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var preview = await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.EmailTemplatePreviewResponse);
            Assert.Contains("Platform Engineering", preview!.RenderedSubject);
            Assert.Contains("#DC2626", preview.RenderedHtml);
            Assert.Contains("First Reported", preview.RenderedHtml);
            Assert.Contains("Last Reported", preview.RenderedHtml);
        }
    }

    [Fact]
    public async Task AdversarialCrossProjectAndCrossTeamSegmentation_IsStrictlyEnforcedEverywhere()
    {
        var (app, client, store) = await CreateTestServerAsync();
        await using var _ = app;

        var adminToken = await SignInAsPersonaAsync(app, "security-admin");
        var platformLeadToken = await SignInAsPersonaAsync(app, "platform-lead");
        var paymentsMemberToken = await SignInAsPersonaAsync(app, "payments-member");
        var readOnlyToken = await SignInAsPersonaAsync(app, "exec-readonly");

        var repos = await store.ListRepositoriesAsync();
        var coreRepo = repos.First(r => r.ProjectName == "CorePlatform");
        var finRepo = repos.First(r => r.ProjectName == "FinTech");
        var findings = await store.ListFindingsAsync();
        var coreFinding = findings.First(f => f.RepositoryId == coreRepo.Id);
        var finFinding = findings.First(f => f.RepositoryId == finRepo.Id);
        var coreSnap = (await store.GetLatestSnapshotForRepoAsync(coreRepo.Id))!;
        var finSnap = (await store.GetLatestSnapshotForRepoAsync(finRepo.Id))!;
        var teams = await store.ListTeamsAsync();
        var platformTeam = teams.First(t => t.Name == "Platform Engineering");
        var paymentsTeam = teams.First(t => t.Name == "Payments Core");

        // Create a report on FinTech assigned to Payments Core
        Guid finReportId;
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/reports"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(
                new CreateSbomReportRequest(
                    "FinTech Confidential Report", finRepo.Id, finSnap.Id, paymentsTeam.Id, null,
                    DateTimeOffset.UtcNow.AddDays(10), "Private", [finFinding.Id], null, false, false, null),
                AppJsonSerializerContext.Default.CreateSbomReportRequest);
            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
            finReportId = (await resp.Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.OperationStatusResponse))!.Id!.Value;
        }

        // Isolate CorePlatform -> Platform group (Lead), FinTech -> Payments group (Contributor)
        foreach (var grant in new[]
        {
            new CreateProjectAccessGrantRequest(coreRepo.OrgId, "CorePlatform", "EntraGroup", "00000000-0000-0000-0000-000000000010", "Platform Group", "Lead"),
            new CreateProjectAccessGrantRequest(coreRepo.OrgId, "CorePlatform", "EntraGroup", "00000000-0000-0000-0000-000000000030", "ReadOnly Group", "Lead"), // even if accidental Lead grant, ReadOnly app role MUST NOT mutate!
            new CreateProjectAccessGrantRequest(finRepo.OrgId, "FinTech", "EntraGroup", "00000000-0000-0000-0000-000000000020", "Payments Group", "Contributor"),
        })
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/admin/project-grants");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            req.Content = JsonContent.Create(grant, AppJsonSerializerContext.Default.CreateProjectAccessGrantRequest);
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(req)).StatusCode);
        }

        // 1. Platform Lead CANNOT see FinTech anywhere (repos, findings, reports, snapshots, exports, dashboard, teams)
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/dashboard"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            var dash = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.DashboardSummaryResponse);
            Assert.Equal(1, dash!.TotalRepositories);
            Assert.DoesNotContain(dash.TeamSlaCompliance, t => t.TeamName == "Payments Core");
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/findings?repositoryId={finRepo.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            var list = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListFindingListItemDto);
            Assert.Empty(list!);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/findings"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            var list = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListFindingListItemDto);
            Assert.NotEmpty(list!);
            Assert.All(list!, f => Assert.Equal("CorePlatform", f.ProjectName));
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/findings/{finFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/snapshots/{finSnap.Id}/components"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/snapshots/{finSnap.Id}/export?format=cyclonedx"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/reports/{finReportId}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, $"/api/reports/{finReportId}/export?format=html"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/teams"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            var visibleTeams = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListTeamRecord);
            Assert.Single(visibleTeams!);
            Assert.Equal(platformTeam.Id, visibleTeams![0].Id);
        }

        // 2. Platform Lead CANNOT mutate, comment, scan, bulk-triage, or email-nudge FinTech (or global!)
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"/api/repositories/{finRepo.Id}/scan"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"/api/findings/{finFinding.Id}/comments"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            req.Content = JsonContent.Create(new CreateCommentRequest("cross-tenant probe"), AppJsonSerializerContext.Default.CreateCommentRequest);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/findings/bulk-triage"))
        {
            // Mixed batch: 1 own finding + 1 other project finding MUST fail atomically with 403 and mutate 0!
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            req.Content = JsonContent.Create(
                new BulkTriageRequest([coreFinding.Id, finFinding.Id], FindingStatuses.InProgress, null, "atomic test"),
                AppJsonSerializerContext.Default.BulkTriageRequest);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
            Assert.Equal(coreFinding.Status, (await store.GetFindingByIdAsync(coreFinding.Id))!.Status);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/emails/nudge"))
        {
            // Global nudge (all nulls) MUST be 403 for TeamLead
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            req.Content = JsonContent.Create(
                new SendEmailNudgeRequest(null, null, null, null, "attacker@evil.test", null),
                AppJsonSerializerContext.Default.SendEmailNudgeRequest);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, "/api/emails/nudge"))
        {
            // Nudge targeting FinTech finding/report MUST be 403 for Platform Lead
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", platformLeadToken);
            req.Content = JsonContent.Create(
                new SendEmailNudgeRequest(null, finReportId, null, null, "attacker@evil.test", null),
                AppJsonSerializerContext.Default.SendEmailNudgeRequest);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }

        // 3. Payments Member CANNOT see CorePlatform, CANNOT enumerate /api/users, CANNOT access /api/admin/*
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/findings"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            var list = await (await client.SendAsync(req)).Content.ReadFromJsonAsync(AppJsonSerializerContext.Default.ListFindingListItemDto);
            Assert.NotEmpty(list!);
            Assert.All(list!, f => Assert.Equal("FinTech", f.ProjectName));
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/users"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/api/admin/projects"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", paymentsMemberToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }

        // 4. ReadOnly user with accidental Lead project grant STILL CANNOT mutate findings or trigger scans (defense-in-depth)
        using (var req = new HttpRequestMessage(HttpMethod.Patch, $"/api/findings/{coreFinding.Id}"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", readOnlyToken);
            req.Content = JsonContent.Create(
                new UpdateFindingTriageRequest(FindingStatuses.InProgress, null, null, null, null, null),
                AppJsonSerializerContext.Default.UpdateFindingTriageRequest);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
        using (var req = new HttpRequestMessage(HttpMethod.Post, $"/api/repositories/{coreRepo.Id}/scan"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", readOnlyToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(req)).StatusCode);
        }
    }
}
