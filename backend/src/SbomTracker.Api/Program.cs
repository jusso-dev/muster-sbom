using Npgsql;
using SbomTracker.Api.Cli;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Endpoints;
using SbomTracker.Api.Security;
using SbomTracker.Api.Security.Saml;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.AzureDevOps;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;
using SbomTracker.Api.Services.Workers;

// Support running the same .NET 11 Native AOT binary as a headless Azure DevOps Pipeline CLI!
if (CliRunner.IsCliInvocation(args))
{
    var exitCode = await CliRunner.RunAsync(args);
    Environment.Exit(exitCode);
    return;
}

var builder = WebApplication.CreateSlimBuilder(args);

// AOT-safe source-generated JSON serializer for all Minimal API endpoints
builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJsonSerializerContext.Default);
});

// Strongly-typed AOT configuration binding (via EnableConfigurationBindingGenerator)
builder.Services.Configure<AppOptions>(builder.Configuration.GetSection("App"));
builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.Configure<CryptoOptions>(builder.Configuration.GetSection("Crypto"));
builder.Services.Configure<ScannerOptions>(builder.Configuration.GetSection("Scanner"));
builder.Services.Configure<WorkerOptions>(builder.Configuration.GetSection("Workers"));

// Startup safety guard: never allow DevMode in Production
if (builder.Environment.IsProduction() && builder.Configuration.GetValue<bool>("Auth:EnableDevMode"))
{
    throw new InvalidOperationException("FATAL: Auth:EnableDevMode cannot be enabled in Production.");
}

// CORS (allows Vite dev server with credentials when configured)
builder.Services.AddCors(options =>
{
    var allowedOrigin = builder.Configuration["App:PublicBaseUrl"] ?? "http://localhost:5173";
    options.AddDefaultPolicy(policy =>
    {
        policy.WithOrigins(allowedOrigin)
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials();
    });
});

// HTTP Clients
builder.Services.AddHttpClient("github", c => c.Timeout = TimeSpan.FromSeconds(45)).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
builder.Services.AddHttpClient("azdo", c => c.Timeout = TimeSpan.FromSeconds(45));
builder.Services.AddHttpClient("graph", c => c.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddHttpClient("keyvault", c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddHttpClient("threatintel", c =>
{
    c.Timeout = TimeSpan.FromSeconds(60);
    c.MaxResponseContentBufferSize = 200L * 1024 * 1024; // bound feed bodies (KEV/EPSS/OSV are far smaller)
    c.DefaultRequestHeaders.UserAgent.ParseAdd("SbomTracker/1.0 (+https://sbom-tracker.local)");
});
// Feeds that send an API key never follow redirects, so the key can't be forwarded to another host.
builder.Services.AddHttpClient("threatintel-keyed", c =>
{
    c.Timeout = TimeSpan.FromSeconds(60);
    c.MaxResponseContentBufferSize = 200L * 1024 * 1024;
    c.DefaultRequestHeaders.UserAgent.ParseAdd("SbomTracker/1.0 (+https://sbom-tracker.local)");
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
builder.Services.AddHttpClient("ticketing", c => c.Timeout = TimeSpan.FromSeconds(30));
builder.Services.AddHttpClient("notifications", c => c.Timeout = TimeSpan.FromSeconds(15));
// SIEM delivery and Azure managed-identity token endpoints. Redirects are never followed, so tokens can't leak to another host.
builder.Services.AddHttpClient(SbomTracker.Api.Services.Siem.SiemForwarder.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        // Refuse to connect to private, loopback or link-local addresses even if a public name resolves to one.
        ConnectCallback = async (ctx, ct) =>
        {
            var addresses = await System.Net.Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct);
            var target = addresses.FirstOrDefault(a => !SbomTracker.Api.Services.Siem.SiemNetwork.IsInternalAddress(a))
                ?? throw new HttpRequestException($"Refusing to send SIEM events to an internal address ({ctx.DnsEndPoint.Host}).");
            var socket = new System.Net.Sockets.Socket(target.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new System.Net.IPEndPoint(target, ctx.DnsEndPoint.Port), ct);
                return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    });
builder.Services.AddHttpClient(SbomTracker.Api.Services.Siem.AzureMonitorTokenProvider.ImdsClientName, c => c.Timeout = TimeSpan.FromSeconds(5))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false });
builder.Services.AddHttpClient(SbomTracker.Api.Services.Siem.AzureMonitorTokenProvider.IdentityClientName, c => c.Timeout = TimeSpan.FromSeconds(20))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });

// Database (NpgsqlDataSource + explicit typed PostgresSbomStore, zero reflection)
var connectionString = builder.Configuration.GetConnectionString("Postgres")
    ?? Environment.GetEnvironmentVariable("DATABASE_URL")
    ?? "Host=localhost;Port=5432;Database=sbom_tracker;Username=sbom;Password=sbom_dev_password";

if (!builder.Environment.IsEnvironment("Testing"))
{
    builder.Services.AddSingleton(_ => new NpgsqlDataSourceBuilder(connectionString).Build());
    builder.Services.AddSingleton<SqlMigrationRunner>();
    builder.Services.AddSingleton<ISbomStore, PostgresSbomStore>();
}

// Envelope Encryption
var kekProviderName = builder.Configuration["Crypto:KekProvider"] ?? "MasterKey";
if (kekProviderName.Equals("AzureKeyVault", StringComparison.OrdinalIgnoreCase))
    builder.Services.AddSingleton<IKekProvider, AzureKeyVaultKekProvider>();
else
    builder.Services.AddSingleton<IKekProvider, MasterKeyKekProvider>();
builder.Services.AddSingleton<ISecretProtector, EnvelopeSecretProtector>();

// Auth, SAML 2.0, Project Isolation & Entra Group Overage
builder.Services.AddSingleton<Saml2Service>();
builder.Services.AddSingleton<IEntraGroupOverageClient, EntraGroupOverageClient>();
builder.Services.AddSingleton<AuthSessionService>();
builder.Services.AddSingleton<ProjectAccessResolver>();

// Enterprise controls: tamper-evident audit chain and SIEM forwarding
builder.Services.AddSingleton<SbomTracker.Api.Services.Audit.AuditChainService>();
builder.Services.AddSingleton<SbomTracker.Api.Services.Siem.AzureMonitorTokenProvider>();
builder.Services.AddSingleton<SbomTracker.Api.Services.Siem.SiemForwarder>();

// Azure DevOps & Scanners
builder.Services.AddSingleton<SbomTracker.Api.Services.GitHub.GitHubSourceClient>();
builder.Services.AddSingleton<AzureDevOpsClient>();
builder.Services.AddSingleton<ISbomGenerator, SyftSbomGenerator>();
builder.Services.AddSingleton<ISbomGenerator, TrivySbomGenerator>();
builder.Services.AddSingleton<ISbomGenerator, BuiltInManifestSbomGenerator>();
builder.Services.AddSingleton<LocalThreatIntelVulnerabilityScanner>();
builder.Services.AddSingleton<IVulnerabilityScanner, TrivyVulnerabilityScanner>();
builder.Services.AddSingleton<IVulnerabilityScanner, OsvScannerVulnerabilityScanner>();
builder.Services.AddSingleton<IVulnerabilityScanner>(sp => sp.GetRequiredService<LocalThreatIntelVulnerabilityScanner>());
builder.Services.AddSingleton<ScannerOrchestrator>();

// Threat Intel Feeds (pluggable IThreatIntelFeed implementations)
builder.Services.AddSingleton<IThreatIntelFeed, OsvThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed, CisaKevThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed, EpssThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed, PwnWatchThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed, CveNowThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed, CustomJsonThreatIntelFeed>();
builder.Services.AddSingleton<ConfigurableJsonThreatIntelFeed>();
builder.Services.AddSingleton<IThreatIntelFeed>(sp => sp.GetRequiredService<ConfigurableJsonThreatIntelFeed>());
builder.Services.AddSingleton<ThreatIntelEnrichmentService>();

// Ticketing, ACS Email & Notifications
builder.Services.AddSingleton<ITicketingIntegration, ServiceNowTicketingIntegration>();
builder.Services.AddSingleton<ITicketingIntegration, JiraTicketingIntegration>();
builder.Services.AddSingleton<TicketingService>();
builder.Services.AddSingleton<INotificationDispatcher, NotificationDispatcher>();
builder.Services.AddSingleton<AzureCommunicationEmailClient>();
builder.Services.AddSingleton<EmailEscalationService>();

// Background Workers
builder.Services.AddSingleton<ScanJobQueue>();
builder.Services.AddSingleton<SbomTracker.Api.Services.Metrics.ResolutionVerificationService>();
builder.Services.AddSingleton<ScanWorkerService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ScanWorkerService>());
builder.Services.AddSingleton<PeriodicSyncWorkerService>();
builder.Services.AddSingleton<JobSchedulerService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<JobSchedulerService>());

var app = builder.Build();

// Run embedded SQL migrations and optional dev demo seed at startup
if (!app.Environment.IsEnvironment("Testing"))
{
    var migrator = app.Services.GetRequiredService<SqlMigrationRunner>();
    await migrator.RunMigrationsAsync();

    if (app.Environment.IsDevelopment() && app.Configuration.GetValue<bool>("App:EnableDemoSeed"))
    {
        var store = app.Services.GetRequiredService<ISbomStore>();
        await DemoDataSeeder.SeedIfEmptyAsync(store, app.Logger);
    }
}

app.UseCors();

// Session / API-token authentication (populates HttpContext.Items[HttpContextUserKey])
app.UseMusterAuthentication();

// Map Minimal API endpoints
app.MapAuthEndpoints();
app.MapInventoryEndpoints();
app.MapFindingsAndReportsEndpoints();
app.MapAdminEndpoints();
app.MapSchedulerEndpoints();
app.MapEnterpriseEndpoints();

app.Run();

public partial class Program;
