using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.AzureDevOps;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;
using SbomTracker.Api.Services.Workers;

var host = new HostBuilder()
    .ConfigureFunctionsWorkerDefaults()
    .ConfigureServices((ctx, services) =>
    {
        var cfg = ctx.Configuration;
        services.Configure<AppOptions>(cfg.GetSection("App"));
        services.Configure<CryptoOptions>(cfg.GetSection("Crypto"));
        services.Configure<ScannerOptions>(cfg.GetSection("Scanner"));
        services.Configure<WorkerOptions>(o => o.EnableBackgroundWorkers = false);

        services.AddHttpClient("azdo", c => c.Timeout = TimeSpan.FromSeconds(45));
        services.AddHttpClient("github", c => c.Timeout = TimeSpan.FromSeconds(45)).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddHttpClient("threatintel", c =>
        {
            c.Timeout = TimeSpan.FromSeconds(60);
            c.MaxResponseContentBufferSize = 200L * 1024 * 1024;
            c.DefaultRequestHeaders.UserAgent.ParseAdd("MusterFunctions/1.0");
        });
        services.AddHttpClient("threatintel-keyed", c =>
        {
            c.Timeout = TimeSpan.FromSeconds(60);
            c.MaxResponseContentBufferSize = 200L * 1024 * 1024;
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddHttpClient("ticketing", c => c.Timeout = TimeSpan.FromSeconds(30));
        services.AddHttpClient("notifications", c => c.Timeout = TimeSpan.FromSeconds(20));

        var connStr = cfg.GetConnectionString("Postgres")
            ?? Environment.GetEnvironmentVariable("DATABASE_URL")
            ?? "Host=localhost;Port=5432;Database=muster;Username=muster;Password=change-me";
        services.AddSingleton(_ => new NpgsqlDataSourceBuilder(connStr).Build());
        services.AddSingleton<SqlMigrationRunner>();
        services.AddSingleton<ISbomStore, PostgresSbomStore>();
        services.AddSingleton<IKekProvider, MasterKeyKekProvider>();
        services.AddSingleton<ISecretProtector, EnvelopeSecretProtector>();

        services.AddSingleton<SbomTracker.Api.Services.GitHub.GitHubSourceClient>();
        services.AddSingleton<AzureDevOpsClient>();
        services.AddSingleton<ISbomGenerator, SyftSbomGenerator>();
        services.AddSingleton<ISbomGenerator, TrivySbomGenerator>();
        services.AddSingleton<ISbomGenerator, BuiltInManifestSbomGenerator>();
        services.AddSingleton<LocalThreatIntelVulnerabilityScanner>();
        services.AddSingleton<IVulnerabilityScanner, TrivyVulnerabilityScanner>();
        services.AddSingleton<IVulnerabilityScanner, OsvScannerVulnerabilityScanner>();
        services.AddSingleton<IVulnerabilityScanner>(sp => sp.GetRequiredService<LocalThreatIntelVulnerabilityScanner>());
        services.AddSingleton<ScannerOrchestrator>();

        services.AddSingleton<IThreatIntelFeed, OsvThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, CisaKevThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, EpssThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, PwnWatchThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, CveNowThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, CustomJsonThreatIntelFeed>();
        services.AddSingleton<IThreatIntelFeed, ConfigurableJsonThreatIntelFeed>();
        services.AddSingleton<ThreatIntelEnrichmentService>();

        services.AddSingleton<ITicketingIntegration, ServiceNowTicketingIntegration>();
        services.AddSingleton<ITicketingIntegration, JiraTicketingIntegration>();
        services.AddSingleton<TicketingService>();
        services.AddSingleton<INotificationDispatcher, NotificationDispatcher>();
        services.AddSingleton<AzureCommunicationEmailClient>();
        services.AddSingleton<EmailEscalationService>();

        services.AddSingleton<ScanJobQueue>();
        services.AddSingleton<SbomTracker.Api.Services.Metrics.ResolutionVerificationService>();
        services.AddSingleton<ScanWorkerService>();
        services.AddSingleton<PeriodicSyncWorkerService>();
    })
    .Build();

await host.RunAsync();
