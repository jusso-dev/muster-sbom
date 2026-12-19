using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;

namespace SbomTracker.Api.Database;

/// <summary>
/// Seeds realistic development/demo data (teams, Entra group mappings, repos, multi-ecosystem SBOMs,
/// diffs, CISA KEV / pwn.watch / cve.now enriched findings, and assigned reports) when enabled in Dev mode.
/// </summary>
public static class DemoDataSeeder
{
    public static async Task SeedIfEmptyAsync(ISbomStore store, ILogger logger, CancellationToken ct = default)
    {
        var existingTeams = await store.ListTeamsAsync(ct);
        if (existingTeams.Count > 0) return;

        logger.LogInformation("Seeding local development demo dataset...");

        // 1. Teams
        var platformTeam = await store.UpsertTeamAsync(new TeamRecord(
            Guid.NewGuid(), "Platform Engineering", "platform-engineering",
            "Core API gateways, authentication services, and cloud infrastructure.",
            "00000000-0000-0000-0000-000000000010", 7, 14, 30, 60, 90, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var paymentsTeam = await store.UpsertTeamAsync(new TeamRecord(
            Guid.NewGuid(), "Payments Core", "payments-core",
            "Card processing, settlement workers, and ledger microservices.",
            "00000000-0000-0000-0000-000000000020", 5, 10, 21, 45, 90, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var dataTeam = await store.UpsertTeamAsync(new TeamRecord(
            Guid.NewGuid(), "Data & ML Platform", "data-ml-platform",
            "Python ML pipelines, feature stores, and analytics APIs.",
            "00000000-0000-0000-0000-000000000040", 7, 14, 30, 60, 90, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        // 2. Entra Group Role Mappings (matching AuthSessionService.GetDevPersonas)
        await store.CreateGroupMappingAsync("00000000-0000-0000-0000-000000000001", "SG-SecOps-Admins", AppRoles.SecurityAdmin, null, ct);
        await store.CreateGroupMappingAsync("00000000-0000-0000-0000-000000000002", "SG-AppSec-Analysts", AppRoles.SecurityAnalyst, null, ct);
        await store.CreateGroupMappingAsync("00000000-0000-0000-0000-000000000010", "SG-Platform-Leads", AppRoles.TeamLead, platformTeam.Id, ct);
        await store.CreateGroupMappingAsync("00000000-0000-0000-0000-000000000020", "SG-Payments-Devs", AppRoles.TeamMember, paymentsTeam.Id, ct);
        await store.CreateGroupMappingAsync("00000000-0000-0000-0000-000000000030", "SG-Platform-Auditors", AppRoles.ReadOnly, platformTeam.Id, ct);

        // 3. Azure DevOps Org
        var org = await store.UpsertAzureDevOpsOrgAsync(new AzureDevOpsOrgRecord(
            Guid.NewGuid(), "Contoso Engineering", "https://dev.azure.com/contoso-eng", "Pat", "",
            "", "", "", "", "", "", "", 60, false, DateTimeOffset.UtcNow.AddMinutes(-25), null,
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        // 4. Repositories
        var repoGateway = await store.UpsertRepositoryAsync(new RepositoryRecord(
            Guid.NewGuid(), org.Id, "repo-api-gateway", "CorePlatform", "edge-api-gateway", "main",
            "https://dev.azure.com/contoso-eng/CorePlatform/_git/edge-api-gateway",
            ["tier-0", "internet-facing"], platformTeam.Id, "a19f4e2c8b01", DateTimeOffset.UtcNow.AddHours(-2),
            "Succeeded", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var repoPayments = await store.UpsertRepositoryAsync(new RepositoryRecord(
            Guid.NewGuid(), org.Id, "repo-payments-api", "FinTech", "payments-settlement-service", "main",
            "https://dev.azure.com/contoso-eng/FinTech/_git/payments-settlement-service",
            ["pci-dss", "tier-0"], paymentsTeam.Id, "88c210ef93ab", DateTimeOffset.UtcNow.AddHours(-4),
            "Succeeded", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var repoMl = await store.UpsertRepositoryAsync(new RepositoryRecord(
            Guid.NewGuid(), org.Id, "repo-fraud-ml", "DataScience", "fraud-scoring-pipeline", "main",
            "https://dev.azure.com/contoso-eng/DataScience/_git/fraud-scoring-pipeline",
            ["ml", "python"], dataTeam.Id, "54d019fe77c1", DateTimeOffset.UtcNow.AddHours(-6),
            "Succeeded", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        // 5. Snapshots, Components & Diffs
        var gwJob = await store.CreateScanJobAsync(new ScanJobRecord(
            Guid.NewGuid(), repoGateway.Id, "Scheduled", "scheduler", "Succeeded", "a19f4e2c8b01", 1, 3,
            DateTimeOffset.UtcNow.AddHours(-2).AddMinutes(-2), DateTimeOffset.UtcNow.AddHours(-2), null, DateTimeOffset.UtcNow.AddHours(-2)), ct);

        var gwComps = new List<ParsedComponent>
        {
            new("pkg:nuget/Newtonsoft.Json@13.0.1", "Newtonsoft.Json", "13.0.1", "nuget", true, "MIT", "src/Gateway.csproj"),
            new("pkg:nuget/System.Text.Json@8.0.4", "System.Text.Json", "8.0.4", "nuget", true, "MIT", "src/Gateway.csproj"),
            new("pkg:npm/express@4.19.2", "express", "4.19.2", "npm", true, "MIT", "portal/package-lock.json"),
            new("pkg:npm/vite@5.4.2", "vite", "5.4.2", "npm", true, "MIT", "portal/package-lock.json"),
            new("pkg:golang/golang.org/x/net@v0.23.0", "golang.org/x/net", "v0.23.0", "golang", false, "BSD-3-Clause", "sidecar/go.mod"),
            new("pkg:oci/mcr.microsoft.com/dotnet/aspnet@8.0", "mcr.microsoft.com/dotnet/aspnet", "8.0", "docker", true, "MIT", "Dockerfile")
        };
        var gwCtx = new SbomScanContext("", repoGateway.Name, repoGateway.ProjectName, "main", "a19f4e2c8b01");
        var gwSnapId = Guid.NewGuid();
        var gwSnapComps = gwComps.Select(c => new SbomComponentRecord(Guid.NewGuid(), gwSnapId, c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, "")).ToList();
        var gwDiffs = new List<SbomDiffRecord>
        {
            new(Guid.NewGuid(), gwSnapId, null, "Upgraded", "pkg:npm/express@4.19.2", "express", "npm", "4.18.2", "4.19.2"),
            new(Guid.NewGuid(), gwSnapId, null, "Added", "pkg:npm/vite@5.4.2", "vite", "npm", null, "5.4.2")
        };
        await store.CreateSnapshotAsync(new SbomSnapshotRecord(
            gwSnapId, repoGateway.Id, gwJob.Id, "a19f4e2c8b01", "main", "syft", gwSnapComps.Count,
            ["docker", "golang", "npm", "nuget"],
            SbomDocumentBuilder.BuildCycloneDxJson(gwCtx, "syft", gwComps),
            SbomDocumentBuilder.BuildSpdxJson(gwCtx, "syft", gwComps),
            DateTimeOffset.UtcNow.AddHours(-2)), gwSnapComps, gwDiffs, ct);

        var paySnapId = Guid.NewGuid();
        var payComps = new List<ParsedComponent>
        {
            new("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0", "org.apache.logging.log4j:log4j-core", "2.17.0", "maven", true, "Apache-2.0", "pom.xml"),
            new("pkg:cargo/openssl@0.10.64", "openssl", "0.10.64", "cargo", false, "Apache-2.0", "crypto-worker/Cargo.lock"),
            new("pkg:nuget/Npgsql@8.0.3", "Npgsql", "8.0.3", "nuget", true, "PostgreSQL", "Payments.csproj")
        };
        var payCtx = new SbomScanContext("", repoPayments.Name, repoPayments.ProjectName, "main", "88c210ef93ab");
        var paySnapComps = payComps.Select(c => new SbomComponentRecord(Guid.NewGuid(), paySnapId, c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, "")).ToList();
        await store.CreateSnapshotAsync(new SbomSnapshotRecord(
            paySnapId, repoPayments.Id, null, "88c210ef93ab", "main", "trivy-sbom", paySnapComps.Count,
            ["cargo", "maven", "nuget"],
            SbomDocumentBuilder.BuildCycloneDxJson(payCtx, "trivy-sbom", payComps),
            SbomDocumentBuilder.BuildSpdxJson(payCtx, "trivy-sbom", payComps),
            DateTimeOffset.UtcNow.AddHours(-4)), paySnapComps, [], ct);

        var mlSnapId = Guid.NewGuid();
        var mlComps = new List<ParsedComponent>
        {
            new("pkg:pypi/urllib3@2.0.7", "urllib3", "2.0.7", "pypi", true, "MIT", "requirements.txt"),
            new("pkg:pypi/cryptography@42.0.5", "cryptography", "42.0.5", "pypi", true, "Apache-2.0", "poetry.lock"),
            new("pkg:pypi/fastapi@0.111.0", "fastapi", "0.111.0", "pypi", true, "MIT", "pyproject.toml")
        };
        var mlCtx = new SbomScanContext("", repoMl.Name, repoMl.ProjectName, "main", "54d019fe77c1");
        var mlSnapComps = mlComps.Select(c => new SbomComponentRecord(Guid.NewGuid(), mlSnapId, c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, "")).ToList();
        await store.CreateSnapshotAsync(new SbomSnapshotRecord(
            mlSnapId, repoMl.Id, null, "54d019fe77c1", "main", "builtin-manifest-sbom", mlSnapComps.Count,
            ["pypi"],
            SbomDocumentBuilder.BuildCycloneDxJson(mlCtx, "builtin-manifest-sbom", mlComps),
            SbomDocumentBuilder.BuildSpdxJson(mlCtx, "builtin-manifest-sbom", mlComps),
            DateTimeOffset.UtcNow.AddHours(-6)), mlSnapComps, [], ct);

        // 6. Enriched Findings (KEV, pwn.watch, cve.now, EPSS)
        var f1 = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(
            Guid.NewGuid(), repoGateway.Id, gwSnapId, gwSnapComps[1].Id,
            "CVE-2024-43485", "GHSA-8g4q-xg66-9fp4",
            "System.Text.Json Denial of Service via crafted JSON payload",
            "Unbounded memory/CPU consumption when parsing maliciously crafted JSON inputs on public gateway endpoints.",
            "pkg:nuget/System.Text.Json@8.0.4", "System.Text.Json", "8.0.4", "nuget", "8.0.5", true,
            SeverityLevels.Critical, 9.1, 0.87, 0.99,
            true, DateOnly.FromDateTime(DateTime.UtcNow.AddDays(-12)), DateOnly.FromDateTime(DateTime.UtcNow.AddDays(5)), true,
            true, "https://pwn.watch/cve/CVE-2024-43485",
            true, "https://cve.now/CVE-2024-43485",
            PriorityScoringEngine.ComputeBreakdown("Critical", 9.1, true, true, true, true, 0.87, true).TotalScore,
            FindingStatuses.InProgress, platformTeam.Id, null,
            DateTimeOffset.UtcNow.AddDays(-1), // Overdue SLA for demo visibility!
            null, null, null, DateTimeOffset.UtcNow.AddDays(-8), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var f2 = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(
            Guid.NewGuid(), repoGateway.Id, gwSnapId, gwSnapComps[4].Id,
            "CVE-2024-45338", "GO-2024-3333",
            "golang.org/x/net Non-linear HTML parsing complexity",
            "Malformed HTML input causes excessive CPU consumption in golang.org/x/net/html.",
            "pkg:golang/golang.org/x/net@v0.23.0", "golang.org/x/net", "v0.23.0", "golang", "v0.33.0", false,
            SeverityLevels.High, 7.5, 0.34, 0.91,
            false, null, null, false,
            false, null,
            true, "https://cve.now/CVE-2024-45338",
            PriorityScoringEngine.ComputeBreakdown("High", 7.5, false, false, false, true, 0.34, false).TotalScore,
            FindingStatuses.Assigned, platformTeam.Id, null,
            DateTimeOffset.UtcNow.AddDays(18),
            null, null, null, DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var f3 = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(
            Guid.NewGuid(), repoPayments.Id, paySnapId, paySnapComps[0].Id,
            "CVE-2021-44832", "GHSA-8489-44mv-ggj8",
            "Apache Log4j2 JDBC Appender Remote Code Execution",
            "Arbitrary code execution via untrusted JNDI lookup in Log4j2 configuration.",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0", "org.apache.logging.log4j:log4j-core", "2.17.0", "maven", "2.17.1", true,
            SeverityLevels.Critical, 9.8, 0.94, 0.998,
            true, DateOnly.FromDateTime(DateTime.UtcNow.AddDays(-30)), DateOnly.FromDateTime(DateTime.UtcNow.AddDays(2)), true,
            true, "https://pwn.watch/cve/CVE-2021-44832",
            false, null,
            PriorityScoringEngine.ComputeBreakdown("Critical", 9.8, true, true, true, false, 0.94, true).TotalScore,
            FindingStatuses.Assigned, paymentsTeam.Id, null,
            DateTimeOffset.UtcNow.AddDays(3),
            null, null, null, DateTimeOffset.UtcNow.AddDays(-3), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        var f4 = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(
            Guid.NewGuid(), repoMl.Id, mlSnapId, mlSnapComps[0].Id,
            "CVE-2024-37891", "GHSA-34jh-p97f-mpxf",
            "urllib3 Proxy-Authorization header leak on cross-origin redirect",
            "Proxy-Authorization header is not stripped during cross-origin HTTP redirects.",
            "pkg:pypi/urllib3@2.0.7", "urllib3", "2.0.7", "pypi", "2.2.2", true,
            SeverityLevels.Medium, 5.9, 0.12, 0.72,
            false, null, null, false,
            false, null, false, null,
            PriorityScoringEngine.ComputeBreakdown("Medium", 5.9, false, false, false, false, 0.12, true).TotalScore,
            FindingStatuses.New, dataTeam.Id, null,
            DateTimeOffset.UtcNow.AddDays(45),
            null, null, null, DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow), ct);

        // 7. Assigned SBOM Reports
        await store.CreateReportAsync(new SbomReportRecord(
            Guid.NewGuid(), "Q4 Edge API Gateway — KEV & High Remediation Bundle",
            repoGateway.Id, gwSnapId, platformTeam.Id, null, "jordan.chen@contoso.dev",
            FindingStatuses.InProgress, DateTimeOffset.UtcNow.AddDays(5),
            "Prioritize System.Text.Json 8.0.5 upgrade first due to active CISA KEV + pwn.watch exploitation.",
            "{}", DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow),
            [f1.Id, f2.Id], ct);

        await store.CreateReportAsync(new SbomReportRecord(
            Guid.NewGuid(), "Payments Settlement — Urgent Log4j2 Patch",
            repoPayments.Id, paySnapId, paymentsTeam.Id, null, "jordan.chen@contoso.dev",
            FindingStatuses.Assigned, DateTimeOffset.UtcNow.AddDays(3),
            "PCI-DSS Tier-0 repository: patch log4j-core to 2.17.1+ and verify via rescan.",
            "{}", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow),
            [f3.Id], ct);

        logger.LogInformation("Demo dataset seeded successfully (3 teams, 3 repos, 4 findings, 2 assigned reports).");
    }
}
