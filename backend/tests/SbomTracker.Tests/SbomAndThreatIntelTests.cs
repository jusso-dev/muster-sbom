using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;
using Xunit;

namespace SbomTracker.Tests;

public sealed class SbomAndThreatIntelTests
{
    [Fact]
    public async Task BuiltInManifestSbomGenerator_ParsesMultiEcosystemManifests_AndProducesValidCdxAndSpdx()
    {
        using var workspace = new IsolatedScanWorkspace();
        var root = workspace.RootPath;

        // .NET
        await File.WriteAllTextAsync(Path.Combine(root, "App.csproj"), """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Npgsql" Version="9.0.3" />
              </ItemGroup>
            </Project>
            """);
        // Node.js
        await File.WriteAllTextAsync(Path.Combine(root, "package.json"), """
            { "dependencies": { "react": "^19.1.0", "express": "4.19.2" } }
            """);
        // Python
        await File.WriteAllTextAsync(Path.Combine(root, "requirements.txt"), "urllib3==2.0.7\nfastapi==0.111.0\n");
        // Go
        await File.WriteAllTextAsync(Path.Combine(root, "go.mod"), "module demo\nrequire golang.org/x/net v0.23.0\n");
        // Rust
        await File.WriteAllTextAsync(Path.Combine(root, "Cargo.toml"), "[dependencies]\nserde = \"1.0.210\"\n");
        // PHP
        await File.WriteAllTextAsync(Path.Combine(root, "composer.json"), """{ "require": { "symfony/http-foundation": "^7.1.0" } }""");
        // Ruby
        await File.WriteAllTextAsync(Path.Combine(root, "Gemfile"), "gem 'rails', '7.2.0'\n");
        // Java Maven
        await File.WriteAllTextAsync(Path.Combine(root, "pom.xml"), """
            <project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.17.0</version></dependency></dependencies></project>
            """);
        // Dockerfile
        await File.WriteAllTextAsync(Path.Combine(root, "Dockerfile"), "FROM mcr.microsoft.com/dotnet/aspnet:8.0\n");
        // GitHub workflow
        Directory.CreateDirectory(Path.Combine(root, ".github", "workflows"));
        await File.WriteAllTextAsync(Path.Combine(root, ".github", "workflows", "ci.yml"), "steps:\n  - uses: actions/checkout@v4\n");

        var generator = new BuiltInManifestSbomGenerator(Options.Create(new ScannerOptions()));
        var result = await generator.GenerateAsync(new SbomScanContext(root, "polyglot-repo", "Platform", "main", "abc1234"));

        Assert.Contains(result.Components, c => c.Ecosystem == "nuget" && c.Name == "Npgsql" && c.Version == "9.0.3");
        Assert.Contains(result.Components, c => c.Ecosystem == "npm" && c.Name == "express");
        Assert.Contains(result.Components, c => c.Ecosystem == "pypi" && c.Name == "urllib3");
        Assert.Contains(result.Components, c => c.Ecosystem == "golang" && c.Name == "golang.org/x/net");
        Assert.Contains(result.Components, c => c.Ecosystem == "cargo" && c.Name == "serde");
        Assert.Contains(result.Components, c => c.Ecosystem == "composer" && c.Name == "symfony/http-foundation");
        Assert.Contains(result.Components, c => c.Ecosystem == "rubygems" && c.Name == "rails");
        Assert.Contains(result.Components, c => c.Ecosystem == "maven" && c.Name == "org.apache.logging.log4j:log4j-core");
        Assert.Contains(result.Components, c => c.Ecosystem == "docker" && c.Name == "mcr.microsoft.com/dotnet/aspnet");
        Assert.Contains(result.Components, c => c.Ecosystem == "github-actions" && c.Name == "actions/checkout");

        // Verify valid CycloneDX 1.6 & SPDX 2.3 JSON via source-generated context
        var cdx = JsonSerializer.Deserialize(result.CycloneDxJson, AppJsonSerializerContext.Default.CycloneDxBom);
        Assert.NotNull(cdx);
        Assert.Equal("CycloneDX", cdx!.BomFormat);
        Assert.True(cdx.Components.Count >= 10);

        var spdx = JsonSerializer.Deserialize(result.SpdxJson, AppJsonSerializerContext.Default.SpdxDocument);
        Assert.NotNull(spdx);
        Assert.Equal("SPDX-2.3", spdx!.SpdxVersion);
        Assert.True(spdx.Packages.Count >= 11); // root + components
    }

    [Fact]
    public void IsolatedScanWorkspace_BlocksPathTraversal()
    {
        using var workspace = new IsolatedScanWorkspace();
        Assert.Throws<InvalidOperationException>(() => workspace.ResolveSafePath("../../etc/passwd"));
    }

    [Fact]
    public void SbomDiffEngine_DetectsAddedRemovedUpgradedDowngraded()
    {
        var prevId = Guid.NewGuid();
        var nextId = Guid.NewGuid();
        var prev = new List<SbomComponentRecord>
        {
            new(Guid.NewGuid(), prevId, "pkg:npm/express@4.18.2", "express", "4.18.2", "npm", true, "MIT", "package.json", ""),
            new(Guid.NewGuid(), prevId, "pkg:npm/lodash@4.17.21", "lodash", "4.17.21", "npm", true, "MIT", "package.json", ""),
            new(Guid.NewGuid(), prevId, "pkg:npm/axios@1.7.0", "axios", "1.7.0", "npm", true, "MIT", "package.json", "")
        };
        var next = new List<SbomComponentRecord>
        {
            new(Guid.NewGuid(), nextId, "pkg:npm/express@4.19.2", "express", "4.19.2", "npm", true, "MIT", "package.json", ""),
            new(Guid.NewGuid(), nextId, "pkg:npm/axios@1.6.0", "axios", "1.6.0", "npm", true, "MIT", "package.json", ""),
            new(Guid.NewGuid(), nextId, "pkg:npm/vite@6.0.0", "vite", "6.0.0", "npm", true, "MIT", "package.json", "")
        };

        var diffs = SbomDiffEngine.ComputeDiff(nextId, prevId, prev, next);
        Assert.Contains(diffs, d => d.Name == "express" && d.ChangeType == "Upgraded" && d.PreviousVersion == "4.18.2" && d.NewVersion == "4.19.2");
        Assert.Contains(diffs, d => d.Name == "axios" && d.ChangeType == "Downgraded");
        Assert.Contains(diffs, d => d.Name == "lodash" && d.ChangeType == "Removed");
        Assert.Contains(diffs, d => d.Name == "vite" && d.ChangeType == "Added");
    }

    [Fact]
    public async Task ThreatIntelReEvaluation_UpdatesExistingFindingsWithoutReCloning()
    {
        var store = new InMemorySbomStore();
        var repo = await store.UpsertRepositoryAsync(new RepositoryRecord(
            Guid.NewGuid(), Guid.NewGuid(), "r1", "Proj", "api", "main", "https://dev.azure.com/x",
            [], null, "sha1", DateTimeOffset.UtcNow, "Succeeded", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        var snapId = Guid.NewGuid();
        var comp = new SbomComponentRecord(Guid.NewGuid(), snapId, "pkg:pypi/urllib3@2.0.7", "urllib3", "2.0.7", "pypi", true, "MIT", "requirements.txt", "");
        await store.CreateSnapshotAsync(new SbomSnapshotRecord(snapId, repo.Id, null, "sha1", "main", "builtin", 1, ["pypi"], "{}", "{}", DateTimeOffset.UtcNow), [comp], []);

        // Initial finding with no KEV/pwn.watch
        var initial = await store.UpsertFindingAsync(new VulnerabilityFindingRecord(
            Guid.NewGuid(), repo.Id, snapId, comp.Id, "CVE-2026-99999", "GHSA-test", "Test Vuln", "Desc",
            comp.Purl, comp.Name, comp.Version, "pypi", "2.3.0", true,
            SeverityLevels.High, 7.5, 0.05, 0.4, false, null, null, false, false, null, false, null,
            30, FindingStatuses.New, null, null, DateTimeOffset.UtcNow.AddDays(30),
            null, null, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));

        // New threat-intel feed update adds CVE-2026-99999 to CISA KEV + pwn.watch!
        await store.UpsertThreatIntelEntriesAsync([
            new ThreatIntelEntryRecord(
                Guid.NewGuid(), "CVE-2026-99999", "cisa-kev", "Active Exploit", "Now in KEV",
                SeverityLevels.Critical, 9.8, null, 0.92, 0.99,
                true, DateOnly.FromDateTime(DateTime.UtcNow), DateOnly.FromDateTime(DateTime.UtcNow.AddDays(7)), true,
                true, "https://pwn.watch/cve/CVE-2026-99999", "In-the-wild exploitation",
                true, "https://cve.now/CVE-2026-99999",
                [comp.Purl], ["2.3.0"], [], "{}", DateTimeOffset.UtcNow)
        ]);

        var protector = new EnvelopeSecretProtector(new MasterKeyKekProvider(RandomNumberGenerator.GetBytes(32)));
        var svc = new ThreatIntelEnrichmentService(store, protector, [], new LocalThreatIntelVulnerabilityScanner(store), NullLogger<ThreatIntelEnrichmentService>.Instance);

        var updatedCount = await svc.ReEvaluateAllLatestSbomsAsync();
        Assert.True(updatedCount >= 1);

        var refreshed = await store.GetFindingByIdAsync(initial.Id);
        Assert.NotNull(refreshed);
        Assert.True(refreshed!.IsKev);
        Assert.True(refreshed.PwnWatchActive);
        Assert.True(refreshed.CveNowActive);
        Assert.True(refreshed.PriorityScore >= 90);
    }

    [Fact]
    public void TicketingMappers_MapSeverityAndKevCorrectly()
    {
        Assert.Equal(("1", "1"), ServiceNowTicketingIntegration.MapImpactUrgency("Medium", isKev: true));
        Assert.Equal(("2", "2"), ServiceNowTicketingIntegration.MapImpactUrgency("Medium", isKev: false));
        Assert.Equal(FindingStatuses.Resolved, ServiceNowTicketingIntegration.MapStateToFindingStatus("7"));

        Assert.Equal("Highest", JiraTicketingIntegration.MapPriority("High", isKev: true));
        Assert.Equal("High", JiraTicketingIntegration.MapPriority("High", isKev: false));
        Assert.Equal(FindingStatuses.Resolved, JiraTicketingIntegration.MapStatusToFindingStatus("Done"));
    }
}
