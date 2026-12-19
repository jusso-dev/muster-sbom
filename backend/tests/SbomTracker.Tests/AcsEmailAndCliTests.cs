using System.Security.Cryptography;
using SbomTracker.Api.Cli;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Scanners;
using Xunit;

namespace SbomTracker.Tests;

public sealed class AcsEmailAndCliTests
{
    [Fact]
    public void AcsEmailClient_ParsesConnectionString_AndSignsHmacSha256()
    {
        var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var connStr = $"endpoint=https://muster-acs.australia.communication.azure.com/;accesskey={key}";

        var (endpoint, parsedKey) = AzureCommunicationEmailClient.ParseConnectionString(connStr);
        Assert.Equal("https://muster-acs.australia.communication.azure.com", endpoint);
        Assert.Equal(key, parsedKey);

        var uri = new Uri($"{endpoint}/emails:send?api-version=2023-03-31");
        var (dateHdr, contentHash, authHdr) = AzureCommunicationEmailClient.ComputeHmacAuthHeaders(
            "POST", uri, "{\"test\":true}", parsedKey, new DateTimeOffset(2026, 12, 19, 8, 0, 0, TimeSpan.Zero));

        Assert.Equal("Sat, 19 Dec 2026 08:00:00 GMT", dateHdr);
        Assert.NotEmpty(contentHash);
        Assert.StartsWith("HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=", authHdr);
    }

    [Fact]
    public void EmailTemplateRenderer_AppliesCustomThemeAndSubstitutesVariables()
    {
        var tpl = new EmailTemplateRecord(
            Guid.NewGuid(), "custom-nag", "Custom Nag", "SlaNag",
            "[Nudge #{{nag_count}}] {{team_name}}: {{open_count}} open (MTTR {{mttr_display}})",
            "Custom Branded Header",
            "<p>Hello {{team_name}}, fix {{kev_count}} KEVs in {{project_name}}.</p>{{findings_table}}",
            "Yuma IT SecOps", "#E11D48", "#38BDF8", "#0B1120", "https://example.com/logo.png", "Urgent", false, DateTimeOffset.UtcNow);

        var (subj, html, plain) = EmailTemplateRenderer.Render(tpl, new Dictionary<string, string>
        {
            ["nag_count"] = "3",
            ["team_name"] = "Payments Core",
            ["open_count"] = "7",
            ["kev_count"] = "2",
            ["project_name"] = "FinTech",
            ["mttr_display"] = "14.2h"
        });

        Assert.Equal("[Nudge #3] Payments Core: 7 open (MTTR 14.2h)", subj);
        Assert.Contains("#E11D48", html);
        Assert.Contains("#38BDF8", html);
        Assert.Contains("Custom Branded Header", html);
        Assert.Contains("Yuma IT SecOps", html);
        Assert.Contains("Payments Core", plain);
    }

    [Fact]
    public async Task CliRunner_StandalonePipelineScan_WritesCdxSpdxCsvAndHtmlArtifacts()
    {
        using var ws = new IsolatedScanWorkspace();
        await File.WriteAllTextAsync(Path.Combine(ws.RootPath, "App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" /></ItemGroup></Project>");
        await File.WriteAllTextAsync(Path.Combine(ws.RootPath, "requirements.txt"), "urllib3==2.0.7\n");

        var outDir = Path.Combine(ws.RootPath, "out");
        Directory.CreateDirectory(outDir);
        var cdx = Path.Combine(outDir, "sbom.cdx.json");
        var spdx = Path.Combine(outDir, "sbom.spdx.json");
        var csv = Path.Combine(outDir, "findings.csv");
        var html = Path.Combine(outDir, "summary.html");

        var exitCode = await CliRunner.RunAsync([
            "scan", "--path", ws.RootPath, "--repo", "cli-test-repo", "--project", "PipelineProj",
            "--out-cdx", cdx, "--out-spdx", spdx, "--out-csv", csv, "--out-html", html, "--offline"
        ]);

        Assert.Equal(0, exitCode);
        Assert.True(File.Exists(cdx));
        Assert.True(File.Exists(spdx));
        Assert.True(File.Exists(csv));
        Assert.True(File.Exists(html));
        Assert.Contains("Newtonsoft.Json", await File.ReadAllTextAsync(cdx));
        Assert.Contains("SPDX-2.3", await File.ReadAllTextAsync(spdx));
    }
}
