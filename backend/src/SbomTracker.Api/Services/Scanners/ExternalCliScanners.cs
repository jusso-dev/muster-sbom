using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.Scanners;

public static class SubprocessRunner
{
    public static async Task<(int ExitCode, string StdOut, string StdErr)> RunAsync(
        string binary,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = binary,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to spawn '{binary}'.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var errTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await WaitOrKillAsync(proc, cts.Token);
        return (proc.ExitCode, await outTask, await errTask);
    }

    /// <summary>
    /// Waits for exit; on timeout or cancellation kills the whole process tree before rethrowing,
    /// so a hung git/syft/trivy/osv-scanner never outlives its job slot.
    /// </summary>
    public static async Task WaitOrKillAsync(Process proc, CancellationToken ct)
    {
        try
        {
            await proc.WaitForExitAsync(ct);
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // already exited
            }
            using var reap = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await proc.WaitForExitAsync(reap.Token); } catch (OperationCanceledException) { }
            throw;
        }
    }

    public static async Task<bool> CheckBinaryExistsAsync(string binary, string versionArg, CancellationToken ct)
    {
        try
        {
            var (code, _, _) = await RunAsync(binary, [versionArg], TimeSpan.FromSeconds(5), ct);
            return code == 0;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Invokes Syft CLI in an isolated subprocess to produce CycloneDX JSON + normalised components & SPDX JSON.
/// </summary>
public sealed class SyftSbomGenerator(IOptions<ScannerOptions> options) : ISbomGenerator
{
    public string Name => "syft";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        SubprocessRunner.CheckBinaryExistsAsync(options.Value.SyftBinaryPath, "version", ct);

    public async Task<GeneratedSbomResult> GenerateAsync(SbomScanContext context, CancellationToken ct = default)
    {
        var timeout = TimeSpan.FromSeconds(Math.Max(30, options.Value.SubprocessTimeoutSeconds));
        var (exitCode, stdout, stderr) = await SubprocessRunner.RunAsync(
            options.Value.SyftBinaryPath,
            [$"dir:{context.WorkspacePath}", "-o", "cyclonedx-json", "-q"],
            timeout, ct);

        if (exitCode != 0)
            throw new InvalidOperationException($"syft exited with {exitCode}: {stderr}");

        var bom = JsonSerializer.Deserialize(stdout, AppJsonSerializerContext.Default.CycloneDxBom)
            ?? new CycloneDxBom();

        var components = ExtractFromCycloneDx(bom);
        var spdx = SbomDocumentBuilder.BuildSpdxJson(context, Name, components);
        return new GeneratedSbomResult(Name, components, stdout, spdx);
    }

    internal static List<ParsedComponent> ExtractFromCycloneDx(CycloneDxBom bom)
    {
        var list = new List<ParsedComponent>();
        foreach (var c in bom.Components)
        {
            var purl = c.Purl ?? $"pkg:generic/{Uri.EscapeDataString(c.Name)}@{Uri.EscapeDataString(c.Version)}";
            var eco = InferEcosystemFromPurl(purl);
            var lic = c.Licenses?.FirstOrDefault()?.License?.Id
                ?? c.Licenses?.FirstOrDefault()?.Expression
                ?? c.Licenses?.FirstOrDefault()?.License?.Name
                ?? "";
            var manifest = c.Properties?.FirstOrDefault(p => p.Name.Contains("location", StringComparison.OrdinalIgnoreCase) || p.Name == "sbom:manifest")?.Value ?? "";
            var directProp = c.Properties?.FirstOrDefault(p => p.Name == "sbom:direct")?.Value;
            var isDirect = string.Equals(directProp, "true", StringComparison.OrdinalIgnoreCase);

            list.Add(new ParsedComponent(purl, c.Name, c.Version, eco, isDirect, lic, manifest));
        }
        return list;
    }

    internal static string InferEcosystemFromPurl(string purl)
    {
        if (!purl.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return "generic";
        var rest = purl[4..];
        var slash = rest.IndexOf('/');
        return slash > 0 ? rest[..slash].ToLowerInvariant() : "generic";
    }
}

/// <summary>
/// Invokes Trivy CLI in an isolated subprocess to produce CycloneDX JSON.
/// </summary>
public sealed class TrivySbomGenerator(IOptions<ScannerOptions> options) : ISbomGenerator
{
    public string Name => "trivy-sbom";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        SubprocessRunner.CheckBinaryExistsAsync(options.Value.TrivyBinaryPath, "--version", ct);

    public async Task<GeneratedSbomResult> GenerateAsync(SbomScanContext context, CancellationToken ct = default)
    {
        var timeout = TimeSpan.FromSeconds(Math.Max(30, options.Value.SubprocessTimeoutSeconds));
        var (exitCode, stdout, stderr) = await SubprocessRunner.RunAsync(
            options.Value.TrivyBinaryPath,
            ["fs", "--format", "cyclonedx", "--quiet", context.WorkspacePath],
            timeout, ct);

        if (exitCode != 0)
            throw new InvalidOperationException($"trivy sbom exited with {exitCode}: {stderr}");

        var bom = JsonSerializer.Deserialize(stdout, AppJsonSerializerContext.Default.CycloneDxBom)
            ?? new CycloneDxBom();
        var components = SyftSbomGenerator.ExtractFromCycloneDx(bom);
        var spdx = SbomDocumentBuilder.BuildSpdxJson(context, Name, components);
        return new GeneratedSbomResult(Name, components, stdout, spdx);
    }
}

/// <summary>
/// Invokes Trivy CLI in an isolated subprocess for vulnerability detection.
/// </summary>
public sealed class TrivyVulnerabilityScanner(IOptions<ScannerOptions> options) : IVulnerabilityScanner
{
    public string Name => "trivy";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        SubprocessRunner.CheckBinaryExistsAsync(options.Value.TrivyBinaryPath, "--version", ct);

    public async Task<IReadOnlyList<DetectedVulnerability>> ScanAsync(VulnScanContext context, CancellationToken ct = default)
    {
        var timeout = TimeSpan.FromSeconds(Math.Max(30, options.Value.SubprocessTimeoutSeconds));
        var (exitCode, stdout, stderr) = await SubprocessRunner.RunAsync(
            options.Value.TrivyBinaryPath,
            ["fs", "--format", "json", "--scanners", "vuln", "--quiet", context.WorkspacePath],
            timeout, ct);

        if (exitCode != 0)
            throw new InvalidOperationException($"trivy vuln scan exited with {exitCode}: {stderr}");

        var report = JsonSerializer.Deserialize(stdout, AppJsonSerializerContext.Default.TrivyReport);
        var findings = new List<DetectedVulnerability>();
        if (report?.Results is null) return findings;

        foreach (var res in report.Results)
        {
            if (res.Vulnerabilities is null) continue;
            foreach (var v in res.Vulnerabilities)
            {
                var purl = v.PkgIdentifier?.Purl ?? $"pkg:{res.Type ?? "generic"}/{Uri.EscapeDataString(v.PkgName)}@{Uri.EscapeDataString(v.InstalledVersion)}";
                var sev = SeverityLevels.Normalize(v.Severity);
                findings.Add(new DetectedVulnerability(
                    v.VulnerabilityId,
                    v.VulnerabilityId,
                    v.Title ?? v.VulnerabilityId,
                    v.Description ?? string.Empty,
                    purl,
                    v.PkgName,
                    v.InstalledVersion,
                    SyftSbomGenerator.InferEcosystemFromPurl(purl),
                    v.FixedVersion ?? string.Empty,
                    sev,
                    SeverityToDefaultCvss(sev)));
            }
        }
        return findings;
    }

    internal static double SeverityToDefaultCvss(string sev) => sev switch
    {
        SeverityLevels.Critical => 9.5,
        SeverityLevels.High => 7.8,
        SeverityLevels.Medium => 5.5,
        SeverityLevels.Low => 3.1,
        _ => 1.0
    };
}

/// <summary>
/// Invokes OSV-Scanner CLI in an isolated subprocess for multi-ecosystem vulnerability detection.
/// </summary>
public sealed class OsvScannerVulnerabilityScanner(IOptions<ScannerOptions> options) : IVulnerabilityScanner
{
    public string Name => "osv-scanner";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) =>
        SubprocessRunner.CheckBinaryExistsAsync(options.Value.OsvScannerBinaryPath, "--version", ct);

    public async Task<IReadOnlyList<DetectedVulnerability>> ScanAsync(VulnScanContext context, CancellationToken ct = default)
    {
        var timeout = TimeSpan.FromSeconds(Math.Max(30, options.Value.SubprocessTimeoutSeconds));
        var (exitCode, stdout, _) = await SubprocessRunner.RunAsync(
            options.Value.OsvScannerBinaryPath,
            ["scan", "--format", "json", "--recursive", context.WorkspacePath],
            timeout, ct);

        // osv-scanner exits 1 when vulnerabilities are found, 0 when clean
        if (exitCode is not (0 or 1) || string.IsNullOrWhiteSpace(stdout))
            return [];

        var report = JsonSerializer.Deserialize(stdout, AppJsonSerializerContext.Default.OsvScannerReport);
        var list = new List<DetectedVulnerability>();
        if (report?.Results is null) return list;

        foreach (var r in report.Results)
        {
            if (r.Packages is null) continue;
            foreach (var p in r.Packages)
            {
                if (p.Package is null || p.Vulnerabilities is null) continue;
                var purl = p.Package.Purl ?? $"pkg:{p.Package.Ecosystem.ToLowerInvariant()}/{Uri.EscapeDataString(p.Package.Name)}@{Uri.EscapeDataString(p.Package.Version)}";
                foreach (var v in p.Vulnerabilities)
                {
                    var cve = v.Aliases?.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) ?? v.Id;
                    var fixedVer = v.Affected?.SelectMany(a => a.Ranges ?? []).SelectMany(rg => rg.Events ?? []).FirstOrDefault(e => !string.IsNullOrWhiteSpace(e.Fixed))?.Fixed ?? "";
                    list.Add(new DetectedVulnerability(
                        cve, v.Id, v.Summary ?? cve, v.Details ?? "",
                        purl, p.Package.Name, p.Package.Version, p.Package.Ecosystem.ToLowerInvariant(),
                        fixedVer, SeverityLevels.High, 7.5));
                }
            }
        }
        return list;
    }
}

/// <summary>
/// Built-in vulnerability matcher that evaluates SBOM components against locally cached PostgreSQL threat-intel entries.
/// Works offline and powers automatic re-evaluation on threat-intel feed updates without re-cloning repositories.
/// </summary>
public sealed class LocalThreatIntelVulnerabilityScanner(ISbomStore store) : IVulnerabilityScanner
{
    public string Name => "local-threat-intel";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);

    public async Task<IReadOnlyList<DetectedVulnerability>> ScanAsync(VulnScanContext context, CancellationToken ct = default)
    {
        var entries = await store.ListAllThreatIntelEntriesAsync(ct);
        var findings = new List<DetectedVulnerability>();

        foreach (var comp in context.Components)
        {
            var purlWithoutVersion = StripPurlVersion(comp.Purl);
            foreach (var entry in entries)
            {
                if (entry.AffectedPurls.Count == 0) continue;
                var matched = entry.AffectedPurls.Any(ap =>
                    ap.Equals(comp.Purl, StringComparison.OrdinalIgnoreCase) ||
                    ap.Equals(purlWithoutVersion, StringComparison.OrdinalIgnoreCase) ||
                    (ap.StartsWith(purlWithoutVersion + "@", StringComparison.OrdinalIgnoreCase) &&
                     ap.Equals(comp.Purl, StringComparison.OrdinalIgnoreCase)));

                if (!matched) continue;

                var fixedVer = entry.FixedVersions.FirstOrDefault() ?? "";
                if (!string.IsNullOrEmpty(fixedVer) && SbomDiffEngine.CompareVersions(comp.Version, fixedVer) >= 0)
                    continue;

                findings.Add(new DetectedVulnerability(
                    entry.CveId,
                    entry.CveId,
                    string.IsNullOrWhiteSpace(entry.Title) ? $"{entry.CveId} in {comp.Name}" : entry.Title,
                    entry.Description,
                    comp.Purl,
                    comp.Name,
                    comp.Version,
                    comp.Ecosystem,
                    fixedVer,
                    SeverityLevels.Normalize(entry.Severity),
                    entry.CvssV4Score ?? entry.CvssV3Score ?? TrivyVulnerabilityScanner.SeverityToDefaultCvss(SeverityLevels.Normalize(entry.Severity))));
            }
        }

        return findings;
    }

    private static string StripPurlVersion(string purl)
    {
        var at = purl.LastIndexOf('@');
        return at > 0 ? purl[..at] : purl;
    }
}

/// <summary>
/// Selects and runs the configured SBOM generator & vulnerability scanners with graceful fallback.
/// </summary>
public sealed class ScannerOrchestrator(
    IEnumerable<ISbomGenerator> sbomGenerators,
    IEnumerable<IVulnerabilityScanner> vulnScanners,
    IOptions<ScannerOptions> options,
    ILogger<ScannerOrchestrator> logger)
{
    public async Task<GeneratedSbomResult> GenerateSbomAsync(SbomScanContext ctx, CancellationToken ct = default)
    {
        var pref = options.Value.PreferredSbomTool.ToLowerInvariant();
        var ordered = sbomGenerators.OrderBy(g => pref switch
        {
            "syft" when g.Name == "syft" => 0,
            "trivy" when g.Name == "trivy-sbom" => 0,
            "builtin" when g.Name == "builtin-manifest-sbom" => 0,
            _ => g.Name switch { "syft" => 1, "trivy-sbom" => 2, _ => 3 }
        }).ToList();

        foreach (var gen in ordered)
        {
            if (!await gen.IsAvailableAsync(ct)) continue;
            try
            {
                var res = await gen.GenerateAsync(ctx, ct);
                // Merge with built-in manifest parser so bare manifests (.csproj, package.json, Cargo.toml,
                // composer.json, Gemfile, Dockerfile, CI pipelines) complement lockfile-only CLI tools like syft.
                if (gen.Name != "builtin-manifest-sbom")
                {
                    var builtIn = sbomGenerators.FirstOrDefault(g => g.Name == "builtin-manifest-sbom");
                    if (builtIn is not null)
                    {
                        var extra = await builtIn.GenerateAsync(ctx, ct);
                        if (extra.Components.Count > 0)
                        {
                            var merged = MergeComponents(res.Components, extra.Components);
                            var cdx = SbomDocumentBuilder.BuildCycloneDxJson(ctx, $"{res.ScannerName}+builtin", merged);
                            var spdx = SbomDocumentBuilder.BuildSpdxJson(ctx, $"{res.ScannerName}+builtin", merged);
                            return new GeneratedSbomResult($"{res.ScannerName}+builtin", merged, cdx, spdx);
                        }
                    }
                }
                return res;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "SBOM generator {Name} failed; trying next generator.", gen.Name);
            }
        }

        throw new InvalidOperationException("No SBOM generator succeeded.");
    }

    private static List<ParsedComponent> MergeComponents(
        IReadOnlyList<ParsedComponent> primary,
        IReadOnlyList<ParsedComponent> supplemental)
    {
        static string Key(ParsedComponent c) => $"{c.Ecosystem.ToLowerInvariant()}::{c.Name.ToLowerInvariant()}::{c.Version.TrimStart('v', 'V').ToLowerInvariant()}";
        var map = new Dictionary<string, ParsedComponent>(StringComparer.OrdinalIgnoreCase);

        foreach (var c in primary)
        {
            if (c.Ecosystem.Equals("generic", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(c.Version))
                continue;
            map[Key(c)] = c;
        }
        foreach (var c in supplemental)
        {
            var k = Key(c);
            if (map.TryGetValue(k, out var existing))
            {
                map[k] = existing with
                {
                    IsDirect = existing.IsDirect || c.IsDirect,
                    License = string.IsNullOrWhiteSpace(existing.License) ? c.License : existing.License,
                    ManifestPath = string.IsNullOrWhiteSpace(existing.ManifestPath) ? c.ManifestPath : existing.ManifestPath
                };
            }
            else
            {
                map[k] = c;
            }
        }
        return map.Values.OrderBy(c => c.Ecosystem).ThenBy(c => c.Name).ToList();
    }

    public async Task<IReadOnlyList<DetectedVulnerability>> ScanVulnerabilitiesAsync(VulnScanContext ctx, CancellationToken ct = default)
    {
        var pref = options.Value.PreferredVulnTool.ToLowerInvariant();
        var merged = new Dictionary<string, DetectedVulnerability>(StringComparer.OrdinalIgnoreCase);

        foreach (var scanner in vulnScanners)
        {
            if (pref != "auto" && !scanner.Name.Equals(pref, StringComparison.OrdinalIgnoreCase) && scanner.Name != "local-threat-intel")
                continue;

            if (!await scanner.IsAvailableAsync(ct)) continue;
            try
            {
                var detected = await scanner.ScanAsync(ctx, ct);
                foreach (var d in detected)
                {
                    var key = $"{d.CveId}::{d.PackagePurl}";
                    merged.TryAdd(key, d);
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Vulnerability scanner {Name} failed; continuing with remaining scanners.", scanner.Name);
            }
        }

        return merged.Values.ToList();
    }
}
