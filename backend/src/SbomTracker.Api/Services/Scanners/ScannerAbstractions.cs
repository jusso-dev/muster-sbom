using System.Text.Json;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.Scanners;

public sealed record SbomScanContext(
    string WorkspacePath,
    string RepositoryName,
    string ProjectName,
    string Branch,
    string CommitSha);

public sealed record ParsedComponent(
    string Purl,
    string Name,
    string Version,
    string Ecosystem,
    bool IsDirect,
    string License,
    string ManifestPath,
    string Sha256 = "");

public sealed record GeneratedSbomResult(
    string ScannerName,
    IReadOnlyList<ParsedComponent> Components,
    string CycloneDxJson,
    string SpdxJson);

public sealed record DetectedVulnerability(
    string CveId,
    string AdvisoryId,
    string Title,
    string Description,
    string PackagePurl,
    string PackageName,
    string PackageVersion,
    string Ecosystem,
    string FixedVersion,
    string Severity,
    double CvssScore);

public sealed record VulnScanContext(
    string WorkspacePath,
    IReadOnlyList<ParsedComponent> Components,
    string CycloneDxJson);

public interface ISbomGenerator
{
    string Name { get; }
    Task<bool> IsAvailableAsync(CancellationToken ct = default);
    Task<GeneratedSbomResult> GenerateAsync(SbomScanContext context, CancellationToken ct = default);
}

public interface IVulnerabilityScanner
{
    string Name { get; }
    Task<bool> IsAvailableAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DetectedVulnerability>> ScanAsync(VulnScanContext context, CancellationToken ct = default);
}

/// <summary>
/// Isolated temporary directory lifecycle with strict path-traversal & symlink-escape checks.
/// </summary>
public sealed class IsolatedScanWorkspace : IDisposable
{
    public string RootPath { get; }

    public IsolatedScanWorkspace(string? scratchRoot = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(scratchRoot)
            ? Path.Combine(Path.GetTempPath(), "sbom-tracker-scans")
            : scratchRoot;
        RootPath = Path.GetFullPath(Path.Combine(baseDir, Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(RootPath);
    }

    public string ResolveSafePath(string relativeOrFullPath)
    {
        var full = Path.GetFullPath(Path.IsPathRooted(relativeOrFullPath)
            ? relativeOrFullPath
            : Path.Combine(RootPath, relativeOrFullPath));
        var normalizedRoot = RootPath.EndsWith(Path.DirectorySeparatorChar)
            ? RootPath
            : RootPath + Path.DirectorySeparatorChar;
        if (!full.Equals(RootPath, StringComparison.Ordinal) &&
            !full.StartsWith(normalizedRoot, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Path traversal blocked: '{relativeOrFullPath}' escapes scan root.");
        }
        return full;
    }

    /// <summary>
    /// Deletes every symbolic link (file or directory) under the workspace. Run after cloning untrusted
    /// content and before any external scanner, so syft/trivy/osv-scanner can never follow a link to
    /// host files or another job's workspace. Manifests and lockfiles never need links. Returns the count.
    /// </summary>
    public int RemoveAllSymlinks()
    {
        var removed = 0;
        var pending = new Stack<string>();
        pending.Push(RootPath);
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos())
            {
                if (entry.LinkTarget is not null)
                {
                    // Delete the link itself, never its target (no recursion through it).
                    if (entry is DirectoryInfo d) d.Delete(recursive: false); else entry.Delete();
                    removed++;
                }
                else if (entry is DirectoryInfo sub)
                {
                    pending.Push(sub.FullName);
                }
            }
        }
        return removed;
    }

    public bool IsSafeFile(string filePath, long maxFileBytes)
    {
        try
        {
            var full = ResolveSafePath(filePath);
            var info = new FileInfo(full);
            if (!info.Exists) return false;
            if (info.LinkTarget is not null)
            {
                var target = info.ResolveLinkTarget(returnFinalTarget: true);
                if (target is null) return false;
                ResolveSafePath(target.FullName); // Throws if symlink escapes root
            }
            return info.Length <= maxFileBytes;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(RootPath))
            {
                // Ensure read-only .git objects can be deleted cleanly
                foreach (var f in Directory.EnumerateFiles(RootPath, "*", SearchOption.AllDirectories))
                {
                    try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
                }
                Directory.Delete(RootPath, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }
}

/// <summary>
/// Builds standardised CycloneDX 1.6 JSON and SPDX 2.3 JSON documents from normalized components using AOT source-gen JSON.
/// </summary>
public static class SbomDocumentBuilder
{
    public static string BuildCycloneDxJson(SbomScanContext ctx, string scannerName, IReadOnlyList<ParsedComponent> components)
    {
        var rootRef = $"pkg:generic/{Uri.EscapeDataString(ctx.ProjectName)}/{Uri.EscapeDataString(ctx.RepositoryName)}@{Uri.EscapeDataString(ctx.CommitSha)}";
        var bom = new CycloneDxBom
        {
            SerialNumber = $"urn:uuid:{Guid.NewGuid()}",
            Metadata = new CycloneDxMetadata
            {
                Timestamp = DateTimeOffset.UtcNow.ToString("O"),
                Component = new CycloneDxComponent
                {
                    BomRef = rootRef,
                    Type = "application",
                    Name = $"{ctx.ProjectName}/{ctx.RepositoryName}",
                    Version = ctx.CommitSha
                },
                Tools = new CycloneDxTools
                {
                    Components =
                    [
                        new CycloneDxToolComponent { Name = scannerName, Version = "1.0.0" }
                    ]
                }
            }
        };

        var directRefs = new List<string>();
        foreach (var c in components)
        {
            var bomRef = c.Purl;
            if (c.IsDirect) directRefs.Add(bomRef);

            bom.Components.Add(new CycloneDxComponent
            {
                BomRef = bomRef,
                Type = c.Ecosystem.Equals("docker", StringComparison.OrdinalIgnoreCase) ? "container" : "library",
                Name = c.Name,
                Version = c.Version,
                Purl = c.Purl,
                Scope = "required",
                Licenses = string.IsNullOrWhiteSpace(c.License)
                    ? null
                    : [new CycloneDxLicenseChoice { License = new CycloneDxLicense { Id = c.License } }],
                Properties =
                [
                    new CycloneDxProperty { Name = "sbom:ecosystem", Value = c.Ecosystem },
                    new CycloneDxProperty { Name = "sbom:direct", Value = c.IsDirect ? "true" : "false" },
                    new CycloneDxProperty { Name = "sbom:manifest", Value = c.ManifestPath }
                ]
            });
        }

        bom.Dependencies.Add(new CycloneDxDependency { Ref = rootRef, DependsOn = directRefs.Distinct().ToList() });
        return JsonSerializer.Serialize(bom, AppJsonSerializerContext.Default.CycloneDxBom);
    }

    public static string BuildSpdxJson(SbomScanContext ctx, string scannerName, IReadOnlyList<ParsedComponent> components)
    {
        var docId = Guid.NewGuid().ToString("N");
        var rootSpdxId = "SPDXRef-RootRepo";
        var doc = new SpdxDocument
        {
            Name = $"{ctx.ProjectName}/{ctx.RepositoryName}@{ctx.CommitSha}",
            DocumentNamespace = $"https://sbom-tracker.local/spdx/{Uri.EscapeDataString(ctx.RepositoryName)}-{docId}",
            CreationInfo = new SpdxCreationInfo
            {
                Created = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                Creators = [$"Tool: {scannerName}-1.0.0", "Organization: SBOM Tracker"]
            }
        };

        doc.Packages.Add(new SpdxPackage
        {
            SpdxId = rootSpdxId,
            Name = $"{ctx.ProjectName}/{ctx.RepositoryName}",
            VersionInfo = ctx.CommitSha
        });
        doc.Relationships.Add(new SpdxRelationship
        {
            SpdxElementId = "SPDXRef-DOCUMENT",
            RelationshipType = "DESCRIBES",
            RelatedSpdxElement = rootSpdxId
        });

        var index = 0;
        foreach (var c in components)
        {
            index++;
            var pkgSpdxId = $"SPDXRef-Pkg-{index}";
            var license = string.IsNullOrWhiteSpace(c.License) ? "NOASSERTION" : c.License;
            doc.Packages.Add(new SpdxPackage
            {
                SpdxId = pkgSpdxId,
                Name = c.Name,
                VersionInfo = c.Version,
                LicenseConcluded = license,
                LicenseDeclared = license,
                ExternalRefs = [new SpdxExternalRef { ReferenceLocator = c.Purl }]
            });
            doc.Relationships.Add(new SpdxRelationship
            {
                SpdxElementId = rootSpdxId,
                RelationshipType = c.IsDirect ? "DEPENDS_ON" : "CONTAINS",
                RelatedSpdxElement = pkgSpdxId
            });
        }

        return JsonSerializer.Serialize(doc, AppJsonSerializerContext.Default.SpdxDocument);
    }
}

/// <summary>
/// Computes Added, Removed, Upgraded, and Downgraded dependency diffs between two SBOM snapshots.
/// </summary>
public static class SbomDiffEngine
{
    public static IReadOnlyList<SbomDiffRecord> ComputeDiff(
        Guid newSnapshotId,
        Guid? previousSnapshotId,
        IReadOnlyList<SbomComponentRecord> previousComponents,
        IReadOnlyList<SbomComponentRecord> newComponents)
    {
        if (previousSnapshotId is null || previousComponents.Count == 0)
            return [];

        static string PackageKey(SbomComponentRecord c) => $"{c.Ecosystem.ToLowerInvariant()}::{c.Name.ToLowerInvariant()}";

        var prevByKey = previousComponents
            .GroupBy(PackageKey)
            .ToDictionary(g => g.Key, g => g.First());

        var nextByKey = newComponents
            .GroupBy(PackageKey)
            .ToDictionary(g => g.Key, g => g.First());

        var diffs = new List<SbomDiffRecord>();

        foreach (var (key, next) in nextByKey)
        {
            if (!prevByKey.TryGetValue(key, out var prev))
            {
                diffs.Add(new SbomDiffRecord(Guid.NewGuid(), newSnapshotId, previousSnapshotId, "Added", next.Purl, next.Name, next.Ecosystem, null, next.Version));
            }
            else if (!string.Equals(prev.Version, next.Version, StringComparison.OrdinalIgnoreCase))
            {
                var cmp = CompareVersions(prev.Version, next.Version);
                var changeType = cmp <= 0 ? "Upgraded" : "Downgraded";
                diffs.Add(new SbomDiffRecord(Guid.NewGuid(), newSnapshotId, previousSnapshotId, changeType, next.Purl, next.Name, next.Ecosystem, prev.Version, next.Version));
            }
        }

        foreach (var (key, prev) in prevByKey)
        {
            if (!nextByKey.ContainsKey(key))
            {
                diffs.Add(new SbomDiffRecord(Guid.NewGuid(), newSnapshotId, previousSnapshotId, "Removed", prev.Purl, prev.Name, prev.Ecosystem, prev.Version, null));
            }
        }

        return diffs;
    }

    public static int CompareVersions(string a, string b)
    {
        var pa = a.TrimStart('v', 'V').Split(['.', '-', '+'], StringSplitOptions.RemoveEmptyEntries);
        var pb = b.TrimStart('v', 'V').Split(['.', '-', '+'], StringSplitOptions.RemoveEmptyEntries);
        var len = Math.Max(pa.Length, pb.Length);
        for (var i = 0; i < len; i++)
        {
            var sa = i < pa.Length ? pa[i] : "0";
            var sb = i < pb.Length ? pb[i] : "0";
            if (int.TryParse(sa, out var ia) && int.TryParse(sb, out var ib))
            {
                if (ia != ib) return ia.CompareTo(ib);
            }
            else
            {
                var cmp = string.Compare(sa, sb, StringComparison.OrdinalIgnoreCase);
                if (cmp != 0) return cmp;
            }
        }
        return 0;
    }
}
