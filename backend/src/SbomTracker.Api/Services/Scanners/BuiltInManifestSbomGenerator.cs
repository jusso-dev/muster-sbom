using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;

namespace SbomTracker.Api.Services.Scanners;

/// <summary>
/// Pure Native-AOT built-in multi-ecosystem manifest & lockfile SBOM generator covering:
/// .NET, Python, Node.js/TS, Go, Rust, PHP, Ruby, Java/Maven/Gradle, Swift/CocoaPods, Dart/Pub,
/// GitHub Actions / Azure Pipelines, and Dockerfiles.
/// </summary>
public sealed class BuiltInManifestSbomGenerator(IOptions<ScannerOptions> options) : ISbomGenerator
{
    static BuiltInManifestSbomGenerator()
    {
        // Repository files are untrusted: bound every Regex in this process unless the host already set one.
        // A per-file RegexMatchTimeoutException is caught by the per-file handler below and skips that file.
        if (AppContext.GetData("REGEX_DEFAULT_MATCH_TIMEOUT") is null)
            AppDomain.CurrentDomain.SetData("REGEX_DEFAULT_MATCH_TIMEOUT", TimeSpan.FromSeconds(2));
    }

    public string Name => "builtin-manifest-sbom";

    public Task<bool> IsAvailableAsync(CancellationToken ct = default) => Task.FromResult(true);

    public async Task<GeneratedSbomResult> GenerateAsync(SbomScanContext context, CancellationToken ct = default)
    {
        var root = Path.GetFullPath(context.WorkspacePath);
        var maxFileBytes = options.Value.MaxManifestFileBytes;
        var results = new Dictionary<string, ParsedComponent>(StringComparer.OrdinalIgnoreCase);

        void Add(string purl, string name, string version, string ecosystem, bool isDirect, string license, string relPath)
        {
            if (string.IsNullOrWhiteSpace(name)) return;
            var cleanVer = string.IsNullOrWhiteSpace(version) ? "0.0.0" : version.Trim().TrimStart('^', '~', '=', '>', '<', ' ');
            var key = $"{ecosystem}:{name.ToLowerInvariant()}:{cleanVer}";
            if (results.TryGetValue(key, out var existing))
            {
                // Preserve direct flag if discovered as direct in a manifest
                if (isDirect && !existing.IsDirect)
                    results[key] = existing with { IsDirect = true };
                return;
            }
            results[key] = new ParsedComponent(purl, name.Trim(), cleanVer, ecosystem, isDirect, license, relPath);
        }

        foreach (var file in EnumerateSafeFiles(root, maxFileBytes))
        {
            ct.ThrowIfCancellationRequested();
            var relPath = Path.GetRelativePath(root, file).Replace('\\', '/');
            var fileName = Path.GetFileName(file);
            var ext = Path.GetExtension(file);

            try
            {
                // .NET / C# / F#
                if (ext.Equals(".csproj", StringComparison.OrdinalIgnoreCase) ||
                    ext.Equals(".fsproj", StringComparison.OrdinalIgnoreCase) ||
                    fileName.Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseDotNetXmlAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseNuGetPackagesLockAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("project.assets.json", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseNuGetAssetsAsync(file, relPath, Add, ct);
                }
                // Node.js / JS / TS
                else if (fileName.Equals("package.json", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePackageJsonAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("package-lock.json", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePackageLockJsonAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("yarn.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseYarnLockAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("pnpm-lock.yaml", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePnpmLockAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("bun.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseBunLockAsync(file, relPath, Add, ct);
                }
                // Python
                else if (fileName.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) && ext.Equals(".txt", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseRequirementsTxtAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("pyproject.toml", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePyProjectTomlAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("poetry.lock", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Equals("uv.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseTomlPackageBlocksAsync(file, relPath, "pypi", "pypi", Add, ct);
                }
                else if (fileName.Equals("Pipfile.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePipfileLockAsync(file, relPath, Add, ct);
                }
                // Go
                else if (fileName.Equals("go.mod", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseGoModAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("go.sum", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseGoSumAsync(file, relPath, Add, ct);
                }
                // Rust
                else if (fileName.Equals("Cargo.toml", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseCargoTomlAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseTomlPackageBlocksAsync(file, relPath, "cargo", "cargo", Add, ct);
                }
                // PHP
                else if (fileName.Equals("composer.json", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseComposerJsonAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("composer.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseComposerLockAsync(file, relPath, Add, ct);
                }
                // Ruby
                else if (fileName.Equals("Gemfile", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseGemfileAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("Gemfile.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseGemfileLockAsync(file, relPath, Add, ct);
                }
                // Java / Maven / Gradle
                else if (fileName.Equals("pom.xml", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePomXmlAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("build.gradle", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Equals("build.gradle.kts", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Equals("gradle.lockfile", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseGradleAsync(file, relPath, Add, ct);
                }
                // Swift / CocoaPods
                else if (fileName.Equals("Package.resolved", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseSwiftPackageResolvedAsync(file, relPath, Add, ct);
                }
                else if (fileName.Equals("Podfile.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePodfileLockAsync(file, relPath, Add, ct);
                }
                // Dart / Pub
                else if (fileName.Equals("pubspec.lock", StringComparison.OrdinalIgnoreCase))
                {
                    await ParsePubspecLockAsync(file, relPath, Add, ct);
                }
                // Pipelines (GitHub Actions / Azure Pipelines)
                else if (fileName.Equals("azure-pipelines.yml", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Equals("azure-pipelines.yaml", StringComparison.OrdinalIgnoreCase) ||
                         (relPath.StartsWith(".github/workflows/", StringComparison.OrdinalIgnoreCase) && (ext.Equals(".yml", StringComparison.OrdinalIgnoreCase) || ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase))))
                {
                    await ParseCiPipelineAsync(file, relPath, Add, ct);
                }
                // Dockerfiles
                else if (fileName.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) ||
                         fileName.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase) ||
                         fileName.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase))
                {
                    await ParseDockerfileAsync(file, relPath, Add, ct);
                }
            }
            catch
            {
                // Skip malformed single manifests rather than aborting entire repo scan
            }
        }

        var list = results.Values.OrderBy(c => c.Ecosystem).ThenBy(c => c.Name).ToList();
        var cdx = SbomDocumentBuilder.BuildCycloneDxJson(context, Name, list);
        var spdx = SbomDocumentBuilder.BuildSpdxJson(context, Name, list);
        return new GeneratedSbomResult(Name, list, cdx, spdx);
    }

    private delegate void AddComponent(string purl, string name, string version, string ecosystem, bool isDirect, string license, string relPath);

    private static IEnumerable<string> EnumerateSafeFiles(string root, long maxFileBytes)
    {
        var normalizedRoot = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        var ignoredDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".git", "node_modules", "bin", "obj", ".venv", "venv", "target", "vendor", "dist", "build" };

        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            foreach (var sub in Directory.EnumerateDirectories(dir))
            {
                var name = Path.GetFileName(sub);
                if (ignoredDirs.Contains(name)) continue;
                var di = new DirectoryInfo(sub);
                if (di.LinkTarget is not null) continue;
                stack.Push(sub);
            }
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                var full = Path.GetFullPath(file);
                if (!full.StartsWith(normalizedRoot, StringComparison.Ordinal)) continue;
                var fi = new FileInfo(full);
                if (fi.LinkTarget is not null || fi.Length > maxFileBytes) continue;
                yield return full;
            }
        }
    }

    private static string MakePurl(string type, string name, string version, string? ns = null)
    {
        var cleanVer = Uri.EscapeDataString(version.Trim());
        if (!string.IsNullOrWhiteSpace(ns))
            return $"pkg:{type}/{Uri.EscapeDataString(ns)}/{Uri.EscapeDataString(name)}@{cleanVer}";
        return $"pkg:{type}/{Uri.EscapeDataString(name)}@{cleanVer}";
    }

    private static async Task ParseDotNetXmlAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        var doc = XDocument.Parse(text);
        foreach (var el in doc.Descendants())
        {
            if (el.Name.LocalName is "PackageReference" or "PackageVersion")
            {
                var name = el.Attribute("Include")?.Value ?? el.Attribute("Update")?.Value;
                var version = el.Attribute("Version")?.Value ?? el.Element(el.Name.Namespace + "Version")?.Value;
                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(version))
                    add(MakePurl("nuget", name, version), name, version, "nuget", true, "", relPath);
            }
        }
    }

    private static async Task ParseNuGetPackagesLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        if (!doc.RootElement.TryGetProperty("dependencies", out var deps)) return;
        foreach (var tfm in deps.EnumerateObject())
        {
            foreach (var pkg in tfm.Value.EnumerateObject())
            {
                var ver = pkg.Value.TryGetProperty("resolved", out var r) ? r.GetString() : null;
                var type = pkg.Value.TryGetProperty("type", out var t) ? t.GetString() : "Transitive";
                if (!string.IsNullOrWhiteSpace(ver))
                    add(MakePurl("nuget", pkg.Name, ver), pkg.Name, ver, "nuget", string.Equals(type, "Direct", StringComparison.OrdinalIgnoreCase), "", relPath);
            }
        }
    }

    private static async Task ParseNuGetAssetsAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        if (!doc.RootElement.TryGetProperty("libraries", out var libs)) return;
        foreach (var lib in libs.EnumerateObject())
        {
            var parts = lib.Name.Split('/', 2);
            if (parts.Length == 2)
                add(MakePurl("nuget", parts[0], parts[1]), parts[0], parts[1], "nuget", false, "", relPath);
        }
    }

    private static async Task ParsePackageJsonAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        foreach (var section in new[] { "dependencies", "devDependencies", "peerDependencies" })
        {
            if (!doc.RootElement.TryGetProperty(section, out var deps) || deps.ValueKind != JsonValueKind.Object) continue;
            foreach (var prop in deps.EnumerateObject())
            {
                var ver = prop.Value.GetString()?.TrimStart('^', '~', '=', '>', '<', ' ') ?? "";
                if (!string.IsNullOrWhiteSpace(ver))
                    add(MakeNpmPurl(prop.Name, ver), prop.Name, ver, "npm", true, "", relPath);
            }
        }
    }

    private static async Task ParsePackageLockJsonAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        if (doc.RootElement.TryGetProperty("packages", out var pkgs) && pkgs.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in pkgs.EnumerateObject())
            {
                if (string.IsNullOrEmpty(prop.Name)) continue;
                var idx = prop.Name.LastIndexOf("node_modules/", StringComparison.Ordinal);
                var name = idx >= 0 ? prop.Name[(idx + "node_modules/".Length)..] : prop.Name;
                var ver = prop.Value.TryGetProperty("version", out var v) ? v.GetString() : null;
                var lic = prop.Value.TryGetProperty("license", out var l) && l.ValueKind == JsonValueKind.String ? l.GetString() ?? "" : "";
                var isDirect = prop.Name.IndexOf("node_modules/", StringComparison.Ordinal) == idx;
                if (!string.IsNullOrWhiteSpace(ver))
                    add(MakeNpmPurl(name, ver), name, ver, "npm", isDirect, lic, relPath);
            }
        }
    }

    private static async Task ParseYarnLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var lines = await File.ReadAllLinesAsync(file, ct);
        string? currentName = null;
        foreach (var raw in lines)
        {
            if (!raw.StartsWith(' ') && raw.EndsWith(':') && !raw.StartsWith('#'))
            {
                var header = raw.TrimEnd(':').Trim('"').Split(',')[0].Trim().Trim('"');
                var atIdx = header.LastIndexOf('@');
                currentName = atIdx > 0 ? header[..atIdx] : null;
            }
            else if (currentName is not null && raw.TrimStart().StartsWith("version ", StringComparison.Ordinal))
            {
                var ver = raw.TrimStart()["version ".Length..].Trim().Trim('"', ':');
                if (!string.IsNullOrWhiteSpace(ver))
                    add(MakeNpmPurl(currentName, ver), currentName, ver, "npm", false, "", relPath);
                currentName = null;
            }
        }
    }

    private static async Task ParsePnpmLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var content = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(content, @"^\s{2}['""]?/?(@?[^@:\s'""]+)@([0-9][^('\s:""]+)", RegexOptions.Multiline))
        {
            add(MakeNpmPurl(m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "npm", false, "", relPath);
        }
    }

    private static async Task ParseBunLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var content = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(content, @"""(@?[a-zA-Z0-9._/-]+)@([0-9][^""\s]+)"""))
        {
            add(MakeNpmPurl(m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "npm", false, "", relPath);
        }
    }

    private static async Task ParseRequirementsTxtAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        foreach (var raw in await File.ReadAllLinesAsync(file, ct))
        {
            var line = raw.Split('#')[0].Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('-')) continue;
            var m = Regex.Match(line, @"^([A-Za-z0-9._-]+)(?:\[[^\]\n]{1,200}\])?[ \t]*(?:==|>=|~=)[ \t]*([A-Za-z0-9._-]+)");
            if (m.Success)
                add(MakePurl("pypi", m.Groups[1].Value.ToLowerInvariant(), m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "pypi", true, "", relPath);
        }
    }

    private static async Task ParsePyProjectTomlAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"""([A-Za-z0-9._-]+)(?:\[[^\]\n""]{1,200}\])?[ \t]*(?:==|>=|~=)[ \t]*([0-9][A-Za-z0-9._-]*)"""))
        {
            add(MakePurl("pypi", m.Groups[1].Value.ToLowerInvariant(), m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "pypi", true, "", relPath);
        }
    }

    private static async Task ParseTomlPackageBlocksAsync(string file, string relPath, string purlType, string ecosystem, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match block in Regex.Matches(text, @"\[\[package\]\]([\s\S]*?)(?=\[\[package\]\]|\z)"))
        {
            var body = block.Groups[1].Value;
            var name = Regex.Match(body, @"^name\s*=\s*""([^""]+)""", RegexOptions.Multiline).Groups[1].Value;
            var ver = Regex.Match(body, @"^version\s*=\s*""([^""]+)""", RegexOptions.Multiline).Groups[1].Value;
            if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(ver))
                add(MakePurl(purlType, name, ver), name, ver, ecosystem, false, "", relPath);
        }
    }

    private static async Task ParsePipfileLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        foreach (var section in new[] { "default", "develop" })
        {
            if (!doc.RootElement.TryGetProperty(section, out var deps) || deps.ValueKind != JsonValueKind.Object) continue;
            foreach (var prop in deps.EnumerateObject())
            {
                var ver = prop.Value.TryGetProperty("version", out var v) ? v.GetString()?.TrimStart('=') : null;
                if (!string.IsNullOrWhiteSpace(ver))
                    add(MakePurl("pypi", prop.Name.ToLowerInvariant(), ver), prop.Name, ver, "pypi", true, "", relPath);
            }
        }
    }

    private static async Task ParseGoModAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        foreach (var raw in await File.ReadAllLinesAsync(file, ct))
        {
            var line = raw.Trim();
            if (line.StartsWith("require ", StringComparison.Ordinal)) line = line["require ".Length..].Trim();
            var m = Regex.Match(line, @"^([a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]+)(?:\s*//\s*(indirect))?");
            if (m.Success)
            {
                var isDirect = !m.Groups[3].Success;
                add(MakePurl("golang", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "golang", isDirect, "", relPath);
            }
        }
    }

    private static async Task ParseGoSumAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        foreach (var raw in await File.ReadAllLinesAsync(file, ct))
        {
            var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && !parts[1].EndsWith("/go.mod", StringComparison.Ordinal))
                add(MakePurl("golang", parts[0], parts[1]), parts[0], parts[1], "golang", false, "", relPath);
        }
    }

    private static async Task ParseCargoTomlAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var lines = await File.ReadAllLinesAsync(file, ct);
        var inDeps = false;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.StartsWith('['))
            {
                inDeps = line.Contains("dependencies", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            if (!inDeps || line.StartsWith('#')) continue;
            var m1 = Regex.Match(line, @"^([A-Za-z0-9_-]+)\s*=\s*""([^""]+)""");
            if (m1.Success)
            {
                add(MakePurl("cargo", m1.Groups[1].Value, m1.Groups[2].Value), m1.Groups[1].Value, m1.Groups[2].Value, "cargo", true, "", relPath);
                continue;
            }
            var m2 = Regex.Match(line, @"^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*""([^""]+)""");
            if (m2.Success)
                add(MakePurl("cargo", m2.Groups[1].Value, m2.Groups[2].Value), m2.Groups[1].Value, m2.Groups[2].Value, "cargo", true, "", relPath);
        }
    }

    private static async Task ParseComposerJsonAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        foreach (var sec in new[] { "require", "require-dev" })
        {
            if (!doc.RootElement.TryGetProperty(sec, out var deps) || deps.ValueKind != JsonValueKind.Object) continue;
            foreach (var p in deps.EnumerateObject())
            {
                if (!p.Name.Contains('/')) continue; // skip php / ext-*
                var ver = p.Value.GetString()?.TrimStart('^', '~', 'v') ?? "";
                var parts = p.Name.Split('/', 2);
                add(MakePurl("composer", parts[1], ver, parts[0]), p.Name, ver, "composer", true, "", relPath);
            }
        }
    }

    private static async Task ParseComposerLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        foreach (var sec in new[] { "packages", "packages-dev" })
        {
            if (!doc.RootElement.TryGetProperty(sec, out var arr) || arr.ValueKind != JsonValueKind.Array) continue;
            foreach (var pkg in arr.EnumerateArray())
            {
                var name = pkg.TryGetProperty("name", out var n) ? n.GetString() : null;
                var ver = pkg.TryGetProperty("version", out var v) ? v.GetString()?.TrimStart('v') : null;
                var lic = pkg.TryGetProperty("license", out var l) && l.ValueKind == JsonValueKind.Array && l.GetArrayLength() > 0 ? l[0].GetString() ?? "" : "";
                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(ver))
                {
                    var parts = name.Split('/', 2);
                    var purl = parts.Length == 2 ? MakePurl("composer", parts[1], ver, parts[0]) : MakePurl("composer", name, ver);
                    add(purl, name, ver, "composer", false, lic, relPath);
                }
            }
        }
    }

    private static async Task ParseGemfileAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"gem\s+['""]([^'""]+)['""](?:\s*,\s*['""](?:~>|>=|=)?\s*([^'""]+)['""])?"))
        {
            var ver = m.Groups[2].Success ? m.Groups[2].Value : "0.0.0";
            add(MakePurl("gem", m.Groups[1].Value, ver), m.Groups[1].Value, ver, "rubygems", true, "", relPath);
        }
    }

    private static async Task ParseGemfileLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"^ {4}([A-Za-z0-9._-]+)[ \t]+\(([0-9][^)\n]{0,200})\)", RegexOptions.Multiline))
        {
            add(MakePurl("gem", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "rubygems", false, "", relPath);
        }
    }

    private static async Task ParsePomXmlAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var doc = XDocument.Parse(await File.ReadAllTextAsync(file, ct));
        foreach (var dep in doc.Descendants().Where(e => e.Name.LocalName == "dependency"))
        {
            var ns = dep.Name.Namespace;
            var group = dep.Element(ns + "groupId")?.Value;
            var artifact = dep.Element(ns + "artifactId")?.Value;
            var ver = dep.Element(ns + "version")?.Value ?? "0.0.0";
            if (!string.IsNullOrWhiteSpace(group) && !string.IsNullOrWhiteSpace(artifact) && !ver.StartsWith("${", StringComparison.Ordinal))
                add(MakePurl("maven", artifact, ver, group), $"{group}:{artifact}", ver, "maven", true, "", relPath);
        }
    }

    private static async Task ParseGradleAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"(?<![a-zA-Z0-9._-])([a-zA-Z0-9._-]{1,200}):([a-zA-Z0-9._-]{1,200}):([0-9][a-zA-Z0-9._-]{0,100})"))
        {
            add(MakePurl("maven", m.Groups[2].Value, m.Groups[3].Value, m.Groups[1].Value), $"{m.Groups[1].Value}:{m.Groups[2].Value}", m.Groups[3].Value, "maven", true, "", relPath);
        }
    }

    private static async Task ParseSwiftPackageResolvedAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await File.ReadAllTextAsync(file, ct));
        if (doc.RootElement.TryGetProperty("pins", out var pins) && pins.ValueKind == JsonValueKind.Array)
        {
            foreach (var pin in pins.EnumerateArray())
            {
                var name = pin.TryGetProperty("identity", out var id) ? id.GetString() : null;
                var ver = pin.TryGetProperty("state", out var st) && st.TryGetProperty("version", out var v) ? v.GetString() : null;
                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(ver))
                    add(MakePurl("swift", name, ver), name, ver, "swift", true, "", relPath);
            }
        }
    }

    private static async Task ParsePodfileLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"^ {2}-[ \t]+([A-Za-z0-9._/-]+)[ \t]+\(([0-9][^)\n]{0,200})\)", RegexOptions.Multiline))
        {
            add(MakePurl("cocoapods", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "cocoapods", false, "", relPath);
        }
    }

    private static async Task ParsePubspecLockAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"^\s{2}([a-z0-9_]+):\s*\n(?:[^\n]*\n){1,5}?\s{4}version:\s*""([^""]+)""", RegexOptions.Multiline))
        {
            add(MakePurl("pub", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "pub", false, "", relPath);
        }
    }

    private static async Task ParseCiPipelineAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        var text = await File.ReadAllTextAsync(file, ct);
        foreach (Match m in Regex.Matches(text, @"uses:\s*([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([^\s#]+)"))
        {
            add(MakePurl("github", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "github-actions", true, "", relPath);
        }
        foreach (Match m in Regex.Matches(text, @"task:\s*([A-Za-z0-9._-]+)@([0-9]+)"))
        {
            add(MakePurl("generic", m.Groups[1].Value, m.Groups[2].Value, "azure-pipelines"), m.Groups[1].Value, m.Groups[2].Value, "azure-pipelines", true, "", relPath);
        }
    }

    private static async Task ParseDockerfileAsync(string file, string relPath, AddComponent add, CancellationToken ct)
    {
        foreach (var raw in await File.ReadAllLinesAsync(file, ct))
        {
            var m = Regex.Match(raw.Trim(), @"^FROM\s+(?:--platform=\S+\s+)?([a-zA-Z0-9._/-]+):([a-zA-Z0-9._-]+)", RegexOptions.IgnoreCase);
            if (m.Success && !m.Groups[1].Value.Equals("scratch", StringComparison.OrdinalIgnoreCase))
            {
                add(MakePurl("oci", m.Groups[1].Value, m.Groups[2].Value), m.Groups[1].Value, m.Groups[2].Value, "docker", true, "", relPath);
            }
        }
    }

    private static string MakeNpmPurl(string name, string version)
    {
        if (name.StartsWith('@') && name.Contains('/'))
        {
            var parts = name.Split('/', 2);
            return MakePurl("npm", parts[1], version, parts[0]);
        }
        return MakePurl("npm", name, version);
    }
}
