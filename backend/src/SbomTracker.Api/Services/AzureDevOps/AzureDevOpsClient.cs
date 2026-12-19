using SbomTracker.Api.Services.Scanners;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Services.AzureDevOps;

public sealed record DiscoveredAzDoRepo(
    string ExternalRepoId,
    string ProjectName,
    string Name,
    string DefaultBranch,
    string RemoteUrl,
    string? HeadCommitSha,
    IReadOnlyList<string> Tags);

public sealed class AzureDevOpsClient(
    IHttpClientFactory httpClientFactory,
    ISecretProtector secretProtector,
    IOptions<ScannerOptions> scannerOptions,
    ILogger<AzureDevOpsClient> logger,
    GitHub.GitHubSourceClient? gitHub = null)
{
    private GitHub.GitHubSourceClient GitHubClient =>
        gitHub ?? throw new InvalidOperationException("GitHub source provider is not registered.");

    private static bool IsGitHub(AzureDevOpsOrgRecord org) =>
        string.Equals(org.Provider, SourceProviders.GitHub, StringComparison.OrdinalIgnoreCase);

    private const string AzureDevOpsResourceScope = "499b84ac-1321-427f-aa17-267ca6975798/.default";

    public async Task<AuthenticationHeaderValue> BuildAuthHeaderAsync(AzureDevOpsOrgRecord org, CancellationToken ct = default)
    {
        if (string.Equals(org.AuthType, "Pat", StringComparison.OrdinalIgnoreCase))
        {
            var pat = await secretProtector.UnprotectAsync(org.SecretEncrypted, ct);
            var basic = Convert.ToBase64String(Encoding.ASCII.GetBytes($":{pat}"));
            return new AuthenticationHeaderValue("Basic", basic);
        }

        if (string.Equals(org.AuthType, "ServicePrincipal", StringComparison.OrdinalIgnoreCase))
        {
            var secret = await secretProtector.UnprotectAsync(org.SecretEncrypted, ct);
            var token = await AcquireEntraTokenAsync(org.TenantId, org.ClientId, secret, null, ct);
            return new AuthenticationHeaderValue("Bearer", token);
        }

        if (string.Equals(org.AuthType, "WorkloadIdentity", StringComparison.OrdinalIgnoreCase))
        {
            var tokenFile = Environment.GetEnvironmentVariable("AZURE_FEDERATED_TOKEN_FILE");
            var tenantId = !string.IsNullOrWhiteSpace(org.TenantId) ? org.TenantId : Environment.GetEnvironmentVariable("AZURE_TENANT_ID") ?? "";
            var clientId = !string.IsNullOrWhiteSpace(org.ClientId) ? org.ClientId : Environment.GetEnvironmentVariable("AZURE_CLIENT_ID") ?? "";
            if (string.IsNullOrWhiteSpace(tokenFile) || !File.Exists(tokenFile))
                throw new InvalidOperationException("AZURE_FEDERATED_TOKEN_FILE is not set or missing for WorkloadIdentity authentication.");

            var assertion = (await File.ReadAllTextAsync(tokenFile, ct)).Trim();
            var token = await AcquireEntraTokenAsync(tenantId, clientId, null, assertion, ct);
            return new AuthenticationHeaderValue("Bearer", token);
        }

        throw new NotSupportedException($"Unsupported Azure DevOps auth type: {org.AuthType}");
    }

    public async Task<IReadOnlyList<DiscoveredAzDoRepo>> DiscoverRepositoriesAsync(AzureDevOpsOrgRecord org, CancellationToken ct = default)
    {
        if (IsGitHub(org)) return await GitHubClient.DiscoverRepositoriesAsync(org, ct);
        var baseUrl = org.OrganizationUrl.TrimEnd('/');
        var auth = await BuildAuthHeaderAsync(org, ct);
        var client = httpClientFactory.CreateClient("azdo");

        var projects = await GetJsonAsync(client, $"{baseUrl}/_apis/projects?api-version=7.1", auth, AppJsonSerializerContext.Default.AzDoProjectsResponse, ct);
        if (projects?.Value is null) return [];

        var discovered = new List<DiscoveredAzDoRepo>();
        foreach (var proj in projects.Value)
        {
            if (!MatchesFilters(proj.Name, org.IncludeProjectsFilter, org.ExcludeProjectsFilter))
                continue;

            var reposUrl = $"{baseUrl}/{Uri.EscapeDataString(proj.Name)}/_apis/git/repositories?api-version=7.1";
            var repos = await GetJsonAsync(client, reposUrl, auth, AppJsonSerializerContext.Default.AzDoReposResponse, ct);
            if (repos?.Value is null) continue;

            foreach (var r in repos.Value)
            {
                if (r.IsDisabled) continue;
                // Skip uninitialized empty Azure DevOps repos that have no default branch / zero commits
                if (string.IsNullOrWhiteSpace(r.DefaultBranch)) continue;
                if (!MatchesFilters(r.Name, org.IncludeReposFilter, org.ExcludeReposFilter))
                    continue;

                var branch = NormalizeBranchName(r.DefaultBranch);
                var headSha = await GetBranchHeadShaAsync(client, baseUrl, proj.Name, r.Id, branch, auth, ct);
                if (string.IsNullOrWhiteSpace(headSha)) continue;

                discovered.Add(new DiscoveredAzDoRepo(
                    r.Id,
                    proj.Name,
                    r.Name,
                    branch,
                    r.RemoteUrl,
                    headSha,
                    []));
            }
        }

        return discovered;
    }

    public async Task<string?> GetBranchHeadShaAsync(
        HttpClient client,
        string baseUrl,
        string projectName,
        string repoId,
        string branch,
        AuthenticationHeaderValue auth,
        CancellationToken ct = default)
    {
        try
        {
            var refsUrl = $"{baseUrl}/{Uri.EscapeDataString(projectName)}/_apis/git/repositories/{Uri.EscapeDataString(repoId)}/refs?filter=heads/{Uri.EscapeDataString(branch)}&api-version=7.1";
            var refs = await GetJsonAsync(client, refsUrl, auth, AppJsonSerializerContext.Default.AzDoRefsResponse, ct);
            return refs?.Value.FirstOrDefault()?.ObjectId;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Could not fetch HEAD SHA for {Project}/{Repo} branch {Branch}", projectName, repoId, branch);
            return null;
        }
    }

    /// <summary>
    /// Performs a shallow, single-branch clone into an isolated temporary directory without writing credentials to disk.
    /// </summary>
    public async Task<string> ShallowCloneAsync(
        AzureDevOpsOrgRecord org,
        RepositoryRecord repo,
        string targetDirectory,
        CancellationToken ct = default)
    {
        var auth = IsGitHub(org)
            ? await GitHubClient.BuildGitAuthHeaderAsync(org, ct)
            : await BuildAuthHeaderAsync(org, ct);
        if (IsGitHub(org) && !GitHub.GitHubSourceClient.IsHttpsOnHost(repo.RemoteUrl, org.OrganizationUrl))
            throw new InvalidOperationException("GitHub clone URL must be https on the connection's host.");
        var gitBin = scannerOptions.Value.GitBinaryPath;
        var timeout = TimeSpan.FromSeconds(Math.Max(30, scannerOptions.Value.SubprocessTimeoutSeconds));

        Directory.CreateDirectory(targetDirectory);

        var psi = new ProcessStartInfo
        {
            FileName = gitBin,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        // Pass the auth header through GIT_CONFIG_* env on this child only: never in argv (visible in
        // the process list) and never persisted to .git/config.
        psi.Environment["GIT_CONFIG_COUNT"] = "2";
        psi.Environment["GIT_CONFIG_KEY_0"] = "http.extraheader";
        psi.Environment["GIT_CONFIG_VALUE_0"] = $"AUTHORIZATION: {auth.Scheme} {auth.Parameter}";
        // Repository content is untrusted: no hooks, no submodule recursion, https only.
        psi.Environment["GIT_CONFIG_KEY_1"] = "core.hooksPath";
        psi.Environment["GIT_CONFIG_VALUE_1"] = "/dev/null";
        psi.Environment["GIT_ALLOW_PROTOCOL"] = "https";
        psi.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        psi.ArgumentList.Add("clone");
        psi.ArgumentList.Add("--depth");
        psi.ArgumentList.Add("1");
        psi.ArgumentList.Add("--single-branch");
        psi.ArgumentList.Add("--branch");
        psi.ArgumentList.Add(repo.DefaultBranch);
        psi.ArgumentList.Add("--no-tags");
        psi.ArgumentList.Add("--");
        psi.ArgumentList.Add(repo.RemoteUrl);
        psi.ArgumentList.Add(targetDirectory);
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";

        if (!Uri.TryCreate(repo.RemoteUrl, UriKind.Absolute, out var remote) || remote.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException("Repository remote URL must be an absolute https:// URL.");

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start git process.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        // Watchdog: cancel (and so kill) git as soon as the checkout grows past the repository cap,
        // instead of only checking after the clone has written everything.
        var maxBytes = scannerOptions.Value.MaxRepositoryBytes;
        var oversize = false;
        _ = Task.Run(async () =>
        {
            while (!proc.HasExited && !cts.IsCancellationRequested)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(2), cts.Token); } catch (OperationCanceledException) { return; }
                if (DirectorySizeBytes(targetDirectory) > maxBytes) { oversize = true; cts.Cancel(); return; }
            }
        }, CancellationToken.None);

        var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        try
        {
            await SubprocessRunner.WaitOrKillAsync(proc, cts.Token);
        }
        catch (OperationCanceledException) when (oversize)
        {
            throw new InvalidOperationException($"Repository exceeds the {maxBytes} byte limit; clone aborted.");
        }

        var stderr = await stderrTask;
        _ = await stdoutTask;

        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"git clone failed (exit {proc.ExitCode}): {SanitizeGitOutput(stderr)}");

        // Verify cloned size within max repo size cap
        EnforceDirectorySizeLimit(targetDirectory, scannerOptions.Value.MaxRepositoryBytes);

        // Read resolved HEAD commit SHA
        var revPsi = new ProcessStartInfo
        {
            FileName = gitBin,
            WorkingDirectory = targetDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        revPsi.ArgumentList.Add("rev-parse");
        revPsi.ArgumentList.Add("HEAD");
        using var revProc = Process.Start(revPsi);
        if (revProc is not null)
        {
            var sha = (await revProc.StandardOutput.ReadToEndAsync(cts.Token)).Trim();
            await SubprocessRunner.WaitOrKillAsync(revProc, cts.Token);
            if (revProc.ExitCode == 0 && !string.IsNullOrWhiteSpace(sha))
                return sha;
        }

        return repo.LastScannedCommitSha ?? "unknown";
    }

    public static bool MatchesFilters(string value, string includeFilter, string excludeFilter)
    {
        if (!string.IsNullOrWhiteSpace(includeFilter))
        {
            var patterns = includeFilter.Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (patterns.Length > 0 && !patterns.Any(p => WildcardMatch(value, p)))
                return false;
        }

        if (!string.IsNullOrWhiteSpace(excludeFilter))
        {
            var patterns = excludeFilter.Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (patterns.Any(p => WildcardMatch(value, p)))
                return false;
        }

        return true;
    }

    public static bool WildcardMatch(string input, string pattern)
    {
        var regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
        return Regex.IsMatch(input, regex, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
    }

    private static long DirectorySizeBytes(string rootDir)
    {
        long total = 0;
        try
        {
            foreach (var file in Directory.EnumerateFiles(rootDir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var info = new FileInfo(file);
                    if (info.LinkTarget is null) total += info.Length;
                }
                catch (IOException) { }
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return total;
    }

    public static void EnforceDirectorySizeLimit(string rootDir, long maxBytes)
    {
        long total = 0;
        var rootFull = Path.GetFullPath(rootDir);
        foreach (var file in Directory.EnumerateFiles(rootFull, "*", SearchOption.AllDirectories))
        {
            var info = new FileInfo(file);
            if (info.LinkTarget is not null) continue;
            total += info.Length;
            if (total > maxBytes)
                throw new InvalidOperationException($"Repository exceeds maximum allowed scan size of {maxBytes / (1024 * 1024)} MB.");
        }
    }

    private async Task<string> AcquireEntraTokenAsync(string tenantId, string clientId, string? clientSecret, string? federatedAssertion, CancellationToken ct)
    {
        var client = httpClientFactory.CreateClient("azdo");
        var url = $"https://login.microsoftonline.com/{Uri.EscapeDataString(tenantId)}/oauth2/v2.0/token";
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["scope"] = AzureDevOpsResourceScope
        };
        if (!string.IsNullOrWhiteSpace(clientSecret))
        {
            form["client_secret"] = clientSecret;
        }
        else if (!string.IsNullOrWhiteSpace(federatedAssertion))
        {
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            form["client_assertion"] = federatedAssertion;
        }

        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) };
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.OAuthTokenResponse);
        return parsed?.AccessToken ?? throw new InvalidOperationException("Failed to acquire Entra ID access token for Azure DevOps.");
    }

    private static async Task<T?> GetJsonAsync<T>(
        HttpClient client,
        string url,
        AuthenticationHeaderValue auth,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo,
        CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = auth;
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        return JsonSerializer.Deserialize(body, typeInfo);
    }

    private static string NormalizeBranchName(string? defaultBranch)
    {
        if (string.IsNullOrWhiteSpace(defaultBranch)) return "main";
        const string prefix = "refs/heads/";
        return defaultBranch.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? defaultBranch[prefix.Length..]
            : defaultBranch;
    }

    private static string SanitizeGitOutput(string stderr)
    {
        var s = Regex.Replace(stderr, @"AUTHORIZATION:\s*\S+\s+\S+", "AUTHORIZATION: [REDACTED]", RegexOptions.IgnoreCase);
        // GitHub token formats (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_) and any user:token@ in URLs.
        s = Regex.Replace(s, @"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "[REDACTED]");
        return Regex.Replace(s, @"https://[^/\s:@]+:[^@\s]+@", "https://[REDACTED]@");
    }
}
