using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.AzureDevOps;

namespace SbomTracker.Api.Services.GitHub;

/// <summary>
/// GitHub source provider (github.com and GitHub Enterprise Server). AOT-safe: source-generated JSON,
/// RS256 JWTs built with System.Security.Cryptography, no Octokit.
///
/// Connection fields (stored in the shared source-connection record):
///   OrganizationUrl  https://github.com/&lt;org-or-user&gt; or https://ghes.host/&lt;org&gt;
///   AuthType         Pat | GitHubApp
///   Secret           fine-grained / classic PAT, or the GitHub App private key (PEM). Encrypted at rest.
///   ClientId         GitHub App client ID (JWT issuer). GitHubApp only.
///   TenantId         GitHub App installation ID. GitHubApp only.
///   Include/Exclude project filters match the repository owner; repo filters match the repo name;
///   TagFilter matches repository topics.
/// </summary>
public sealed class GitHubSourceClient(
    IHttpClientFactory httpClientFactory,
    ISecretProtector secretProtector,
    ILogger<GitHubSourceClient> logger)
{
    public const string ApiVersion = "2022-11-28";
    private const int MaxPages = 50; // 5,000 repositories per connection per poll

    // Keyed on everything that decides where the token is valid, so editing a connection never reuses a token.
    private readonly ConcurrentDictionary<(Guid Id, string Url, string ClientId, string InstallationId), (string Token, DateTimeOffset ExpiresAt)> _installationTokens = new();

    public static (Uri ApiBase, string Owner, string WebHost) ParseOrganizationUrl(string organizationUrl)
    {
        if (!Uri.TryCreate(organizationUrl.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException("GitHub organisation URL must be an absolute https:// URL, for example https://github.com/my-org.");
        var owner = u.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()
            ?? throw new InvalidOperationException("GitHub organisation URL must include the organisation or user, for example https://github.com/my-org.");
        if (!Regex.IsMatch(owner, "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"))
            throw new InvalidOperationException("GitHub organisation or user name is not valid.");
        var isDotCom = u.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
                       u.Host.Equals("www.github.com", StringComparison.OrdinalIgnoreCase);
        var apiBase = isDotCom ? new Uri("https://api.github.com/") : new Uri($"https://{u.Authority}/api/v3/");
        return (apiBase, owner, isDotCom ? "github.com" : u.Authority);
    }

    public async Task<string> GetAccessTokenAsync(AzureDevOpsOrgRecord conn, CancellationToken ct = default)
    {
        var secret = await secretProtector.UnprotectAsync(conn.SecretEncrypted, ct);
        if (string.IsNullOrWhiteSpace(secret))
            throw new InvalidOperationException("GitHub connection has no token or private key.");

        if (string.Equals(conn.AuthType, "Pat", StringComparison.OrdinalIgnoreCase))
            return secret.Trim();

        if (!string.Equals(conn.AuthType, "GitHubApp", StringComparison.OrdinalIgnoreCase))
            throw new NotSupportedException($"Unsupported GitHub auth type: {conn.AuthType}");

        var cacheKey = (conn.Id, conn.OrganizationUrl.Trim().ToLowerInvariant(), conn.ClientId.Trim(), conn.TenantId.Trim());
        if (_installationTokens.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(5))
            return cached.Token;

        if (string.IsNullOrWhiteSpace(conn.ClientId) || !long.TryParse(conn.TenantId, out var installationId))
            throw new InvalidOperationException("GitHub App connections need the App client ID and a numeric installation ID.");

        var (apiBase, _, _) = ParseOrganizationUrl(conn.OrganizationUrl);
        var jwt = CreateAppJwt(conn.ClientId.Trim(), secret, DateTimeOffset.UtcNow);
        var client = httpClientFactory.CreateClient("github");
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(apiBase, $"app/installations/{installationId}/access_tokens"));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
        AddGitHubHeaders(req);
        using var resp = await client.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"GitHub App installation token request failed ({(int)resp.StatusCode}).");
        var body = await resp.Content.ReadAsStringAsync(ct);
        var token = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.GitHubInstallationTokenResponse)
            ?? throw new InvalidOperationException("GitHub returned an empty installation token response.");
        _installationTokens[cacheKey] = (token.Token, token.ExpiresAt);
        return token.Token;
    }

    /// <summary>RS256 JWT per GitHub docs: iat 60 s in the past, exp at most 10 minutes ahead, iss = client ID.</summary>
    public static string CreateAppJwt(string clientId, string privateKeyPem, DateTimeOffset now)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);
        var header = JsonSerializer.SerializeToUtf8Bytes(new GitHubJwtHeader(), AppJsonSerializerContext.Default.GitHubJwtHeader);
        var payload = JsonSerializer.SerializeToUtf8Bytes(new GitHubJwtPayload
        {
            Iat = now.AddSeconds(-60).ToUnixTimeSeconds(),
            Exp = now.AddMinutes(9).ToUnixTimeSeconds(),
            Iss = clientId
        }, AppJsonSerializerContext.Default.GitHubJwtPayload);
        var signingInput = $"{Base64Url(header)}.{Base64Url(payload)}";
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signingInput}.{Base64Url(sig)}";
    }

    public async Task<IReadOnlyList<DiscoveredAzDoRepo>> DiscoverRepositoriesAsync(AzureDevOpsOrgRecord conn, CancellationToken ct = default)
    {
        var (apiBase, owner, _) = ParseOrganizationUrl(conn.OrganizationUrl);
        var token = await GetAccessTokenAsync(conn, ct);
        var client = httpClientFactory.CreateClient("github");
        var repos = new List<GitHubRepoItem>();

        if (string.Equals(conn.AuthType, "GitHubApp", StringComparison.OrdinalIgnoreCase))
        {
            // The installation decides which repositories the app can read.
            await foreach (var page in GetPagedAsync(client, new Uri(apiBase, "installation/repositories?per_page=100"), token,
                               AppJsonSerializerContext.Default.GitHubInstallationReposResponse, ct))
                repos.AddRange(page.Repositories.Where(r => r.Owner?.Login.Equals(owner, StringComparison.OrdinalIgnoreCase) == true));
        }
        else
        {
            // Try the organisation first; fall back to a user account.
            var orgUrl = new Uri(apiBase, $"orgs/{owner}/repos?type=all&per_page=100");
            try
            {
                await foreach (var page in GetPagedAsync(client, orgUrl, token, AppJsonSerializerContext.Default.ListGitHubRepoItem, ct))
                    repos.AddRange(page);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                await foreach (var page in GetPagedAsync(client, new Uri(apiBase, $"users/{owner}/repos?type=owner&per_page=100"), token,
                                   AppJsonSerializerContext.Default.ListGitHubRepoItem, ct))
                    repos.AddRange(page);
            }
        }

        var discovered = new List<DiscoveredAzDoRepo>();
        foreach (var r in repos)
        {
            if (r.Archived || r.Disabled) continue;
            if (string.IsNullOrWhiteSpace(r.DefaultBranch)) continue; // empty repos are also caught by the missing HEAD SHA below
            var repoOwner = r.Owner?.Login ?? owner;
            if (!AzureDevOpsClient.MatchesFilters(repoOwner, conn.IncludeProjectsFilter, conn.ExcludeProjectsFilter)) continue;
            if (!AzureDevOpsClient.MatchesFilters(r.Name, conn.IncludeReposFilter, conn.ExcludeReposFilter)) continue;
            var topics = r.Topics ?? [];
            if (!string.IsNullOrWhiteSpace(conn.TagFilter) &&
                !topics.Any(t => AzureDevOpsClient.MatchesFilters(t, conn.TagFilter, "")))
                continue;
            if (!IsHttpsOnHost(r.CloneUrl, conn.OrganizationUrl)) continue;

            var sha = await GetBranchHeadShaAsync(client, apiBase, repoOwner, r.Name, r.DefaultBranch, token, ct);
            if (string.IsNullOrWhiteSpace(sha)) continue;

            // ProjectName = owner, so project-level isolation grants work per GitHub org/user.
            discovered.Add(new DiscoveredAzDoRepo($"gh:{r.Id}", repoOwner, r.Name, r.DefaultBranch, r.CloneUrl, sha, topics));
        }
        return discovered;
    }

    public async Task<string?> GetBranchHeadShaAsync(HttpClient client, Uri apiBase, string owner, string repo, string branch, string token, CancellationToken ct)
    {
        try
        {
            var url = new Uri(apiBase, $"repos/{Uri.EscapeDataString(owner)}/{Uri.EscapeDataString(repo)}/branches/{Uri.EscapeDataString(branch)}");
            var b = await GetJsonAsync(client, url, token, AppJsonSerializerContext.Default.GitHubBranchResponse, ct);
            return b?.Commit?.Sha;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Could not fetch HEAD SHA for {Owner}/{Repo} branch {Branch}", owner, repo, branch);
            return null;
        }
    }

    /// <summary>
    /// The HTTP Authorization header for git over https. GitHub accepts Basic with x-access-token:&lt;token&gt;
    /// for both PATs and installation tokens.
    /// </summary>
    public async Task<AuthenticationHeaderValue> BuildGitAuthHeaderAsync(AzureDevOpsOrgRecord conn, CancellationToken ct = default)
    {
        var token = await GetAccessTokenAsync(conn, ct);
        return new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes($"x-access-token:{token}")));
    }

    /// <summary>Clone URLs must be https on the connection's own host, so a crafted API response can't redirect the token.</summary>
    public static bool IsHttpsOnHost(string cloneUrl, string organizationUrl)
    {
        if (!Uri.TryCreate(cloneUrl, UriKind.Absolute, out var clone) || clone.Scheme != Uri.UriSchemeHttps) return false;
        var (_, _, webHost) = ParseOrganizationUrl(organizationUrl);
        return clone.Authority.Equals(webHost, StringComparison.OrdinalIgnoreCase);
    }

    private static async IAsyncEnumerable<T> GetPagedAsync<T>(HttpClient client, Uri first, string token, JsonTypeInfo<T> typeInfo,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        var next = first;
        for (var page = 0; next is not null && page < MaxPages; page++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, next);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            AddGitHubHeaders(req);
            using var resp = await client.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
                throw new HttpRequestException($"GitHub API request failed ({(int)resp.StatusCode}).", null, resp.StatusCode);
            var body = await resp.Content.ReadAsStringAsync(ct);
            var parsed = JsonSerializer.Deserialize(body, typeInfo);
            if (parsed is not null) yield return parsed;
            next = NextLink(resp, first);
        }
    }

    /// <summary>Follows rel="next" only when it stays on the same API host.</summary>
    public static Uri? NextLink(HttpResponseMessage resp, Uri origin)
    {
        if (!resp.Headers.TryGetValues("Link", out var values)) return null;
        foreach (var part in string.Join(",", values).Split(','))
        {
            var m = Regex.Match(part, "<([^>]+)>;\\s*rel=\"next\"", RegexOptions.None, TimeSpan.FromSeconds(1));
            if (!m.Success) continue;
            if (Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out var u) &&
                u.Scheme == Uri.UriSchemeHttps && u.Authority.Equals(origin.Authority, StringComparison.OrdinalIgnoreCase))
                return u;
        }
        return null;
    }

    private static async Task<T?> GetJsonAsync<T>(HttpClient client, Uri url, string token, JsonTypeInfo<T> typeInfo, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        AddGitHubHeaders(req);
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        return JsonSerializer.Deserialize(body, typeInfo);
    }

    private static void AddGitHubHeaders(HttpRequestMessage req)
    {
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        req.Headers.Add("X-GitHub-Api-Version", ApiVersion);
        req.Headers.UserAgent.ParseAdd("Muster-SBOM/1.0");
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
