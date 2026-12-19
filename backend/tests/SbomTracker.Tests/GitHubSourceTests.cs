using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.GitHub;
using Xunit;

namespace SbomTracker.Tests;

public sealed class GitHubSourceTests
{
    [Theory]
    [InlineData("https://github.com/contoso", "https://api.github.com/", "contoso", "github.com")]
    [InlineData("https://github.com/contoso/", "https://api.github.com/", "contoso", "github.com")]
    [InlineData("https://ghes.example.com/platform", "https://ghes.example.com/api/v3/", "platform", "ghes.example.com")]
    public void ParseOrganizationUrl_HandlesDotComAndEnterprise(string url, string api, string owner, string host)
    {
        var (apiBase, o, h) = GitHubSourceClient.ParseOrganizationUrl(url);
        Assert.Equal(api, apiBase.ToString());
        Assert.Equal(owner, o);
        Assert.Equal(host, h);
    }

    [Theory]
    [InlineData("http://github.com/contoso")]
    [InlineData("https://github.com/")]
    [InlineData("https://github.com/bad_owner!")]
    public void ParseOrganizationUrl_RejectsUnsafeInput(string url) =>
        Assert.Throws<InvalidOperationException>(() => GitHubSourceClient.ParseOrganizationUrl(url));

    [Fact]
    public void CreateAppJwt_IsRs256_WithDocumentedClaims_AndVerifies()
    {
        using var rsa = RSA.Create(2048);
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var jwt = GitHubSourceClient.CreateAppJwt("Iv1.client", rsa.ExportRSAPrivateKeyPem(), now);
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);

        static byte[] B64(string s) => Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/').PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
        using var header = JsonDocument.Parse(B64(parts[0]));
        using var payload = JsonDocument.Parse(B64(parts[1]));
        Assert.Equal("RS256", header.RootElement.GetProperty("alg").GetString());
        Assert.Equal("Iv1.client", payload.RootElement.GetProperty("iss").GetString());
        Assert.Equal(now.ToUnixTimeSeconds() - 60, payload.RootElement.GetProperty("iat").GetInt64());
        Assert.True(payload.RootElement.GetProperty("exp").GetInt64() - now.ToUnixTimeSeconds() <= 600);

        Assert.True(rsa.VerifyData(Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), B64(parts[2]),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void NextLink_FollowsOnlySameHostHttps()
    {
        var origin = new Uri("https://api.github.com/orgs/x/repos");
        using var ok = new HttpResponseMessage();
        ok.Headers.Add("Link", "<https://api.github.com/organizations/1/repos?page=2>; rel=\"next\", <https://api.github.com/organizations/1/repos?page=9>; rel=\"last\"");
        Assert.Equal("https://api.github.com/organizations/1/repos?page=2", GitHubSourceClient.NextLink(ok, origin)!.ToString());

        using var evil = new HttpResponseMessage();
        evil.Headers.Add("Link", "<https://attacker.example/steal>; rel=\"next\"");
        Assert.Null(GitHubSourceClient.NextLink(evil, origin));
    }

    [Theory]
    [InlineData("https://github.com/contoso/api.git", "https://github.com/contoso", true)]
    [InlineData("http://github.com/contoso/api.git", "https://github.com/contoso", false)]
    [InlineData("https://evil.example/contoso/api.git", "https://github.com/contoso", false)]
    [InlineData("https://ghes.example.com/p/api.git", "https://ghes.example.com/p", true)]
    public void CloneUrl_MustBeHttpsOnConnectionHost(string clone, string org, bool expected) =>
        Assert.Equal(expected, GitHubSourceClient.IsHttpsOnHost(clone, org));

    [Fact]
    public async Task DiscoverRepositories_WithPat_PaginatesFiltersAndMapsOwnerToProject()
    {
        var handler = new StubHandler(req =>
        {
            Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
            Assert.Equal("ghp_test", req.Headers.Authorization.Parameter);
            Assert.Equal(GitHubSourceClient.ApiVersion, req.Headers.GetValues("X-GitHub-Api-Version").Single());
            var path = req.RequestUri!.PathAndQuery;
            if (path.StartsWith("/orgs/contoso/repos") && !path.Contains("page=2"))
                return Json("""
                    [{"id":1,"name":"api","default_branch":"main","clone_url":"https://github.com/contoso/api.git","size":10,"owner":{"login":"contoso"},"topics":["production"]},
                               {"id":2,"name":"old","default_branch":"main","clone_url":"https://github.com/contoso/old.git","size":10,"archived":true,"owner":{"login":"contoso"}}]
                    """,
                    "<https://api.github.com/orgs/contoso/repos?type=all&per_page=100&page=2>; rel=\"next\"");
            if (path.Contains("page=2"))
                return Json("""
                    [{"id":3,"name":"web","default_branch":"trunk","clone_url":"https://github.com/contoso/web.git","size":5,"owner":{"login":"contoso"},"topics":["production"]},
                               {"id":4,"name":"empty","default_branch":"main","clone_url":"https://github.com/contoso/empty.git","size":0,"owner":{"login":"contoso"}},
                               {"id":5,"name":"docs","default_branch":"main","clone_url":"https://github.com/contoso/docs.git","size":3,"owner":{"login":"contoso"},"topics":["docs"]}]
                    """);
            if (path.StartsWith("/repos/contoso/api/branches/main")) return Json("""{"name":"main","commit":{"sha":"aaa111"}}""");
            if (path.StartsWith("/repos/contoso/web/branches/trunk")) return Json("""{"name":"trunk","commit":{"sha":"bbb222"}}""");
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var protector = new EnvelopeSecretProtector(new MasterKeyKekProvider(RandomNumberGenerator.GetBytes(32)));
        var client = new GitHubSourceClient(new StubFactory(handler), protector, NullLogger<GitHubSourceClient>.Instance);
        var now = DateTimeOffset.UtcNow;
        var conn = new AzureDevOpsOrgRecord(Guid.NewGuid(), "contoso", "https://github.com/contoso", "Pat",
            await protector.ProtectAsync("ghp_test"), "", "", "", "", "", "", "production", 60, true, null, null, now, now,
            SourceProviders.GitHub);

        var repos = await client.DiscoverRepositoriesAsync(conn);

        Assert.Equal(["api", "web"], repos.Select(r => r.Name).ToArray()); // archived, empty and non-matching topic skipped
        Assert.All(repos, r => Assert.Equal("contoso", r.ProjectName));
        Assert.Equal("gh:1", repos[0].ExternalRepoId);
        Assert.Equal("aaa111", repos[0].HeadCommitSha);
        Assert.Equal("trunk", repos[1].DefaultBranch);
    }

    [Fact]
    public async Task GitAuthHeader_UsesXAccessTokenBasic()
    {
        var protector = new EnvelopeSecretProtector(new MasterKeyKekProvider(RandomNumberGenerator.GetBytes(32)));
        var client = new GitHubSourceClient(new StubFactory(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound))), protector, NullLogger<GitHubSourceClient>.Instance);
        var now = DateTimeOffset.UtcNow;
        var conn = new AzureDevOpsOrgRecord(Guid.NewGuid(), "c", "https://github.com/c", "Pat", await protector.ProtectAsync("ghp_x"),
            "", "", "", "", "", "", "", 60, true, null, null, now, now, SourceProviders.GitHub);
        var header = await client.BuildGitAuthHeaderAsync(conn);
        Assert.Equal("Basic", header.Scheme);
        Assert.Equal("x-access-token:ghp_x", Encoding.ASCII.GetString(Convert.FromBase64String(header.Parameter!)));
    }

    private static HttpResponseMessage Json(string body, string? link = null)
    {
        var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (link is not null) r.Headers.Add("Link", link);
        return r;
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(respond(request));
    }

    private sealed class StubFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }
}
