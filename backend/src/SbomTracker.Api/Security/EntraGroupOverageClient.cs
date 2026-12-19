using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Security;

public interface IEntraGroupOverageClient
{
    Task<IReadOnlyList<string>> ResolveUserGroupsAsync(SamlSettingsRecord settings, string userOid, CancellationToken ct = default);
}

/// <summary>
/// Resolves Entra ID group Object IDs via Microsoft Graph when SAML group overage occurs (>150 groups).
/// </summary>
public sealed class EntraGroupOverageClient(
    IHttpClientFactory httpClientFactory,
    ISecretProtector secretProtector,
    ILogger<EntraGroupOverageClient> logger) : IEntraGroupOverageClient
{
    public async Task<IReadOnlyList<string>> ResolveUserGroupsAsync(SamlSettingsRecord settings, string userOid, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(settings.GraphTenantId) ||
            string.IsNullOrWhiteSpace(settings.GraphClientId) ||
            string.IsNullOrWhiteSpace(settings.GraphClientSecretEncrypted))
        {
            logger.LogWarning("SAML group overage detected for user {Oid}, but Microsoft Graph credentials are not configured.", userOid);
            return [];
        }

        var clientSecret = await secretProtector.UnprotectAsync(settings.GraphClientSecretEncrypted, ct);
        var client = httpClientFactory.CreateClient("graph");

        // Acquire app-only OAuth2 token
        var tokenUrl = $"https://login.microsoftonline.com/{Uri.EscapeDataString(settings.GraphTenantId)}/oauth2/v2.0/token";
        using var tokenReq = new HttpRequestMessage(HttpMethod.Post, tokenUrl)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = settings.GraphClientId,
                ["client_secret"] = clientSecret,
                ["scope"] = "https://graph.microsoft.com/.default"
            })
        };

        using var tokenResp = await client.SendAsync(tokenReq, ct);
        tokenResp.EnsureSuccessStatusCode();
        var tokenJson = await tokenResp.Content.ReadAsStringAsync(ct);
        var tokenObj = JsonSerializer.Deserialize(tokenJson, AppJsonSerializerContext.Default.OAuthTokenResponse);
        if (string.IsNullOrWhiteSpace(tokenObj?.AccessToken)) return [];

        var graphUrl = $"https://graph.microsoft.com/v1.0/users/{Uri.EscapeDataString(userOid)}/getMemberGroups";
        using var graphReq = new HttpRequestMessage(HttpMethod.Post, graphUrl);
        graphReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenObj.AccessToken);
        var payload = new GraphGetMemberGroupsRequest { SecurityEnabledOnly = false };
        graphReq.Content = new StringContent(
            JsonSerializer.Serialize(payload, AppJsonSerializerContext.Default.GraphGetMemberGroupsRequest),
            Encoding.UTF8, "application/json");

        using var graphResp = await client.SendAsync(graphReq, ct);
        graphResp.EnsureSuccessStatusCode();
        var graphJson = await graphResp.Content.ReadAsStringAsync(ct);
        var groupsObj = JsonSerializer.Deserialize(graphJson, AppJsonSerializerContext.Default.GraphGetMemberGroupsResponse);
        return groupsObj?.Value ?? [];
    }
}
