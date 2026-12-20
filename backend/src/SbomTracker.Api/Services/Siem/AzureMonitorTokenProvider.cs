using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Services.Siem;

/// <summary>Where an Azure Monitor access token came from (shown in Settings → SIEM, never the token itself).</summary>
public sealed record AzureTokenResult(string AccessToken, DateTimeOffset ExpiresAt, string Source);

/// <summary>
/// Gets Entra ID access tokens for the Azure Monitor Logs Ingestion API (Microsoft Sentinel).
///
/// ManagedIdentity needs no stored secret and works wherever Muster runs on Azure:
///   • App Service / Container Apps / Functions: IDENTITY_ENDPOINT + IDENTITY_HEADER set by the platform
///   • AKS with workload identity: AZURE_FEDERATED_TOKEN_FILE + AZURE_CLIENT_ID + AZURE_TENANT_ID
///   • Azure VM / VM scale set (including Docker on the VM): the Instance Metadata Service at 169.254.169.254
/// For a user-assigned identity, set the destination's client ID. ClientSecret uses an app registration instead.
/// </summary>
public sealed class AzureMonitorTokenProvider(IHttpClientFactory httpClientFactory, ILogger<AzureMonitorTokenProvider> logger)
{
    public const string ImdsClientName = "azure-imds";
    public const string IdentityClientName = "azure-identity";

    private readonly ConcurrentDictionary<string, AzureTokenResult> _cache = new(StringComparer.Ordinal);

    /// <summary>The Logs Ingestion API audience per Azure cloud.</summary>
    public static string Audience(string cloud) => cloud switch
    {
        "USGovernment" => "https://monitor.azure.us",
        "China" => "https://monitor.azure.cn",
        _ => "https://monitor.azure.com"
    };

    public static string Authority(string cloud) => cloud switch
    {
        "USGovernment" => "https://login.microsoftonline.us/",
        "China" => "https://login.chinacloudapi.cn/",
        _ => "https://login.microsoftonline.com/"
    };

    public async Task<AzureTokenResult> GetTokenAsync(string authMode, string cloud, string? tenantId, string? clientId, string? clientSecret, CancellationToken ct)
    {
        var secretFingerprint = string.IsNullOrEmpty(clientSecret) ? "" : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(clientSecret)))[..16];
        var cacheKey = $"{authMode}|{cloud}|{tenantId}|{clientId}|{secretFingerprint}";
        if (_cache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(5))
            return cached;

        var token = authMode switch
        {
            SiemAuthModes.ManagedIdentity => await GetManagedIdentityTokenAsync(cloud, clientId, ct),
            SiemAuthModes.ClientSecret => await GetClientSecretTokenAsync(cloud, tenantId, clientId, clientSecret, ct),
            _ => throw new InvalidOperationException($"Auth mode {authMode} does not use Entra ID tokens.")
        };
        _cache[cacheKey] = token;
        return token;
    }

    private async Task<AzureTokenResult> GetManagedIdentityTokenAsync(string cloud, string? userAssignedClientId, CancellationToken ct)
    {
        var audience = Audience(cloud);
        var identityEndpoint = Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT");
        var identityHeader = Environment.GetEnvironmentVariable("IDENTITY_HEADER");
        var federatedTokenFile = Environment.GetEnvironmentVariable("AZURE_FEDERATED_TOKEN_FILE");

        // App Service, Container Apps, Functions.
        if (!string.IsNullOrWhiteSpace(identityEndpoint) && !string.IsNullOrWhiteSpace(identityHeader))
        {
            var url = $"{identityEndpoint}?api-version=2019-08-01&resource={Uri.EscapeDataString(audience + "/")}" +
                      (string.IsNullOrWhiteSpace(userAssignedClientId) ? "" : $"&client_id={Uri.EscapeDataString(userAssignedClientId)}");
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Add("X-IDENTITY-HEADER", identityHeader);
            return await SendTokenRequestAsync(httpClientFactory.CreateClient(ImdsClientName), req, "App Service / Container Apps managed identity", ct);
        }

        // AKS workload identity: exchange the projected service-account token.
        if (!string.IsNullOrWhiteSpace(federatedTokenFile) && File.Exists(federatedTokenFile))
        {
            var tenant = Environment.GetEnvironmentVariable("AZURE_TENANT_ID");
            var client = string.IsNullOrWhiteSpace(userAssignedClientId) ? Environment.GetEnvironmentVariable("AZURE_CLIENT_ID") : userAssignedClientId;
            if (string.IsNullOrWhiteSpace(tenant) || string.IsNullOrWhiteSpace(client))
                throw new InvalidOperationException("Workload identity needs AZURE_TENANT_ID and AZURE_CLIENT_ID.");
            var authority = Environment.GetEnvironmentVariable("AZURE_AUTHORITY_HOST") is { Length: > 0 } host ? host.TrimEnd('/') + "/" : Authority(cloud);
            var assertion = (await File.ReadAllTextAsync(federatedTokenFile, ct)).Trim();
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{authority}{Uri.EscapeDataString(tenant)}/oauth2/v2.0/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["client_id"] = client,
                    ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ["client_assertion"] = assertion,
                    ["scope"] = audience + "//.default"
                })
            };
            return await SendTokenRequestAsync(httpClientFactory.CreateClient(IdentityClientName), req, "AKS workload identity", ct);
        }

        // Azure VM / VMSS, including containers running on the VM: the Instance Metadata Service.
        var imdsUrl = $"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={Uri.EscapeDataString(audience + "/")}" +
                      (string.IsNullOrWhiteSpace(userAssignedClientId) ? "" : $"&client_id={Uri.EscapeDataString(userAssignedClientId)}");
        var imds = httpClientFactory.CreateClient(ImdsClientName);
        Exception? last = null;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, imdsUrl);
            req.Headers.Add("Metadata", "true");
            try
            {
                return await SendTokenRequestAsync(imds, req, "Azure VM managed identity (IMDS)", ct);
            }
            catch (RetryableTokenException ex)
            {
                last = ex;
                await Task.Delay(TimeSpan.FromSeconds(attempt == 0 ? 1 : 4), ct);
            }
            catch (HttpRequestException ex)
            {
                throw new InvalidOperationException(
                    "No managed identity endpoint is reachable. On an Azure VM, assign a managed identity to the VM; on App Service or " +
                    "Container Apps, enable the identity on the app. Outside Azure, use a client secret instead.", ex);
            }
            catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
            {
                throw new InvalidOperationException(
                    "The Azure Instance Metadata Service did not answer. Muster is probably not running on Azure, or the VM has no managed identity.", ex);
            }
        }
        throw new InvalidOperationException("The managed identity endpoint kept failing: " + last?.Message, last);
    }

    private async Task<AzureTokenResult> GetClientSecretTokenAsync(string cloud, string? tenantId, string? clientId, string? clientSecret, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tenantId) || string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            throw new InvalidOperationException("Client secret authentication needs a tenant ID, client ID and client secret.");
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{Authority(cloud)}{Uri.EscapeDataString(tenantId)}/oauth2/v2.0/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = clientId,
                ["client_secret"] = clientSecret,
                ["scope"] = Audience(cloud) + "//.default"
            })
        };
        return await SendTokenRequestAsync(httpClientFactory.CreateClient(IdentityClientName), req, "Entra app registration (client secret)", ct);
    }

    private sealed class RetryableTokenException(string message) : Exception(message);

    private async Task<AzureTokenResult> SendTokenRequestAsync(HttpClient client, HttpRequestMessage req, string source, CancellationToken ct)
    {
        using var resp = await client.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            var reason = ReadError(body);
            var code = (int)resp.StatusCode;
            if (code is 404 or 410 or 429 or >= 500)
                throw new RetryableTokenException($"{source} returned {code}: {reason}");
            logger.LogWarning("Azure token request via {Source} failed with {Status}: {Reason}", source, code, reason);
            throw new InvalidOperationException($"{source} refused the token request ({code}): {reason}");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var token = root.TryGetProperty("access_token", out var t) ? t.GetString() : null;
        if (string.IsNullOrWhiteSpace(token)) throw new InvalidOperationException($"{source} returned no access token.");
        return new AzureTokenResult(token, ReadExpiry(root), source);
    }

    /// <summary>expires_on (epoch seconds, number or string) or expires_in (seconds, number or string).</summary>
    private static DateTimeOffset ReadExpiry(JsonElement root)
    {
        static long? Num(JsonElement e) => e.ValueKind switch
        {
            JsonValueKind.Number when e.TryGetInt64(out var n) => n,
            JsonValueKind.String when long.TryParse(e.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) => n,
            _ => null
        };
        if (root.TryGetProperty("expires_on", out var on) && Num(on) is { } epoch && epoch > 1_000_000_000)
            return DateTimeOffset.FromUnixTimeSeconds(epoch);
        if (root.TryGetProperty("expires_in", out var inn) && Num(inn) is { } secs)
            return DateTimeOffset.UtcNow.AddSeconds(secs);
        return DateTimeOffset.UtcNow.AddMinutes(30);
    }

    /// <summary>The error code and description, without echoing anything that could be a credential.</summary>
    private static string ReadError(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var r = doc.RootElement;
            var err = r.TryGetProperty("error", out var e) ? (e.ValueKind == JsonValueKind.String ? e.GetString() : e.ToString()) : null;
            var desc = r.TryGetProperty("error_description", out var d) ? d.GetString() : null;
            var text = string.Join(": ", new[] { err, desc }.Where(s => !string.IsNullOrWhiteSpace(s)));
            return text.Length > 300 ? text[..300] : text;
        }
        catch (JsonException)
        {
            return body.Length > 120 ? body[..120] : body;
        }
    }
}
