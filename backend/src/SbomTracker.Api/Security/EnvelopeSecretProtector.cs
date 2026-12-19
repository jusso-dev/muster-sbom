using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Security;

public interface IKekProvider
{
    string ProviderName { get; }
    Task<byte[]> WrapKeyAsync(byte[] dek, CancellationToken ct = default);
    Task<byte[]> UnwrapKeyAsync(byte[] wrappedDek, CancellationToken ct = default);
}

public interface ISecretProtector
{
    Task<string> ProtectAsync(string plaintext, CancellationToken ct = default);
    Task<string> UnprotectAsync(string ciphertextEnvelope, CancellationToken ct = default);
}

/// <summary>
/// Local AES-256-GCM KEK wrapper backed by SBOM_MASTER_KEY (32-byte base64 key).
/// </summary>
public sealed class MasterKeyKekProvider : IKekProvider
{
    private readonly byte[] _kek;

    public MasterKeyKekProvider(IOptions<CryptoOptions> options, IHostEnvironment env, ILogger<MasterKeyKekProvider> logger)
    {
        var configured = options.Value.MasterKeyBase64;
        if (string.IsNullOrWhiteSpace(configured))
        {
            configured = Environment.GetEnvironmentVariable("SBOM_MASTER_KEY") ?? string.Empty;
        }

        if (!string.IsNullOrWhiteSpace(configured))
        {
            var raw = Convert.FromBase64String(configured.Trim());
            if (raw.Length != 32)
                throw new InvalidOperationException("Crypto:MasterKeyBase64 / SBOM_MASTER_KEY must decode to exactly 32 bytes (AES-256).");
            _kek = raw;
        }
        else if (env.IsEnvironment("Testing"))
        {
            _kek = SHA256.HashData(Encoding.UTF8.GetBytes("sbom-tracker-test-only-key"));
        }
        else if (env.IsDevelopment())
        {
            // Audit X-36c387f96a: never derive the KEK from a constant in the source. Generate a random key once
            // and keep it in a file next to the app data, so dev secrets survive restarts but aren't public.
            var keyPath = Environment.GetEnvironmentVariable("SBOM_DEV_KEK_FILE")
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "muster", "dev-kek.bin");
            if (File.Exists(keyPath) && new FileInfo(keyPath).Length == 32)
            {
                _kek = File.ReadAllBytes(keyPath);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(keyPath)!);
                _kek = RandomNumberGenerator.GetBytes(32);
                File.WriteAllBytes(keyPath, _kek);
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            logger.LogWarning("No SBOM_MASTER_KEY configured in Development; using a random per-machine dev KEK at {Path}. Set SBOM_MASTER_KEY in production.", keyPath);
        }
        else
        {
            throw new InvalidOperationException("SBOM_MASTER_KEY (or Crypto:MasterKeyBase64) is required in non-development environments.");
        }
    }

    public MasterKeyKekProvider(byte[] kek32Bytes)
    {
        if (kek32Bytes.Length != 32) throw new ArgumentException("KEK must be 32 bytes.", nameof(kek32Bytes));
        _kek = (byte[])kek32Bytes.Clone();
    }

    public string ProviderName => "MasterKey";

    public Task<byte[]> WrapKeyAsync(byte[] dek, CancellationToken ct = default)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[dek.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(_kek, 16);
        aes.Encrypt(nonce, dek, ciphertext, tag);
        var combined = new byte[12 + 16 + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, combined, 0, 12);
        Buffer.BlockCopy(tag, 0, combined, 12, 16);
        Buffer.BlockCopy(ciphertext, 0, combined, 28, ciphertext.Length);
        return Task.FromResult(combined);
    }

    public Task<byte[]> UnwrapKeyAsync(byte[] wrappedDek, CancellationToken ct = default)
    {
        if (wrappedDek.Length <= 28) throw new CryptographicException("Invalid wrapped DEK length.");
        var nonce = wrappedDek.AsSpan(0, 12);
        var tag = wrappedDek.AsSpan(12, 16);
        var ciphertext = wrappedDek.AsSpan(28);
        var dek = new byte[ciphertext.Length];
        using var aes = new AesGcm(_kek, 16);
        aes.Decrypt(nonce, ciphertext, tag, dek);
        return Task.FromResult(dek);
    }
}

/// <summary>
/// AOT-safe Azure Key Vault KEK provider using Key Vault REST API wrapkey/unwrapkey (zero reflection).
/// </summary>
public sealed class AzureKeyVaultKekProvider(IHttpClientFactory httpClientFactory, IOptions<CryptoOptions> options) : IKekProvider
{
    public string ProviderName => "AzureKeyVault";

    public async Task<byte[]> WrapKeyAsync(byte[] dek, CancellationToken ct = default)
    {
        var cfg = options.Value;
        var client = httpClientFactory.CreateClient("keyvault");
        var url = $"{cfg.KeyVaultUri.TrimEnd('/')}/keys/{Uri.EscapeDataString(cfg.KeyVaultKeyName)}/wrapkey?api-version=7.4";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cfg.KeyVaultAccessToken);
        var payload = new KeyVaultKeyOperationRequest { Alg = "A256KW", Value = Base64UrlEncode(dek) };
        req.Content = new StringContent(JsonSerializer.Serialize(payload, AppJsonSerializerContext.Default.KeyVaultKeyOperationRequest), Encoding.UTF8, "application/json");
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.KeyVaultKeyOperationResponse)
            ?? throw new CryptographicException("Invalid Key Vault wrapkey response.");
        return Base64UrlDecode(parsed.Value);
    }

    public async Task<byte[]> UnwrapKeyAsync(byte[] wrappedDek, CancellationToken ct = default)
    {
        var cfg = options.Value;
        var client = httpClientFactory.CreateClient("keyvault");
        var url = $"{cfg.KeyVaultUri.TrimEnd('/')}/keys/{Uri.EscapeDataString(cfg.KeyVaultKeyName)}/unwrapkey?api-version=7.4";
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", cfg.KeyVaultAccessToken);
        var payload = new KeyVaultKeyOperationRequest { Alg = "A256KW", Value = Base64UrlEncode(wrappedDek) };
        req.Content = new StringContent(JsonSerializer.Serialize(payload, AppJsonSerializerContext.Default.KeyVaultKeyOperationRequest), Encoding.UTF8, "application/json");
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadAsStringAsync(ct);
        var parsed = JsonSerializer.Deserialize(body, AppJsonSerializerContext.Default.KeyVaultKeyOperationResponse)
            ?? throw new CryptographicException("Invalid Key Vault unwrapkey response.");
        return Base64UrlDecode(parsed.Value);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        s = (s.Length % 4) switch { 2 => s + "==", 3 => s + "=", _ => s };
        return Convert.FromBase64String(s);
    }
}

/// <summary>
/// Envelope encryption using random per-secret 256-bit DEKs (AES-256-GCM) wrapped by IKekProvider.
/// </summary>
public sealed class EnvelopeSecretProtector(IKekProvider kekProvider) : ISecretProtector
{
    public async Task<string> ProtectAsync(string plaintext, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(plaintext)) return string.Empty;

        var dek = RandomNumberGenerator.GetBytes(32);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var plainBytes = Encoding.UTF8.GetBytes(plaintext);
            var cipherBytes = new byte[plainBytes.Length];
            var tag = new byte[16];

            using (var aes = new AesGcm(dek, 16))
            {
                aes.Encrypt(nonce, plainBytes, cipherBytes, tag);
            }

            var wrappedDek = await kekProvider.WrapKeyAsync(dek, ct);
            var envelope = new EnvelopeCiphertext
            {
                Version = 1,
                Provider = kekProvider.ProviderName,
                WrappedDek = Convert.ToBase64String(wrappedDek),
                Nonce = Convert.ToBase64String(nonce),
                Tag = Convert.ToBase64String(tag),
                Ciphertext = Convert.ToBase64String(cipherBytes)
            };
            return JsonSerializer.Serialize(envelope, AppJsonSerializerContext.Default.EnvelopeCiphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public async Task<string> UnprotectAsync(string ciphertextEnvelope, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(ciphertextEnvelope)) return string.Empty;

        var envelope = JsonSerializer.Deserialize(ciphertextEnvelope, AppJsonSerializerContext.Default.EnvelopeCiphertext)
            ?? throw new CryptographicException("Malformed envelope ciphertext.");

        var wrappedDek = Convert.FromBase64String(envelope.WrappedDek);
        var dek = await kekProvider.UnwrapKeyAsync(wrappedDek, ct);
        try
        {
            var nonce = Convert.FromBase64String(envelope.Nonce);
            var tag = Convert.FromBase64String(envelope.Tag);
            var cipherBytes = Convert.FromBase64String(envelope.Ciphertext);
            var plainBytes = new byte[cipherBytes.Length];

            using var aes = new AesGcm(dek, 16);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes);
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }
}
