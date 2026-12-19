namespace SbomTracker.Api.Configuration;

public sealed class AppOptions
{
    public string PublicBaseUrl { get; set; } = "http://localhost:5173";
    public string ApiBaseUrl { get; set; } = "http://localhost:8080";
    public bool EnableDemoSeed { get; set; } = false;
}

public sealed class AuthOptions
{
    /// <summary>
    /// Strictly gated local development persona login mode.
    /// Hard-rejected if ASPNETCORE_ENVIRONMENT is Production.
    /// </summary>
    public bool EnableDevMode { get; set; } = false;
    public string SessionCookieName { get; set; } = "sbom_session";
    public int SessionLifetimeHours { get; set; } = 12;
    public bool RequireSecureCookie { get; set; } = true;
}

public sealed class CryptoOptions
{
    /// <summary>
    /// Envelope encryption KEK provider: "MasterKey" or "AzureKeyVault".
    /// </summary>
    public string KekProvider { get; set; } = "MasterKey";

    /// <summary>
    /// Base64-encoded 32-byte AES-256 Key Encryption Key (set via env var SBOM_MASTER_KEY).
    /// </summary>
    public string MasterKeyBase64 { get; set; } = string.Empty;

    /// <summary>
    /// Optional Azure Key Vault URI when KekProvider == "AzureKeyVault".
    /// </summary>
    public string KeyVaultUri { get; set; } = string.Empty;
    public string KeyVaultKeyName { get; set; } = string.Empty;
    public string KeyVaultAccessToken { get; set; } = string.Empty;
}

public sealed class ScannerOptions
{
    public int MaxConcurrentScans { get; set; } = 3;
    public int SubprocessTimeoutSeconds { get; set; } = 300;
    public long MaxRepositoryBytes { get; set; } = 512L * 1024 * 1024; // 512 MB
    public long MaxManifestFileBytes { get; set; } = 25L * 1024 * 1024; // 25 MB
    public string PreferredSbomTool { get; set; } = "auto"; // auto | syft | trivy | builtin
    public string PreferredVulnTool { get; set; } = "auto"; // auto | trivy | osv-scanner | builtin
    public string SyftBinaryPath { get; set; } = "syft";
    public string TrivyBinaryPath { get; set; } = "trivy";
    public string OsvScannerBinaryPath { get; set; } = "osv-scanner";
    public string GitBinaryPath { get; set; } = "git";
    public string ScratchRootPath { get; set; } = string.Empty;
}

public sealed class WorkerOptions
{
    public bool EnableBackgroundWorkers { get; set; } = true;
    public int RepoPollerTickSeconds { get; set; } = 60;
    public int ThreatIntelTickSeconds { get; set; } = 120;
    public int TicketSyncTickSeconds { get; set; } = 300;
    public int SlaCheckTickSeconds { get; set; } = 600;
}
