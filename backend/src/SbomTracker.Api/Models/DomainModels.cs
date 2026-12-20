namespace SbomTracker.Api.Models;

public static class AppRoles
{
    public const string SecurityAdmin = "SecurityAdmin";
    public const string SecurityAnalyst = "SecurityAnalyst";
    public const string TeamLead = "TeamLead";
    public const string TeamMember = "TeamMember";
    public const string ReadOnly = "ReadOnly";

    public static readonly string[] All =
    [
        SecurityAdmin,
        SecurityAnalyst,
        TeamLead,
        TeamMember,
        ReadOnly
    ];

    public static bool IsValid(string role) =>
        role is SecurityAdmin or SecurityAnalyst or TeamLead or TeamMember or ReadOnly;
}

public static class FindingStatuses
{
    public const string New = "New";
    public const string Assigned = "Assigned";
    public const string InProgress = "InProgress";
    public const string Mitigated = "Mitigated";
    public const string AcceptedRisk = "AcceptedRisk";
    public const string FalsePositive = "FalsePositive";
    public const string Resolved = "Resolved";

    public static bool IsValid(string status) =>
        status is New or Assigned or InProgress or Mitigated or AcceptedRisk or FalsePositive or Resolved;

    public static bool IsClosed(string status) =>
        status is Mitigated or AcceptedRisk or FalsePositive or Resolved;
}

public static class SeverityLevels
{
    public const string Critical = "Critical";
    public const string High = "High";
    public const string Medium = "Medium";
    public const string Low = "Low";
    public const string Info = "Info";

    public static int Rank(string severity) => severity.ToUpperInvariant() switch
    {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" or "MODERATE" => 2,
        "LOW" => 1,
        _ => 0
    };

    public static string Normalize(string? severity) => (severity ?? "").Trim().ToUpperInvariant() switch
    {
        "CRITICAL" => Critical,
        "HIGH" => High,
        "MEDIUM" or "MODERATE" => Medium,
        "LOW" => Low,
        _ => Info
    };
}

public sealed record AuthenticatedUser(
    Guid UserId,
    string EntraOid,
    string Email,
    string DisplayName,
    IReadOnlyList<string> Roles,
    IReadOnlyList<Guid> TeamIds,
    IReadOnlyList<string> EntraGroups,
    string? SamlNameId = null,
    string? SamlSessionIndex = null,
    IReadOnlyDictionary<Guid, string>? TeamRoles = null)
{
    public bool IsSecurityAdmin => Roles.Contains(AppRoles.SecurityAdmin, StringComparer.OrdinalIgnoreCase);
    public bool IsSecurityAnalyst => Roles.Contains(AppRoles.SecurityAnalyst, StringComparer.OrdinalIgnoreCase);
    public bool HasGlobalVisibility => IsSecurityAdmin || IsSecurityAnalyst;

    /// <summary>An API token acting for automation. It carries only the token's role and teams, never its creator's own grants.</summary>
    public bool IsApiToken => EntraOid.StartsWith("api-token:", StringComparison.Ordinal);

    /// <summary>
    /// The role the user holds IN THIS TEAM. A TeamLead mapping for team A must not grant Lead on team B,
    /// so team-scoped checks use the per-team role, never "any role" x "any team".
    /// </summary>
    public string? RoleInTeam(Guid teamId)
    {
        if (TeamRoles is not null)
            return TeamRoles.TryGetValue(teamId, out var r) ? r : null;
        // Legacy construction without a per-team map: only safe when the user has a single team.
        if (!TeamIds.Contains(teamId)) return null;
        if (TeamIds.Count > 1) return AppRoles.ReadOnly;
        if (Roles.Contains(AppRoles.TeamLead, StringComparer.OrdinalIgnoreCase)) return AppRoles.TeamLead;
        if (Roles.Contains(AppRoles.TeamMember, StringComparer.OrdinalIgnoreCase)) return AppRoles.TeamMember;
        return AppRoles.ReadOnly;
    }

    public bool CanManageTeam(Guid teamId) =>
        HasGlobalVisibility || string.Equals(RoleInTeam(teamId), AppRoles.TeamLead, StringComparison.OrdinalIgnoreCase);
    public bool CanContributeToTeam(Guid teamId) =>
        CanManageTeam(teamId) || string.Equals(RoleInTeam(teamId), AppRoles.TeamMember, StringComparison.OrdinalIgnoreCase);
    public bool CanViewTeam(Guid teamId) =>
        HasGlobalVisibility || TeamIds.Contains(teamId);
}

public sealed record TeamRecord(
    Guid Id,
    string Name,
    string Slug,
    string Description,
    string? EntraGroupId,
    int DefaultSlaKevDays,
    int DefaultSlaCriticalDays,
    int DefaultSlaHighDays,
    int DefaultSlaMediumDays,
    int DefaultSlaLowDays,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string NotificationEmails = "");

public sealed record UserRecord(
    Guid Id,
    string EntraOid,
    string Email,
    string DisplayName,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastLoginAt);

public sealed record UserSessionRecord(
    Guid Id,
    Guid UserId,
    string TokenHash,
    IReadOnlyList<string> Roles,
    IReadOnlyList<Guid> TeamIds,
    IReadOnlyList<string> EntraGroups,
    string? SamlNameId,
    string? SamlSessionIndex,
    DateTimeOffset ExpiresAt,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastSeenAt = null,
    string? IpAddress = null,
    string? UserAgent = null,
    string? AuthMethod = null);

public sealed record SamlSettingsRecord(
    string EntityId,
    string AcsUrl,
    string SlsUrl,
    string IdpEntityId,
    string IdpSsoUrl,
    string IdpSloUrl,
    string IdpSigningCertPem,
    string SpSigningKeyEncrypted,
    string SpSigningCertPem,
    string GroupClaimUri,
    string GraphTenantId,
    string GraphClientId,
    string GraphClientSecretEncrypted,
    bool AllowIdpInitiated,
    DateTimeOffset UpdatedAt);

public sealed record EntraGroupRoleMappingRecord(
    Guid Id,
    string EntraGroupId,
    string GroupDisplayName,
    string Role,
    Guid? TeamId,
    DateTimeOffset CreatedAt);

public sealed record AzureDevOpsOrgRecord(
    Guid Id,
    string Name,
    string OrganizationUrl,
    string AuthType,
    string SecretEncrypted,
    string TenantId,
    string ClientId,
    string IncludeProjectsFilter,
    string ExcludeProjectsFilter,
    string IncludeReposFilter,
    string ExcludeReposFilter,
    string TagFilter,
    int PollIntervalMinutes,
    bool IsEnabled,
    DateTimeOffset? LastPolledAt,
    string? LastError,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string Provider = SourceProviders.AzureDevOps);

public static class SourceProviders
{
    public const string AzureDevOps = "AzureDevOps";
    public const string GitHub = "GitHub";

    public static bool IsValid(string? p) => p is AzureDevOps or GitHub;
}

public sealed record RepositoryRecord(
    Guid Id,
    Guid OrgId,
    string ExternalRepoId,
    string ProjectName,
    string Name,
    string DefaultBranch,
    string RemoteUrl,
    IReadOnlyList<string> Tags,
    Guid? DefaultTeamId,
    string? LastScannedCommitSha,
    DateTimeOffset? LastScannedAt,
    string LastScanStatus,
    bool IsEnabled,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record ScanJobRecord(
    Guid Id,
    Guid RepositoryId,
    string TriggerType,
    string TriggeredBy,
    string Status,
    string? CommitSha,
    int AttemptCount,
    int MaxAttempts,
    DateTimeOffset? StartedAt,
    DateTimeOffset? CompletedAt,
    string? ErrorMessage,
    DateTimeOffset CreatedAt);

public sealed record ScanJobLogRecord(
    long Id,
    Guid ScanJobId,
    string Level,
    string Message,
    DateTimeOffset LoggedAt);

public sealed record SbomSnapshotRecord(
    Guid Id,
    Guid RepositoryId,
    Guid? ScanJobId,
    string CommitSha,
    string Branch,
    string ScannerName,
    int ComponentCount,
    IReadOnlyList<string> Ecosystems,
    string CycloneDxJson,
    string SpdxJson,
    DateTimeOffset CreatedAt);

public sealed record SbomComponentRecord(
    Guid Id,
    Guid SnapshotId,
    string Purl,
    string Name,
    string Version,
    string Ecosystem,
    bool IsDirect,
    string License,
    string ManifestPath,
    string Sha256);

public sealed record SbomDiffRecord(
    Guid Id,
    Guid SnapshotId,
    Guid? PreviousSnapshotId,
    string ChangeType,
    string Purl,
    string Name,
    string Ecosystem,
    string? PreviousVersion,
    string? NewVersion);

public sealed record ThreatIntelFeedRecord(
    Guid Id,
    string ProviderKey,
    string DisplayName,
    string FeedType,
    string EndpointUrl,
    string ApiKeyEncrypted,
    int SyncIntervalMinutes,
    bool IsEnabled,
    DateTimeOffset? LastSyncedAt,
    int LastRecordCount,
    string? LastError,
    string ConfigJson,
    DateTimeOffset UpdatedAt);

public sealed record ThreatIntelEntryRecord(
    Guid Id,
    string CveId,
    string Source,
    string Title,
    string Description,
    string Severity,
    double? CvssV3Score,
    double? CvssV4Score,
    double? EpssScore,
    double? EpssPercentile,
    bool IsKev,
    DateOnly? KevDateAdded,
    DateOnly? KevDueDate,
    bool KevRansomwareUse,
    bool PwnWatchActive,
    string? PwnWatchUrl,
    string? PwnWatchSummary,
    bool CveNowTrending,
    string? CveNowUrl,
    IReadOnlyList<string> AffectedPurls,
    IReadOnlyList<string> FixedVersions,
    IReadOnlyList<string> References,
    string RawJson,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? PublishedAt = null);

public sealed record VulnerabilityFindingRecord(
    Guid Id,
    Guid RepositoryId,
    Guid SnapshotId,
    Guid? ComponentId,
    string CveId,
    string AdvisoryId,
    string Title,
    string Description,
    string PackagePurl,
    string PackageName,
    string PackageVersion,
    string Ecosystem,
    string FixedVersion,
    bool IsDirect,
    string Severity,
    double CvssScore,
    double EpssScore,
    double EpssPercentile,
    bool IsKev,
    DateOnly? KevDateAdded,
    DateOnly? KevDueDate,
    bool KevRansomwareUse,
    bool PwnWatchActive,
    string? PwnWatchUrl,
    bool CveNowActive,
    string? CveNowUrl,
    int PriorityScore,
    string Status,
    Guid? AssignedTeamId,
    Guid? AssignedUserId,
    DateTimeOffset? SlaDueAt,
    string? RiskAcceptanceReason,
    string? RiskApprovedBy,
    DateTimeOffset? RiskExpiresAt,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? ResolvedAt = null,
    DateTimeOffset? DisclosedAt = null,
    DateTimeOffset? AcknowledgedAt = null,
    string? AcknowledgedBy = null,
    DateTimeOffset? ResolutionClaimedAt = null,
    string? ResolutionClaimedBy = null,
    string? VerificationState = null,
    string? VerificationMethod = null,
    DateTimeOffset? VerifiedAt = null,
    string? VerifiedBy = null,
    string? VerificationNote = null,
    string? ResolutionClaimCommit = null);

public sealed record SbomReportRecord(
    Guid Id,
    string Title,
    Guid RepositoryId,
    Guid SnapshotId,
    Guid AssignedTeamId,
    Guid? AssignedOwnerId,
    string AssignedBy,
    string Status,
    DateTimeOffset SlaDueAt,
    string Notes,
    string FindingFilterJson,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record FindingCommentRecord(
    Guid Id,
    Guid? FindingId,
    Guid? ReportId,
    Guid? AuthorId,
    string AuthorName,
    string Body,
    DateTimeOffset CreatedAt);

public sealed record AuditLogRecord(
    long Id,
    Guid? ActorId,
    string ActorEmail,
    string Action,
    string EntityType,
    string EntityId,
    string DetailsJson,
    DateTimeOffset CreatedAt,
    string? PrevHash = null,
    string? EntryHash = null);

/// <summary>A signed statement that the audit chain had <see cref="EntryCount"/> entries ending in <see cref="HeadHash"/>.</summary>
public sealed record AuditCheckpointRecord(
    long Id,
    long LastEntryId,
    string HeadHash,
    long EntryCount,
    string KeyId,
    string Signature,
    DateTimeOffset CreatedAt);

public sealed record AuditLogQuery(
    string? Actor = null,
    string? Action = null,
    string? EntityType = null,
    string? EntityId = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    long? BeforeId = null,
    int Limit = 150);

public sealed record SiemDestinationRecord(
    Guid Id,
    string Name,
    string Kind,
    string EndpointUrl,
    string AuthMode,
    string AzureCloud,
    string? TenantId,
    string? ClientId,
    string? DcrImmutableId,
    string? StreamName,
    string? SplunkIndex,
    string? SplunkSourceType,
    string SecretEncrypted,
    bool IsEnabled,
    long CursorAuditId,
    long EventsDelivered,
    DateTimeOffset? LastDeliveryAt,
    string? LastError,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public static class SiemKinds
{
    public const string Sentinel = "Sentinel";
    public const string Splunk = "Splunk";
    public const string Webhook = "Webhook";
}

public static class SiemAuthModes
{
    /// <summary>Azure managed identity (VM IMDS, App Service / Container Apps, or AKS workload identity). No stored secret.</summary>
    public const string ManagedIdentity = "ManagedIdentity";
    /// <summary>Entra app registration client secret.</summary>
    public const string ClientSecret = "ClientSecret";
    public const string HecToken = "HecToken";
    public const string HmacSecret = "HmacSecret";
}

public sealed record ApiTokenRecord(
    Guid Id,
    string Name,
    string TokenPrefix,
    string TokenHash,
    Guid UserId,
    string Role,
    IReadOnlyList<Guid> TeamIds,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? LastUsedAt,
    DateTimeOffset? RevokedAt,
    string? RevokedBy);

/// <summary>Why a finding does not affect the product, for VEX (OpenVEX justification values).</summary>
public sealed record FindingVexRecord(
    Guid FindingId,
    string? Justification,
    string? ImpactStatement,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public static class VexJustifications
{
    public const string ComponentNotPresent = "component_not_present";
    public const string VulnerableCodeNotPresent = "vulnerable_code_not_present";
    public const string VulnerableCodeNotInExecutePath = "vulnerable_code_not_in_execute_path";
    public const string VulnerableCodeCannotBeControlledByAdversary = "vulnerable_code_cannot_be_controlled_by_adversary";
    public const string InlineMitigationsAlreadyExist = "inline_mitigations_already_exist";

    public static readonly string[] All =
    [
        ComponentNotPresent, VulnerableCodeNotPresent, VulnerableCodeNotInExecutePath,
        VulnerableCodeCannotBeControlledByAdversary, InlineMitigationsAlreadyExist
    ];

    public static bool IsValid(string? value) => value is not null && All.Contains(value, StringComparer.Ordinal);
}

public sealed record TicketingConnectorRecord(
    Guid Id,
    string Provider,
    string Name,
    string BaseUrl,
    string AuthType,
    string Username,
    string SecretEncrypted,
    string ConfigJson,
    string WebhookSecretEncrypted,
    bool IsEnabled,
    DateTimeOffset? LastSyncedAt,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record LinkedTicketRecord(
    Guid Id,
    Guid ConnectorId,
    string Provider,
    string ExternalId,
    string ExternalKey,
    string ExternalUrl,
    string ExternalStatus,
    Guid? FindingId,
    Guid? ReportId,
    string CreatedBy,
    DateTimeOffset? LastSyncedAt,
    DateTimeOffset CreatedAt);

public sealed record AutoTicketRuleRecord(
    Guid Id,
    string Name,
    Guid ConnectorId,
    bool TriggerOnKev,
    bool TriggerOnPwnWatch,
    string MinSeverity,
    Guid? TeamId,
    bool IsEnabled,
    DateTimeOffset CreatedAt);

public sealed record NotificationChannelRecord(
    Guid Id,
    string ChannelType,
    string Name,
    string EndpointOrHost,
    string SecretEncrypted,
    string ConfigJson,
    bool NotifyOnAssignment,
    bool NotifyOnKev,
    bool NotifyOnSlaBreach,
    bool IsEnabled,
    DateTimeOffset CreatedAt);

public sealed record ProjectAccessGrantRecord(
    Guid Id,
    Guid OrgId,
    string ProjectName,
    string PrincipalType, // User | EntraGroup | Team
    string PrincipalId,
    string PrincipalDisplayName,
    string AccessLevel,   // Lead | Contributor | ReadOnly
    string CreatedBy,
    DateTimeOffset CreatedAt);

public sealed record AcsEmailSettingsRecord(
    string EndpointUrl,
    string AccessKeyEncrypted,
    string SenderAddress,
    string SenderDisplayName,
    bool IsEnabled,
    bool NagEnabled,
    int NagIntervalHours,
    bool NagOverdueOnly,
    int NagKevIntervalHours,
    string DefaultEscalationEmails,
    DateTimeOffset UpdatedAt);

public sealed record EmailTemplateRecord(
    Guid Id,
    string Slug,
    string Name,
    string EventType,
    string SubjectTemplate,
    string HeaderTitle,
    string BodyHtmlTemplate,
    string FooterText,
    string PrimaryColor,
    string AccentColor,
    string BackgroundColor,
    string LogoUrl,
    string Tone,
    bool IsDefault,
    DateTimeOffset UpdatedAt);

public sealed record EmailDispatchLogRecord(
    long Id,
    string TemplateSlug,
    string EventType,
    string EntityType,
    string EntityId,
    string Recipients,
    string Subject,
    string Provider,
    string? ExternalMessageId,
    string Status,
    string? ErrorMessage,
    DateTimeOffset SentAt);


/// <summary>A recurring background job, configured in Settings → Schedules (table scheduled_jobs).</summary>
public sealed record ScheduledJobRecord(
    string Key,
    string DisplayName,
    string JobType,
    string? Target,
    string CronExpression,
    string TimeZone,
    bool IsEnabled,
    DateTimeOffset? NextRunAt,
    DateTimeOffset? LastRunAt,
    string? LastStatus,
    int? LastDurationMs,
    string? LastMessage,
    bool RunRequested,
    string UpdatedBy,
    DateTimeOffset UpdatedAt);

public sealed record JobRunRecord(
    long Id,
    string JobKey,
    string Trigger,
    string TriggeredBy,
    DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt,
    string Status,
    string? Message);

public static class ScheduledJobTypes
{
    public const string RepoPoll = "RepoPoll";
    public const string FeedSync = "FeedSync";
    public const string TicketSync = "TicketSync";
    public const string SlaCheck = "SlaCheck";
    public const string Nag = "Nag";
    public const string WeeklyDigest = "WeeklyDigest";
    public const string SessionPurge = "SessionPurge";
    public const string VerifyResolutions = "VerifyResolutions";
    public const string AuditCheckpoint = "AuditCheckpoint";
    public const string SiemForward = "SiemForward";
}

/// <summary>
/// Which clock MTTR starts from. MTTR always ends when a person first acknowledges or assigns the finding in Muster.
/// </summary>
/// <summary>State of a claimed fix. MTTR only counts a resolution once it is Verified.</summary>
public static class VerificationStates
{
    public const string Pending = "Pending";
    public const string Verified = "Verified";
    public const string Rejected = "Rejected";
}

public static class VerificationMethods
{
    /// <summary>A later scan of the repository no longer detected the vulnerable package.</summary>
    public const string Rescan = "Rescan";
    /// <summary>A SecurityAdmin or SecurityAnalyst confirmed the fix in Muster.</summary>
    public const string AdminConfirmed = "AdminConfirmed";
}

/// <summary>How claimed fixes are proven before they count towards MTTR (setting mttr.verification).</summary>
public static class VerificationPolicies
{
    /// <summary>Resolved is proven by a clean rescan; Mitigated, or anything a scan can't prove, needs an admin. Default.</summary>
    public const string RescanOrAdmin = "RescanOrAdmin";
    /// <summary>Same as RescanOrAdmin, but admins can't confirm a Resolved claim by hand; only a clean rescan can.</summary>
    public const string RescanOnly = "RescanOnly";
    /// <summary>An admin or analyst confirms every fix. Rescan results are shown as evidence only.</summary>
    public const string AdminOnly = "AdminOnly";

    public static bool IsValid(string? p) => p is RescanOrAdmin or RescanOnly or AdminOnly;
}

public static class MttrStartModes
{
    /// <summary>Earliest of public disclosure and first detection by a Muster scan (default).</summary>
    public const string EarliestOfDisclosedOrFound = "EarliestOfDisclosedOrFound";
    /// <summary>Public disclosure date; falls back to first detection when no feed knows the disclosure date.</summary>
    public const string Disclosed = "Disclosed";
    /// <summary>When a Muster scan first found the vulnerability in the repository.</summary>
    public const string Found = "Found";

    public static bool IsValid(string? m) => m is EarliestOfDisclosedOrFound or Disclosed or Found;
}
