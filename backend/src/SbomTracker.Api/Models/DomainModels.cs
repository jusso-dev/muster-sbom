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
    string? SamlSessionIndex = null)
{
    public bool IsSecurityAdmin => Roles.Contains(AppRoles.SecurityAdmin, StringComparer.OrdinalIgnoreCase);
    public bool IsSecurityAnalyst => Roles.Contains(AppRoles.SecurityAnalyst, StringComparer.OrdinalIgnoreCase);
    public bool HasGlobalVisibility => IsSecurityAdmin || IsSecurityAnalyst;
    public bool CanManageTeam(Guid teamId) =>
        HasGlobalVisibility || (Roles.Contains(AppRoles.TeamLead, StringComparer.OrdinalIgnoreCase) && TeamIds.Contains(teamId));
    public bool CanContributeToTeam(Guid teamId) =>
        CanManageTeam(teamId) || (Roles.Contains(AppRoles.TeamMember, StringComparer.OrdinalIgnoreCase) && TeamIds.Contains(teamId));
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
    DateTimeOffset CreatedAt);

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
    DateTimeOffset UpdatedAt);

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
    DateTimeOffset UpdatedAt);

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
    DateTimeOffset? ResolvedAt = null);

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
    DateTimeOffset CreatedAt);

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
