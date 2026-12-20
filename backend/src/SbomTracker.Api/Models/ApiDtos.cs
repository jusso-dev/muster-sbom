namespace SbomTracker.Api.Models;

// =============================================================================
// Auth & Session DTOs
// =============================================================================

public sealed record AuthConfigResponse(
    bool SamlConfigured,
    bool DevModeEnabled,
    string SamlLoginUrl,
    string SamlMetadataUrl,
    IReadOnlyList<DevPersonaDto> DevPersonas);

public sealed record DevPersonaDto(
    string Key,
    string DisplayName,
    string Email,
    string Description,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> EntraGroups);

public sealed record DevLoginRequest(string PersonaKey);

public sealed record CurrentUserResponse(
    Guid UserId,
    string Email,
    string DisplayName,
    IReadOnlyList<string> Roles,
    IReadOnlyList<Guid> TeamIds,
    IReadOnlyList<string> EntraGroups);

// =============================================================================
// Dashboard DTOs
// =============================================================================

public sealed record DashboardSummaryResponse(
    int TotalRepositories,
    int ScannedRepositories,
    int TotalComponents,
    int OpenFindings,
    int KevFindings,
    int CriticalFindings,
    int HighFindings,
    int MediumFindings,
    int LowFindings,
    int PwnWatchHits,
    int CveNowHits,
    int OverdueFindings,
    int OpenReports,
    double? OverallMttrHours,
    double? CriticalMttrHours,
    double? HighMttrHours,
    double? KevMttrHours,
    double AvgOpenAgeHours,
    int RemediatedCount,
    int RemediatedLast30Days,
    double RemediationRatePercent,
    IReadOnlyList<AgingBucketDto> OutstandingByAge,
    IReadOnlyList<TeamSlaSummaryDto> TeamSlaCompliance,
    IReadOnlyList<ScanJobSummaryDto> RecentScans,
    IReadOnlyList<EcosystemCountDto> EcosystemBreakdown,
    MttrDefinitionDto? Mttr = null);

/// <summary>How MTTR is calculated, shown next to every MTTR figure in the UI.</summary>
public sealed record MttrDefinitionDto(
    string StartMode,
    string Description,
    int AcknowledgedCount,
    int AwaitingAcknowledgement,
    double? AwaitingAverageAgeHours,
    string VerificationPolicy = "RescanOrAdmin",
    int VerifiedFixes = 0,
    int AwaitingVerification = 0,
    int AwaitingVerificationOverdue = 0,
    int RejectedLast30Days = 0,
    double? MeanTimeToAcknowledgeHours = null);

public sealed record AgingBucketDto(string Bucket, int Count);

public sealed record TeamSlaSummaryDto(
    Guid TeamId,
    string TeamName,
    int OpenFindings,
    int CriticalOpen,
    int KevOpen,
    int OverdueFindings,
    int ResolvedFindings,
    double? MttrHours,
    double AvgOpenAgeHours,
    double SlaCompliancePercent,
    string NotificationEmails,
    int AwaitingAcknowledgement = 0);

public sealed record EcosystemCountDto(string Ecosystem, int ComponentCount);

// =============================================================================
// Repository, Scan & SBOM DTOs
// =============================================================================

public sealed record RepositoryListItemDto(
    Guid Id,
    Guid OrgId,
    string OrgName,
    string ProjectName,
    string Name,
    string DefaultBranch,
    string RemoteUrl,
    IReadOnlyList<string> Tags,
    Guid? DefaultTeamId,
    string? DefaultTeamName,
    string? LastScannedCommitSha,
    DateTimeOffset? LastScannedAt,
    string LastScanStatus,
    bool IsEnabled,
    int ComponentCount,
    IReadOnlyList<string> Ecosystems,
    int OpenFindingsCount,
    int KevCount,
    int CriticalCount);

public sealed record RepositoryDetailDto(
    RepositoryListItemDto Summary,
    SbomSnapshotSummaryDto? LatestSnapshot,
    IReadOnlyList<SbomSnapshotSummaryDto> RecentSnapshots,
    IReadOnlyList<ScanJobSummaryDto> RecentJobs);

public sealed record SbomSnapshotSummaryDto(
    Guid Id,
    Guid RepositoryId,
    string CommitSha,
    string Branch,
    string ScannerName,
    int ComponentCount,
    IReadOnlyList<string> Ecosystems,
    DateTimeOffset CreatedAt);

public sealed record ScanJobSummaryDto(
    Guid Id,
    Guid RepositoryId,
    string RepositoryName,
    string TriggerType,
    string TriggeredBy,
    string Status,
    string? CommitSha,
    int AttemptCount,
    DateTimeOffset? StartedAt,
    DateTimeOffset? CompletedAt,
    string? ErrorMessage,
    DateTimeOffset CreatedAt);

public sealed record TriggerScanRequest(bool Force = false);

public sealed record UpdateRepositoryRequest(Guid? DefaultTeamId, bool? IsEnabled);

// =============================================================================
// Findings & Triage DTOs
// =============================================================================

public sealed record FindingListItemDto(
    Guid Id,
    Guid RepositoryId,
    string RepositoryName,
    string ProjectName,
    Guid SnapshotId,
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
    string? AssignedTeamName,
    Guid? AssignedUserId,
    DateTimeOffset? SlaDueAt,
    bool IsOverdue,
    string? RiskAcceptanceReason,
    string? RiskApprovedBy,
    DateTimeOffset? RiskExpiresAt,
    IReadOnlyList<LinkedTicketRecord> Tickets,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset? DisclosedAt = null,
    DateTimeOffset? AcknowledgedAt = null,
    string? AcknowledgedBy = null,
    DateTimeOffset? MttrStartAt = null,
    double? HoursToAcknowledge = null,
    DateTimeOffset? ResolutionClaimedAt = null,
    string? ResolutionClaimedBy = null,
    string? VerificationState = null,
    string? VerificationMethod = null,
    DateTimeOffset? VerifiedAt = null,
    string? VerifiedBy = null,
    string? VerificationNote = null,
    double? HoursToRemediate = null);

public sealed record FindingDetailDto(
    FindingListItemDto Finding,
    IReadOnlyList<FindingCommentRecord> Comments,
    IReadOnlyList<AuditLogRecord> AuditTrail,
    PriorityScoreBreakdownDto PriorityBreakdown,
    FindingVexDto? Vex = null);

public sealed record PriorityScoreBreakdownDto(
    int TotalScore,
    int SeverityPoints,
    int KevPoints,
    int RansomwarePoints,
    int PwnWatchPoints,
    int CveNowPoints,
    int EpssPoints,
    int DirectDependencyPoints);

public sealed record UpdateFindingTriageRequest(
    string? Status,
    Guid? AssignedTeamId,
    Guid? AssignedUserId,
    DateTimeOffset? SlaDueAt,
    string? RiskAcceptanceReason,
    DateTimeOffset? RiskExpiresAt);

public sealed record BulkTriageRequest(
    IReadOnlyList<Guid> FindingIds,
    string Status,
    Guid? AssignedTeamId,
    string? Note);

public sealed record CreateCommentRequest(string Body);

// =============================================================================
// SBOM Report Assignment DTOs
// =============================================================================

public sealed record SbomReportListItemDto(
    Guid Id,
    string Title,
    Guid RepositoryId,
    string RepositoryName,
    string ProjectName,
    Guid SnapshotId,
    Guid AssignedTeamId,
    string AssignedTeamName,
    Guid? AssignedOwnerId,
    string AssignedBy,
    string Status,
    DateTimeOffset SlaDueAt,
    bool IsOverdue,
    string Notes,
    int TotalFindings,
    int OpenFindings,
    int KevFindings,
    int CriticalFindings,
    IReadOnlyList<LinkedTicketRecord> Tickets,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

public sealed record SbomReportDetailDto(
    SbomReportListItemDto Summary,
    IReadOnlyList<FindingListItemDto> Findings,
    IReadOnlyList<FindingCommentRecord> Comments,
    IReadOnlyList<AuditLogRecord> AuditTrail);

public sealed record CreateSbomReportRequest(
    string Title,
    Guid RepositoryId,
    Guid? SnapshotId,
    Guid AssignedTeamId,
    Guid? AssignedOwnerId,
    DateTimeOffset? SlaDueAt,
    string Notes,
    IReadOnlyList<Guid>? FindingIds,
    string? MinSeverity,
    bool OnlyKev,
    bool CreateTicket,
    Guid? TicketConnectorId);

public sealed record UpdateSbomReportRequest(
    string? Status,
    Guid? AssignedTeamId,
    Guid? AssignedOwnerId,
    DateTimeOffset? SlaDueAt,
    string? Notes);

// =============================================================================
// Admin & Configuration DTOs
// =============================================================================

public sealed record SamlSettingsDto(
    string EntityId,
    string AcsUrl,
    string SlsUrl,
    string IdpEntityId,
    string IdpSsoUrl,
    string IdpSloUrl,
    string IdpSigningCertPem,
    bool HasSpSigningKey,
    string SpSigningCertPem,
    string GroupClaimUri,
    string GraphTenantId,
    string GraphClientId,
    bool HasGraphClientSecret,
    bool AllowIdpInitiated,
    DateTimeOffset UpdatedAt);

public sealed record UpdateSamlSettingsRequest(
    string EntityId,
    string AcsUrl,
    string SlsUrl,
    string IdpEntityId,
    string IdpSsoUrl,
    string IdpSloUrl,
    string IdpSigningCertPem,
    string? SpSigningKeyPem,
    string? SpSigningCertPem,
    string GroupClaimUri,
    string GraphTenantId,
    string GraphClientId,
    string? GraphClientSecret,
    bool AllowIdpInitiated);

public sealed record CreateGroupMappingRequest(
    string EntraGroupId,
    string GroupDisplayName,
    string Role,
    Guid? TeamId);

public sealed record CreateTeamRequest(
    string Name,
    string Description,
    string? EntraGroupId,
    int DefaultSlaKevDays = 7,
    int DefaultSlaCriticalDays = 14,
    int DefaultSlaHighDays = 30,
    int DefaultSlaMediumDays = 60,
    int DefaultSlaLowDays = 90,
    string? NotificationEmails = null);

public sealed record AzureDevOpsOrgDto(
    Guid Id,
    string Name,
    string OrganizationUrl,
    string AuthType,
    bool HasSecret,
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
    string Provider = "AzureDevOps");

public sealed record UpsertAzureDevOpsOrgRequest(
    string Name,
    string OrganizationUrl,
    string AuthType,
    string? Secret,
    string TenantId,
    string ClientId,
    string IncludeProjectsFilter,
    string ExcludeProjectsFilter,
    string IncludeReposFilter,
    string ExcludeReposFilter,
    string TagFilter,
    int PollIntervalMinutes,
    bool IsEnabled,
    string? Provider = null);

public sealed record ThreatIntelFeedDto(
    Guid Id,
    string ProviderKey,
    string DisplayName,
    string FeedType,
    string EndpointUrl,
    bool HasApiKey,
    int SyncIntervalMinutes,
    bool IsEnabled,
    DateTimeOffset? LastSyncedAt,
    int LastRecordCount,
    string? LastError,
    string ConfigJson,
    DateTimeOffset UpdatedAt);

public sealed record UpsertThreatIntelFeedRequest(
    string ProviderKey,
    string DisplayName,
    string FeedType,
    string EndpointUrl,
    string? ApiKey,
    int SyncIntervalMinutes,
    bool IsEnabled,
    string? ConfigJson);

public sealed record TicketingConnectorDto(
    Guid Id,
    string Provider,
    string Name,
    string BaseUrl,
    string AuthType,
    string Username,
    bool HasSecret,
    bool HasWebhookSecret,
    string ConfigJson,
    bool IsEnabled,
    DateTimeOffset? LastSyncedAt,
    DateTimeOffset CreatedAt);

public sealed record UpsertTicketingConnectorRequest(
    string Provider,
    string Name,
    string BaseUrl,
    string AuthType,
    string Username,
    string? Secret,
    string? WebhookSecret,
    string ConfigJson,
    bool IsEnabled);

public sealed record CreateTicketRequest(
    Guid ConnectorId,
    Guid? FindingId,
    Guid? ReportId,
    string? SummaryOverride,
    string? DescriptionOverride);

public sealed record CreateAutoTicketRuleRequest(
    string Name,
    Guid ConnectorId,
    bool TriggerOnKev,
    bool TriggerOnPwnWatch,
    string MinSeverity,
    Guid? TeamId,
    bool IsEnabled);

public sealed record NotificationChannelDto(
    Guid Id,
    string ChannelType,
    string Name,
    string EndpointOrHost,
    bool HasSecret,
    string ConfigJson,
    bool NotifyOnAssignment,
    bool NotifyOnKev,
    bool NotifyOnSlaBreach,
    bool IsEnabled,
    DateTimeOffset CreatedAt);

public sealed record UpsertNotificationChannelRequest(
    string ChannelType,
    string Name,
    string EndpointOrHost,
    string? Secret,
    string ConfigJson,
    bool NotifyOnAssignment,
    bool NotifyOnKev,
    bool NotifyOnSlaBreach,
    bool IsEnabled);

public sealed record ApiErrorResponse(string Error, string? Details = null);
public sealed record OperationStatusResponse(string Status, string Message, Guid? Id = null);

// =============================================================================
// Project Access Isolation DTOs
// =============================================================================

public sealed record ProjectSummaryDto(
    Guid OrgId,
    string OrgName,
    string ProjectName,
    int RepositoryCount,
    int OpenFindingsCount,
    int GrantCount,
    IReadOnlyList<ProjectAccessGrantRecord> Grants);

public sealed record CreateProjectAccessGrantRequest(
    Guid OrgId,
    string ProjectName,
    string PrincipalType,
    string PrincipalId,
    string PrincipalDisplayName,
    string AccessLevel);

// =============================================================================
// Azure Communication Services Email & Custom Templates DTOs
// =============================================================================

public sealed record AcsEmailSettingsDto(
    string EndpointUrl,
    bool HasAccessKey,
    string SenderAddress,
    string SenderDisplayName,
    bool IsEnabled,
    bool NagEnabled,
    int NagIntervalHours,
    bool NagOverdueOnly,
    int NagKevIntervalHours,
    string DefaultEscalationEmails,
    DateTimeOffset UpdatedAt);

public sealed record UpdateAcsEmailSettingsRequest(
    string? ConnectionString,
    string? EndpointUrl,
    string? AccessKey,
    string SenderAddress,
    string SenderDisplayName,
    bool IsEnabled,
    bool NagEnabled,
    int NagIntervalHours,
    bool NagOverdueOnly,
    int NagKevIntervalHours,
    string DefaultEscalationEmails);

public sealed record UpsertEmailTemplateRequest(
    Guid? Id,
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
    bool IsDefault);

public sealed record EmailTemplatePreviewRequest(
    string SubjectTemplate,
    string HeaderTitle,
    string BodyHtmlTemplate,
    string FooterText,
    string PrimaryColor,
    string AccentColor,
    string BackgroundColor,
    string LogoUrl,
    string Tone);

public sealed record EmailTemplatePreviewResponse(string RenderedSubject, string RenderedHtml);

public sealed record SendEmailNudgeRequest(
    Guid? TeamId,
    Guid? ReportId,
    Guid? FindingId,
    string? TemplateSlug,
    string? OverrideRecipients,
    string? CustomNote);

// =============================================================================
// Scheduler, CVE sources and MTTR settings
// =============================================================================

public sealed record ScheduledJobDto(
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
    DateTimeOffset UpdatedAt,
    IReadOnlyList<DateTimeOffset> UpcomingRuns);

public sealed record UpdateScheduleRequest(string CronExpression, string? TimeZone, bool IsEnabled);

public sealed record SchedulePreviewRequest(string CronExpression, string? TimeZone, string? JobType);

public sealed record SchedulePreviewResponse(bool Valid, string? Error, IReadOnlyList<DateTimeOffset> UpcomingRuns);

public sealed record UpsertCveSourceRequest(
    string ProviderKey,
    string DisplayName,
    string EndpointUrl,
    string? ApiKey,
    bool IsEnabled,
    string CronExpression,
    string? TimeZone,
    string? MappingJson);

public sealed record CveSourceTestResponse(
    bool Ok,
    string Message,
    int Count,
    IReadOnlyList<CveSourceSampleDto> Sample);

public sealed record CveSourceSampleDto(string CveId, string Title, string Severity, double? Cvss, DateTimeOffset? PublishedAt, bool KnownExploited);

public sealed record MttrSettingsDto(
    string StartMode,
    string Description,
    IReadOnlyList<MttrModeOptionDto> Options,
    string VerificationPolicy = "RescanOrAdmin",
    IReadOnlyList<MttrModeOptionDto>? VerificationOptions = null,
    int ReviewWindowHours = 72);

public sealed record MttrModeOptionDto(string Value, string Label, string Description);

public sealed record UpdateMttrSettingsRequest(string? StartMode, string? VerificationPolicy = null, int? ReviewWindowHours = null);

public sealed record VerifyResolutionRequest(bool Approve, string? Note);

// =============================================================================
// Enterprise controls: audit chain, SIEM, sessions, API tokens, VEX
// =============================================================================

public sealed record AuditLogPageDto(IReadOnlyList<AuditLogRecord> Items, long? NextBeforeId);

public sealed record AuditCheckpointDto(long Id, long LastEntryId, string HeadHash, long EntryCount, string KeyId, DateTimeOffset CreatedAt);

public sealed record AuditIntegrityDto(
    bool Valid,
    long EntriesChecked,
    long? HeadEntryId,
    string? HeadHash,
    long? BrokenAtEntryId,
    string? Problem,
    int CheckpointsChecked,
    AuditCheckpointDto? LatestCheckpoint,
    DateTimeOffset VerifiedAt);

public sealed record SiemDestinationDto(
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
    bool HasSecret,
    bool IsEnabled,
    long CursorAuditId,
    long EventsDelivered,
    long PendingEvents,
    DateTimeOffset? LastDeliveryAt,
    string? LastError,
    DateTimeOffset CreatedAt);

public sealed record UpsertSiemDestinationRequest(
    string Name,
    string Kind,
    string EndpointUrl,
    string AuthMode,
    string? AzureCloud,
    string? TenantId,
    string? ClientId,
    string? DcrImmutableId,
    string? StreamName,
    string? SplunkIndex,
    string? SplunkSourceType,
    string? Secret,
    bool IsEnabled,
    /// <summary>On create: "Now" (only new events, default) or "Beginning" (replay the whole audit log).</summary>
    string? StartFrom = null);

public sealed record SiemTestResultDto(bool Success, string Message, string? TokenSource);

public sealed record ActiveSessionDto(
    Guid Id,
    Guid UserId,
    string Email,
    string DisplayName,
    string? AuthMethod,
    string? IpAddress,
    string? UserAgent,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastSeenAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset IdleExpiresAt,
    bool IsCurrent);

public sealed record SessionPolicyDto(int IdleTimeoutMinutes, int MaxConcurrentSessions, int AbsoluteLifetimeHours);

public sealed record UpdateSessionPolicyRequest(int? IdleTimeoutMinutes, int? MaxConcurrentSessions);

public sealed record ApiTokenDto(
    Guid Id,
    string Name,
    string TokenPrefix,
    Guid UserId,
    string OwnerEmail,
    string Role,
    IReadOnlyList<Guid> TeamIds,
    string CreatedBy,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? LastUsedAt,
    DateTimeOffset? RevokedAt,
    string? RevokedBy,
    string State);

public sealed record CreateApiTokenRequest(string Name, string Role, IReadOnlyList<Guid>? TeamIds, int ExpiresInDays);

/// <summary>The only time the raw token is returned.</summary>
public sealed record CreateApiTokenResponse(ApiTokenDto Token, string Secret);

public sealed record FindingVexDto(string? Justification, string? ImpactStatement, string UpdatedBy, DateTimeOffset UpdatedAt);

public sealed record UpdateFindingVexRequest(string? Justification, string? ImpactStatement);
