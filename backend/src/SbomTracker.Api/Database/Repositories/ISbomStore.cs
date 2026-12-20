using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public interface ISbomStore
{
    // Users & Sessions
    Task<UserRecord> UpsertUserAsync(string entraOid, string email, string displayName, CancellationToken ct = default);
    Task<UserRecord?> GetUserByIdAsync(Guid id, CancellationToken ct = default);
    Task<IReadOnlyList<UserRecord>> ListUsersAsync(CancellationToken ct = default);
    Task<UserSessionRecord> CreateSessionAsync(UserSessionRecord session, CancellationToken ct = default);
    Task<(UserSessionRecord Session, UserRecord User)?> GetSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default);
    Task DeleteSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default);
    Task PurgeExpiredSessionsAsync(CancellationToken ct = default);
    /// <summary>Records activity on a session (sliding idle timeout).</summary>
    Task TouchSessionAsync(Guid sessionId, DateTimeOffset at, CancellationToken ct = default);
    Task<IReadOnlyList<(UserSessionRecord Session, UserRecord User)>> ListActiveSessionsAsync(CancellationToken ct = default);
    Task<UserSessionRecord?> GetSessionByIdAsync(Guid sessionId, CancellationToken ct = default);
    Task DeleteSessionByIdAsync(Guid sessionId, CancellationToken ct = default);
    /// <summary>Deletes every session of a user; returns how many were removed.</summary>
    Task<int> DeleteSessionsForUserAsync(Guid userId, CancellationToken ct = default);
    /// <summary>Keeps the newest <paramref name="keep"/> sessions of a user and deletes the rest; returns how many were removed.</summary>
    Task<int> TrimUserSessionsAsync(Guid userId, int keep, CancellationToken ct = default);

    // SAML & Group Role Mappings
    Task<SamlSettingsRecord> GetSamlSettingsAsync(CancellationToken ct = default);
    Task<SamlSettingsRecord> SaveSamlSettingsAsync(SamlSettingsRecord settings, CancellationToken ct = default);
    Task StoreSamlAuthnRequestAsync(string requestId, string? relayState, DateTimeOffset expiresAt, CancellationToken ct = default);
    Task<(bool Found, string? RelayState)> ConsumeSamlAuthnRequestAsync(string requestId, CancellationToken ct = default);
    /// <summary>Records a SAML assertion ID; returns false if it was already used (replay).</summary>
    Task<bool> TryConsumeSamlAssertionIdAsync(string assertionId, DateTimeOffset expiresAt, CancellationToken ct = default);
    Task<IReadOnlyList<EntraGroupRoleMappingRecord>> ListGroupMappingsAsync(CancellationToken ct = default);
    Task<EntraGroupRoleMappingRecord> CreateGroupMappingAsync(string entraGroupId, string displayName, string role, Guid? teamId, CancellationToken ct = default);
    Task DeleteGroupMappingAsync(Guid id, CancellationToken ct = default);

    // Teams
    Task<IReadOnlyList<TeamRecord>> ListTeamsAsync(CancellationToken ct = default);
    Task<TeamRecord?> GetTeamByIdAsync(Guid id, CancellationToken ct = default);
    Task<TeamRecord> UpsertTeamAsync(TeamRecord team, CancellationToken ct = default);
    Task DeleteTeamAsync(Guid id, CancellationToken ct = default);

    // Azure DevOps Orgs & Repositories
    Task<IReadOnlyList<AzureDevOpsOrgRecord>> ListAzureDevOpsOrgsAsync(CancellationToken ct = default);
    Task<AzureDevOpsOrgRecord?> GetAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default);
    Task<AzureDevOpsOrgRecord> UpsertAzureDevOpsOrgAsync(AzureDevOpsOrgRecord org, CancellationToken ct = default);
    Task UpdateOrgPollStatusAsync(Guid orgId, DateTimeOffset polledAt, string? lastError, CancellationToken ct = default);
    Task DeleteAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default);

    Task<IReadOnlyList<RepositoryRecord>> ListRepositoriesAsync(CancellationToken ct = default);
    Task<RepositoryRecord?> GetRepositoryByIdAsync(Guid id, CancellationToken ct = default);
    Task<RepositoryRecord> UpsertRepositoryAsync(RepositoryRecord repo, CancellationToken ct = default);
    Task UpdateRepositoryScanStateAsync(Guid repoId, string? commitSha, DateTimeOffset scannedAt, string status, CancellationToken ct = default);
    Task UpdateRepositorySettingsAsync(Guid repoId, Guid? defaultTeamId, bool? isEnabled, CancellationToken ct = default);

    // Scan Jobs & Logs
    Task<ScanJobRecord> CreateScanJobAsync(ScanJobRecord job, CancellationToken ct = default);
    Task<ScanJobRecord?> GetScanJobAsync(Guid id, CancellationToken ct = default);
    Task<IReadOnlyList<ScanJobRecord>> ListScanJobsAsync(Guid? repositoryId = null, int limit = 50, CancellationToken ct = default);
    Task UpdateScanJobAsync(ScanJobRecord job, CancellationToken ct = default);
    Task AppendScanJobLogAsync(Guid jobId, string level, string message, CancellationToken ct = default);
    Task<IReadOnlyList<ScanJobLogRecord>> ListScanJobLogsAsync(Guid jobId, CancellationToken ct = default);

    // SBOM Snapshots, Components & Diffs
    Task<SbomSnapshotRecord> CreateSnapshotAsync(
        SbomSnapshotRecord snapshot,
        IReadOnlyList<SbomComponentRecord> components,
        IReadOnlyList<SbomDiffRecord> diffs,
        CancellationToken ct = default);
    Task<SbomSnapshotRecord?> GetSnapshotByIdAsync(Guid id, CancellationToken ct = default);
    Task<SbomSnapshotRecord?> GetLatestSnapshotForRepoAsync(Guid repoId, CancellationToken ct = default);
    Task<IReadOnlyList<SbomSnapshotRecord>> ListSnapshotsForRepoAsync(Guid repoId, int limit = 20, CancellationToken ct = default);
    Task<IReadOnlyList<SbomComponentRecord>> ListComponentsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default);
    Task<IReadOnlyList<SbomDiffRecord>> ListDiffsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default);

    // Threat Intel
    Task<IReadOnlyList<ThreatIntelFeedRecord>> ListThreatIntelFeedsAsync(CancellationToken ct = default);
    Task<ThreatIntelFeedRecord?> GetThreatIntelFeedByKeyAsync(string providerKey, CancellationToken ct = default);
    Task<ThreatIntelFeedRecord> UpsertThreatIntelFeedAsync(ThreatIntelFeedRecord feed, CancellationToken ct = default);
    Task DeleteThreatIntelFeedAsync(string providerKey, CancellationToken ct = default);

    // Scheduler (Settings → Schedules)
    Task<IReadOnlyList<ScheduledJobRecord>> ListScheduledJobsAsync(CancellationToken ct = default);
    Task<ScheduledJobRecord?> GetScheduledJobAsync(string key, CancellationToken ct = default);
    /// <summary>Creates the job if missing; otherwise updates name/type/target only (keeps the admin's schedule).</summary>
    Task EnsureScheduledJobAsync(ScheduledJobRecord job, CancellationToken ct = default);
    Task UpdateScheduledJobScheduleAsync(string key, string cron, string timeZone, bool isEnabled, DateTimeOffset? nextRunAt, string updatedBy, CancellationToken ct = default);
    Task DeleteScheduledJobAsync(string key, CancellationToken ct = default);
    Task RequestScheduledJobRunAsync(string key, string requestedBy, CancellationToken ct = default);
    /// <summary>Atomically leases a job that is due (or has a run requested). Returns null if another instance holds it.</summary>
    Task<ScheduledJobRecord?> TryClaimScheduledJobAsync(string key, string instanceId, DateTimeOffset now, TimeSpan lease, CancellationToken ct = default);
    Task<long> StartJobRunAsync(string key, string trigger, string triggeredBy, CancellationToken ct = default);
    Task CompleteJobRunAsync(long runId, string key, string status, string? message, int durationMs, DateTimeOffset? nextRunAt, CancellationToken ct = default);
    Task<IReadOnlyList<JobRunRecord>> ListJobRunsAsync(string? key, int limit, CancellationToken ct = default);

    // App settings
    Task<string?> GetAppSettingAsync(string key, CancellationToken ct = default);
    Task SetAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default);
    /// <summary>Inserts only if the key doesn't exist; returns false when it already did.</summary>
    Task<bool> TryAddAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default);
    Task UpdateFeedSyncStatusAsync(Guid feedId, DateTimeOffset syncedAt, int recordCount, string? error, CancellationToken ct = default);
    Task UpsertThreatIntelEntriesAsync(IReadOnlyList<ThreatIntelEntryRecord> entries, CancellationToken ct = default);
    Task<IReadOnlyList<ThreatIntelEntryRecord>> GetThreatIntelByCvesAsync(IReadOnlyList<string> cveIds, CancellationToken ct = default);
    Task<IReadOnlyList<ThreatIntelEntryRecord>> ListAllThreatIntelEntriesAsync(CancellationToken ct = default);

    // Vulnerability Findings
    Task<IReadOnlyList<VulnerabilityFindingRecord>> ListFindingsAsync(CancellationToken ct = default);
    Task<VulnerabilityFindingRecord?> GetFindingByIdAsync(Guid id, CancellationToken ct = default);
    Task<VulnerabilityFindingRecord> UpsertFindingAsync(VulnerabilityFindingRecord finding, CancellationToken ct = default);
    Task UpdateFindingAsync(VulnerabilityFindingRecord finding, CancellationToken ct = default);
    /// <summary>Writes only threat-intel/priority columns (and SLA), never status, team, owner or risk fields.</summary>
    Task UpdateFindingIntelAsync(VulnerabilityFindingRecord finding, CancellationToken ct = default);
    /// <summary>Moves a repository's findings from its old default team to the new one (open and closed).</summary>
    Task ReassignRepositoryFindingsTeamAsync(Guid repoId, Guid? fromTeamId, Guid? toTeamId, CancellationToken ct = default);

    // SBOM Reports, Comments & Audit Logs
    Task<IReadOnlyList<SbomReportRecord>> ListReportsAsync(CancellationToken ct = default);
    Task<SbomReportRecord?> GetReportByIdAsync(Guid id, CancellationToken ct = default);
    Task<SbomReportRecord> CreateReportAsync(SbomReportRecord report, IReadOnlyList<Guid> findingIds, CancellationToken ct = default);
    Task UpdateReportAsync(SbomReportRecord report, CancellationToken ct = default);
    Task<IReadOnlyList<Guid>> ListReportFindingIdsAsync(Guid reportId, CancellationToken ct = default);

    Task<FindingCommentRecord> AddCommentAsync(FindingCommentRecord comment, CancellationToken ct = default);
    Task<IReadOnlyList<FindingCommentRecord>> ListCommentsAsync(Guid? findingId, Guid? reportId, CancellationToken ct = default);

    Task AddAuditLogAsync(Guid? actorId, string actorEmail, string action, string entityType, string entityId, string detailsJson, CancellationToken ct = default);
    Task<IReadOnlyList<AuditLogRecord>> ListAuditLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default);
    /// <summary>Filtered, newest-first page of the audit log (Settings → Audit log, export).</summary>
    Task<IReadOnlyList<AuditLogRecord>> SearchAuditLogsAsync(AuditLogQuery query, CancellationToken ct = default);
    /// <summary>Oldest-first page of entries with id &gt; <paramref name="afterId"/> (chain verification, SIEM forwarding).</summary>
    Task<IReadOnlyList<AuditLogRecord>> ReadAuditChainAsync(long afterId, int limit, CancellationToken ct = default);
    Task<(long LastId, string Hash, long Count)?> GetAuditHeadAsync(CancellationToken ct = default);
    Task<AuditCheckpointRecord> AddAuditCheckpointAsync(AuditCheckpointRecord checkpoint, CancellationToken ct = default);
    /// <summary>Newest first.</summary>
    Task<IReadOnlyList<AuditCheckpointRecord>> ListAuditCheckpointsAsync(int limit, CancellationToken ct = default);

    // SIEM destinations
    Task<IReadOnlyList<SiemDestinationRecord>> ListSiemDestinationsAsync(CancellationToken ct = default);
    Task<SiemDestinationRecord?> GetSiemDestinationAsync(Guid id, CancellationToken ct = default);
    Task<SiemDestinationRecord> UpsertSiemDestinationAsync(SiemDestinationRecord destination, CancellationToken ct = default);
    Task DeleteSiemDestinationAsync(Guid id, CancellationToken ct = default);
    /// <summary>Advances the delivery cursor (only forwards) and records the outcome.</summary>
    Task RecordSiemDeliveryAsync(Guid id, long cursorAuditId, int delivered, string? error, CancellationToken ct = default);

    // API tokens
    Task<ApiTokenRecord> CreateApiTokenAsync(ApiTokenRecord token, CancellationToken ct = default);
    Task<IReadOnlyList<ApiTokenRecord>> ListApiTokensAsync(CancellationToken ct = default);
    Task<(ApiTokenRecord Token, UserRecord User)?> GetApiTokenByHashAsync(string tokenHash, CancellationToken ct = default);
    Task RevokeApiTokenAsync(Guid id, string revokedBy, CancellationToken ct = default);
    Task TouchApiTokenAsync(Guid id, DateTimeOffset at, CancellationToken ct = default);

    // VEX statements
    Task<FindingVexRecord?> GetFindingVexAsync(Guid findingId, CancellationToken ct = default);
    Task<IReadOnlyList<FindingVexRecord>> ListFindingVexAsync(CancellationToken ct = default);
    Task UpsertFindingVexAsync(FindingVexRecord vex, CancellationToken ct = default);

    // Ticketing & Notifications
    Task<IReadOnlyList<TicketingConnectorRecord>> ListTicketingConnectorsAsync(CancellationToken ct = default);
    Task<TicketingConnectorRecord?> GetTicketingConnectorAsync(Guid id, CancellationToken ct = default);
    Task<TicketingConnectorRecord> UpsertTicketingConnectorAsync(TicketingConnectorRecord connector, CancellationToken ct = default);
    Task DeleteTicketingConnectorAsync(Guid id, CancellationToken ct = default);

    Task<IReadOnlyList<LinkedTicketRecord>> ListLinkedTicketsAsync(Guid? findingId = null, Guid? reportId = null, CancellationToken ct = default);
    Task<LinkedTicketRecord?> FindLinkedTicketByExternalIdAsync(Guid connectorId, string externalId, CancellationToken ct = default);
    Task<LinkedTicketRecord> CreateLinkedTicketAsync(LinkedTicketRecord ticket, CancellationToken ct = default);
    Task UpdateLinkedTicketStatusAsync(Guid ticketId, string externalStatus, DateTimeOffset syncedAt, CancellationToken ct = default);

    Task<IReadOnlyList<AutoTicketRuleRecord>> ListAutoTicketRulesAsync(CancellationToken ct = default);
    Task<AutoTicketRuleRecord> CreateAutoTicketRuleAsync(AutoTicketRuleRecord rule, CancellationToken ct = default);
    Task DeleteAutoTicketRuleAsync(Guid id, CancellationToken ct = default);

    Task<IReadOnlyList<NotificationChannelRecord>> ListNotificationChannelsAsync(CancellationToken ct = default);
    Task<NotificationChannelRecord> UpsertNotificationChannelAsync(NotificationChannelRecord channel, CancellationToken ct = default);
    Task DeleteNotificationChannelAsync(Guid id, CancellationToken ct = default);

    // Project-Level Access Grants
    Task<IReadOnlyList<ProjectAccessGrantRecord>> ListProjectAccessGrantsAsync(CancellationToken ct = default);
    Task<ProjectAccessGrantRecord> CreateProjectAccessGrantAsync(ProjectAccessGrantRecord grant, CancellationToken ct = default);
    Task DeleteProjectAccessGrantAsync(Guid id, CancellationToken ct = default);

    // Azure Communication Services Email, Templates & Dispatch Logs
    Task<AcsEmailSettingsRecord> GetAcsEmailSettingsAsync(CancellationToken ct = default);
    Task<AcsEmailSettingsRecord> SaveAcsEmailSettingsAsync(AcsEmailSettingsRecord settings, CancellationToken ct = default);
    Task<IReadOnlyList<EmailTemplateRecord>> ListEmailTemplatesAsync(CancellationToken ct = default);
    Task<EmailTemplateRecord?> GetEmailTemplateBySlugAsync(string slug, CancellationToken ct = default);
    Task<EmailTemplateRecord> UpsertEmailTemplateAsync(EmailTemplateRecord template, CancellationToken ct = default);
    Task DeleteEmailTemplateAsync(Guid id, CancellationToken ct = default);
    Task<EmailDispatchLogRecord> AddEmailDispatchLogAsync(EmailDispatchLogRecord log, CancellationToken ct = default);
    Task<IReadOnlyList<EmailDispatchLogRecord>> ListEmailDispatchLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default);
}
