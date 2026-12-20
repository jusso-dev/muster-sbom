export interface DevPersona {
  key: string;
  displayName: string;
  email: string;
  description: string;
  roles: string[];
  entraGroups: string[];
}

export interface AuthConfig {
  samlConfigured: boolean;
  devModeEnabled: boolean;
  samlLoginUrl: string;
  samlMetadataUrl: string;
  devPersonas: DevPersona[];
}

export interface CurrentUser {
  userId: string;
  email: string;
  displayName: string;
  roles: string[];
  teamIds: string[];
  entraGroups: string[];
}

export interface AgingBucket {
  bucket: string;
  count: number;
}

export interface TeamSlaSummary {
  teamId: string;
  teamName: string;
  openFindings: number;
  criticalOpen: number;
  kevOpen: number;
  overdueFindings: number;
  resolvedFindings: number;
  mttrHours?: number | null;
  avgOpenAgeHours: number;
  slaCompliancePercent: number;
  notificationEmails: string;
  awaitingAcknowledgement?: number;
}

export interface EcosystemCount {
  ecosystem: string;
  componentCount: number;
}

export interface ScanJobSummary {
  id: string;
  repositoryId: string;
  repositoryName: string;
  triggerType: string;
  triggeredBy: string;
  status: string;
  commitSha?: string | null;
  attemptCount: number;
  startedAt?: string | null;
  completedAt?: string | null;
  errorMessage?: string | null;
  createdAt: string;
}

export interface DashboardSummary {
  totalRepositories: number;
  scannedRepositories: number;
  totalComponents: number;
  openFindings: number;
  kevFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  pwnWatchHits: number;
  cveNowHits: number;
  overdueFindings: number;
  openReports: number;
  overallMttrHours?: number | null;
  criticalMttrHours?: number | null;
  highMttrHours?: number | null;
  kevMttrHours?: number | null;
  avgOpenAgeHours: number;
  remediatedCount: number;
  remediatedLast30Days: number;
  remediationRatePercent: number;
  outstandingByAge: AgingBucket[];
  teamSlaCompliance: TeamSlaSummary[];
  recentScans: ScanJobSummary[];
  ecosystemBreakdown: EcosystemCount[];
  mttr?: MttrDefinition | null;
}

/** How MTTR is calculated. Shown next to every MTTR figure. */
export interface MttrDefinition {
  startMode: MttrStartMode;
  description: string;
  acknowledgedCount: number;
  awaitingAcknowledgement: number;
  awaitingAverageAgeHours?: number | null;
  verificationPolicy?: VerificationPolicy;
  verifiedFixes?: number;
  awaitingVerification?: number;
  awaitingVerificationOverdue?: number;
  rejectedLast30Days?: number;
  meanTimeToAcknowledgeHours?: number | null;
}

export type VerificationPolicy = 'RescanOrAdmin' | 'RescanOnly' | 'AdminOnly';

export type MttrStartMode = 'EarliestOfDisclosedOrFound' | 'Disclosed' | 'Found';

export interface MttrSettings {
  startMode: MttrStartMode;
  description: string;
  options: { value: MttrStartMode; label: string; description: string }[];
  verificationPolicy: VerificationPolicy;
  verificationOptions: { value: VerificationPolicy; label: string; description: string }[];
  reviewWindowHours: number;
}

export interface ScheduledJob {
  key: string;
  displayName: string;
  jobType: 'RepoPoll' | 'FeedSync' | 'TicketSync' | 'SlaCheck' | 'Nag' | 'WeeklyDigest' | 'SessionPurge';
  target?: string | null;
  cronExpression: string;
  timeZone: string;
  isEnabled: boolean;
  nextRunAt?: string | null;
  lastRunAt?: string | null;
  lastStatus?: string | null;
  lastDurationMs?: number | null;
  lastMessage?: string | null;
  runRequested: boolean;
  updatedBy: string;
  updatedAt: string;
  upcomingRuns: string[];
}

export interface JobRun {
  id: number;
  jobKey: string;
  trigger: string;
  triggeredBy: string;
  startedAt: string;
  finishedAt?: string | null;
  status: string;
  message?: string | null;
}

export interface CveSourceTestResult {
  ok: boolean;
  message: string;
  count: number;
  sample: { cveId: string; title: string; severity: string; cvss?: number | null; publishedAt?: string | null; knownExploited: boolean }[];
}

export interface RepositoryListItem {
  id: string;
  orgId: string;
  orgName: string;
  projectName: string;
  name: string;
  defaultBranch: string;
  remoteUrl: string;
  tags: string[];
  defaultTeamId?: string | null;
  defaultTeamName?: string | null;
  lastScannedCommitSha?: string | null;
  lastScannedAt?: string | null;
  lastScanStatus: string;
  isEnabled: boolean;
  componentCount: number;
  ecosystems: string[];
  openFindingsCount: number;
  kevCount: number;
  criticalCount: number;
}

export interface SbomSnapshotSummary {
  id: string;
  repositoryId: string;
  commitSha: string;
  branch: string;
  scannerName: string;
  componentCount: number;
  ecosystems: string[];
  createdAt: string;
}

export interface RepositoryDetail {
  summary: RepositoryListItem;
  latestSnapshot?: SbomSnapshotSummary | null;
  recentSnapshots: SbomSnapshotSummary[];
  recentJobs: ScanJobSummary[];
}

export interface SbomComponent {
  id: string;
  snapshotId: string;
  purl: string;
  name: string;
  version: string;
  ecosystem: string;
  isDirect: boolean;
  license: string;
  manifestPath: string;
}

export interface SbomDiff {
  id: string;
  snapshotId: string;
  previousSnapshotId?: string | null;
  changeType: 'Added' | 'Removed' | 'Upgraded' | 'Downgraded';
  purl: string;
  name: string;
  ecosystem: string;
  previousVersion?: string | null;
  newVersion?: string | null;
}

export interface LinkedTicket {
  id: string;
  connectorId: string;
  provider: string;
  externalId: string;
  externalKey: string;
  externalUrl: string;
  externalStatus: string;
  findingId?: string | null;
  reportId?: string | null;
  createdBy: string;
  lastSyncedAt?: string | null;
  createdAt: string;
}

export interface FindingListItem {
  id: string;
  repositoryId: string;
  repositoryName: string;
  projectName: string;
  snapshotId: string;
  cveId: string;
  advisoryId: string;
  title: string;
  description: string;
  packagePurl: string;
  packageName: string;
  packageVersion: string;
  ecosystem: string;
  fixedVersion: string;
  isDirect: boolean;
  severity: string;
  cvssScore: number;
  epssScore: number;
  epssPercentile: number;
  isKev: boolean;
  kevDateAdded?: string | null;
  kevDueDate?: string | null;
  kevRansomwareUse: boolean;
  pwnWatchActive: boolean;
  pwnWatchUrl?: string | null;
  cveNowActive: boolean;
  cveNowUrl?: string | null;
  priorityScore: number;
  status: string;
  assignedTeamId?: string | null;
  assignedTeamName?: string | null;
  assignedUserId?: string | null;
  slaDueAt?: string | null;
  isOverdue: boolean;
  riskAcceptanceReason?: string | null;
  riskApprovedBy?: string | null;
  riskExpiresAt?: string | null;
  tickets: LinkedTicket[];
  firstSeenAt: string;
  lastSeenAt: string;
  updatedAt: string;
  disclosedAt?: string | null;
  acknowledgedAt?: string | null;
  acknowledgedBy?: string | null;
  mttrStartAt?: string | null;
  hoursToAcknowledge?: number | null;
  resolutionClaimedAt?: string | null;
  resolutionClaimedBy?: string | null;
  verificationState?: 'Pending' | 'Verified' | 'Rejected' | null;
  verificationMethod?: 'Rescan' | 'AdminConfirmed' | null;
  verifiedAt?: string | null;
  verifiedBy?: string | null;
  verificationNote?: string | null;
  hoursToRemediate?: number | null;
}

export interface PriorityBreakdown {
  totalScore: number;
  severityPoints: number;
  kevPoints: number;
  ransomwarePoints: number;
  pwnWatchPoints: number;
  cveNowPoints: number;
  epssPoints: number;
  directDependencyPoints: number;
}

export interface FindingComment {
  id: string;
  findingId?: string | null;
  reportId?: string | null;
  authorId?: string | null;
  authorName: string;
  body: string;
  createdAt: string;
}

export interface AuditLog {
  id: number;
  actorId?: string | null;
  actorEmail: string;
  action: string;
  entityType: string;
  entityId: string;
  detailsJson: string;
  createdAt: string;
  prevHash?: string | null;
  entryHash?: string | null;
}

export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist';

export interface FindingVex {
  justification: VexJustification | string | null;
  impactStatement: string | null;
  updatedBy: string;
  updatedAt: string;
}

export interface FindingDetail {
  finding: FindingListItem;
  comments: FindingComment[];
  auditTrail: AuditLog[];
  priorityBreakdown: PriorityBreakdown;
  vex?: FindingVex | null;
}

export interface SbomReportListItem {
  id: string;
  title: string;
  repositoryId: string;
  repositoryName: string;
  projectName: string;
  snapshotId: string;
  assignedTeamId: string;
  assignedTeamName: string;
  assignedOwnerId?: string | null;
  assignedBy: string;
  status: string;
  slaDueAt: string;
  isOverdue: boolean;
  notes: string;
  totalFindings: number;
  openFindings: number;
  kevFindings: number;
  criticalFindings: number;
  tickets: LinkedTicket[];
  createdAt: string;
  updatedAt: string;
}

export interface SbomReportDetail {
  summary: SbomReportListItem;
  findings: FindingListItem[];
  comments: FindingComment[];
  auditTrail: AuditLog[];
}

export interface TeamRecord {
  id: string;
  name: string;
  slug: string;
  description: string;
  entraGroupId?: string | null;
  defaultSlaKevDays: number;
  defaultSlaCriticalDays: number;
  defaultSlaHighDays: number;
  defaultSlaMediumDays: number;
  defaultSlaLowDays: number;
  notificationEmails?: string;
}

export interface UserRecord {
  id: string;
  entraOid: string;
  email: string;
  displayName: string;
}

export interface SamlSettings {
  entityId: string;
  acsUrl: string;
  slsUrl: string;
  idpEntityId: string;
  idpSsoUrl: string;
  idpSloUrl: string;
  idpSigningCertPem: string;
  hasSpSigningKey: boolean;
  spSigningCertPem: string;
  groupClaimUri: string;
  graphTenantId: string;
  graphClientId: string;
  hasGraphClientSecret: boolean;
  allowIdpInitiated: boolean;
  updatedAt: string;
}

export interface GroupRoleMapping {
  id: string;
  entraGroupId: string;
  groupDisplayName: string;
  role: string;
  teamId?: string | null;
  createdAt: string;
}

export interface AzureDevOpsOrg {
  id: string;
  provider?: 'AzureDevOps' | 'GitHub';
  name: string;
  organizationUrl: string;
  authType: string;
  hasSecret: boolean;
  tenantId: string;
  clientId: string;
  includeProjectsFilter: string;
  excludeProjectsFilter: string;
  includeReposFilter: string;
  excludeReposFilter: string;
  tagFilter: string;
  pollIntervalMinutes: number;
  isEnabled: boolean;
  lastPolledAt?: string | null;
  lastError?: string | null;
}

export interface ThreatIntelFeed {
  id: string;
  providerKey: string;
  displayName: string;
  feedType: string;
  endpointUrl: string;
  hasApiKey: boolean;
  syncIntervalMinutes: number;
  isEnabled: boolean;
  lastSyncedAt?: string | null;
  lastRecordCount: number;
  lastError?: string | null;
  configJson: string;
}

export interface TicketingConnector {
  id: string;
  provider: string;
  name: string;
  baseUrl: string;
  authType: string;
  username: string;
  hasSecret: boolean;
  hasWebhookSecret: boolean;
  configJson: string;
  isEnabled: boolean;
  lastSyncedAt?: string | null;
}

export interface AutoTicketRule {
  id: string;
  name: string;
  connectorId: string;
  triggerOnKev: boolean;
  triggerOnPwnWatch: boolean;
  minSeverity: string;
  teamId?: string | null;
  isEnabled: boolean;
}

export interface NotificationChannel {
  id: string;
  channelType: string;
  name: string;
  endpointOrHost: string;
  hasSecret: boolean;
  configJson: string;
  notifyOnAssignment: boolean;
  notifyOnKev: boolean;
  notifyOnSlaBreach: boolean;
  isEnabled: boolean;
}

export interface ProjectAccessGrant {
  id: string;
  orgId: string;
  projectName: string;
  principalType: 'User' | 'EntraGroup' | 'Team';
  principalId: string;
  principalDisplayName: string;
  accessLevel: 'Lead' | 'Contributor' | 'ReadOnly';
  createdBy: string;
  createdAt: string;
}

export interface ProjectSummary {
  orgId: string;
  orgName: string;
  projectName: string;
  repositoryCount: number;
  openFindingsCount: number;
  grantCount: number;
  grants: ProjectAccessGrant[];
}

export interface AcsEmailSettings {
  endpointUrl: string;
  hasAccessKey: boolean;
  senderAddress: string;
  senderDisplayName: string;
  isEnabled: boolean;
  nagEnabled: boolean;
  nagIntervalHours: number;
  nagOverdueOnly: boolean;
  nagKevIntervalHours: number;
  defaultEscalationEmails: string;
  updatedAt: string;
}

export interface EmailTemplate {
  id: string;
  slug: string;
  name: string;
  eventType: string;
  subjectTemplate: string;
  headerTitle: string;
  bodyHtmlTemplate: string;
  footerText: string;
  primaryColor: string;
  accentColor: string;
  backgroundColor: string;
  logoUrl: string;
  tone: string;
  isDefault: boolean;
  updatedAt: string;
}

export interface EmailDispatchLog {
  id: number;
  templateSlug: string;
  eventType: string;
  entityType: string;
  entityId: string;
  recipients: string;
  subject: string;
  provider: string;
  externalMessageId?: string | null;
  status: string;
  errorMessage?: string | null;
  sentAt: string;
}

// ---- Tamper-evident audit log ----
export interface AuditLogPage {
  items: AuditLog[];
  nextBeforeId: number | null;
}

export interface AuditLogQuery {
  actor?: string;
  action?: string;
  entityType?: string;
  entityId?: string;
  from?: string;
  to?: string;
  beforeId?: number;
  limit?: number;
}

export interface AuditCheckpoint {
  id: number;
  lastEntryId: number;
  headHash: string;
  entryCount: number;
  keyId: string;
  createdAt: string;
}

export interface AuditIntegrity {
  valid: boolean;
  entriesChecked: number;
  headEntryId: number | null;
  headHash: string | null;
  brokenAtEntryId: number | null;
  problem: string | null;
  checkpointsChecked: number;
  latestCheckpoint: AuditCheckpoint | null;
  verifiedAt: string;
}

// ---- SIEM forwarding ----
export type SiemKind = 'Sentinel' | 'Splunk' | 'Webhook';
export type SiemAuthMode = 'ManagedIdentity' | 'ClientSecret' | 'HecToken' | 'HmacSecret';
export type AzureCloud = 'Public' | 'USGovernment' | 'China';

export interface SiemDestination {
  id: string;
  name: string;
  kind: SiemKind;
  endpointUrl: string;
  authMode: SiemAuthMode;
  azureCloud: AzureCloud;
  tenantId?: string | null;
  clientId?: string | null;
  dcrImmutableId?: string | null;
  streamName?: string | null;
  splunkIndex?: string | null;
  splunkSourceType?: string | null;
  hasSecret: boolean;
  isEnabled: boolean;
  cursorAuditId: number;
  eventsDelivered: number;
  pendingEvents: number;
  lastDeliveryAt?: string | null;
  lastError?: string | null;
  createdAt: string;
}

export interface UpsertSiemDestinationRequest {
  name: string;
  kind: SiemKind;
  endpointUrl: string;
  authMode: SiemAuthMode;
  azureCloud?: AzureCloud;
  tenantId?: string | null;
  clientId?: string | null;
  dcrImmutableId?: string | null;
  streamName?: string | null;
  splunkIndex?: string | null;
  splunkSourceType?: string | null;
  secret?: string | null;
  isEnabled: boolean;
  startFrom?: 'Now' | 'Beginning';
}

export interface SiemTestResult {
  success: boolean;
  message: string;
  tokenSource: string | null;
}

// ---- Session governance ----
export interface ActiveSession {
  id: string;
  userId: string;
  email: string;
  displayName: string;
  authMethod: string;
  ipAddress?: string | null;
  userAgent?: string | null;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  idleExpiresAt?: string | null;
  isCurrent: boolean;
}

export interface SessionPolicy {
  idleTimeoutMinutes: number;
  maxConcurrentSessions: number;
  absoluteLifetimeHours: number;
}

// ---- API tokens ----
export type ApiTokenRole = 'ReadOnly' | 'TeamMember' | 'TeamLead' | 'SecurityAnalyst';

export interface ApiToken {
  id: string;
  name: string;
  tokenPrefix: string;
  userId?: string | null;
  ownerEmail: string;
  role: ApiTokenRole | string;
  teamIds: string[];
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  lastUsedAt?: string | null;
  revokedAt?: string | null;
  revokedBy?: string | null;
  state: 'Active' | 'Expired' | 'Revoked';
}

export interface CreateApiTokenResult {
  token: ApiToken;
  secret: string;
}
