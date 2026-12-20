import type {
  AcsEmailSettings,
  ActiveSession,
  ApiToken,
  ApiTokenRole,
  AuditCheckpoint,
  AuditIntegrity,
  AuditLogPage,
  AuditLogQuery,
  AuthConfig,
  CreateApiTokenResult,
  FindingVex,
  SessionPolicy,
  SiemDestination,
  SiemTestResult,
  UpsertSiemDestinationRequest,
  AutoTicketRule,
  AzureDevOpsOrg,
  CveSourceTestResult,
  JobRun,
  MttrSettings,
  MttrStartMode,
  VerificationPolicy,
  ScheduledJob,
  CurrentUser,
  DashboardSummary,
  EmailDispatchLog,
  EmailTemplate,
  FindingComment,
  FindingDetail,
  FindingListItem,
  GroupRoleMapping,
  LinkedTicket,
  NotificationChannel,
  ProjectAccessGrant,
  ProjectSummary,
  RepositoryDetail,
  RepositoryListItem,
  SamlSettings,
  SbomComponent,
  SbomDiff,
  SbomReportDetail,
  SbomReportListItem,
  TeamRecord,
  ThreatIntelFeed,
  TicketingConnector,
  UserRecord,
} from './types';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const err = (await resp.json()) as { error?: string; details?: string };
      if (err.error) msg = err.details ? `${err.error}: ${err.details}` : err.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }

  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  }
  const str = qs.toString();
  return str ? `?${str}` : '';
}

export const api = {
  // Auth
  getAuthConfig: () => request<AuthConfig>('/api/auth/config'),
  getMe: () => request<CurrentUser>('/api/auth/me'),
  devLogin: (personaKey: string) =>
    request<CurrentUser>('/api/auth/dev/login', {
      method: 'POST',
      body: JSON.stringify({ personaKey }),
    }),
  logout: () => request<{ status: string; message: string }>('/api/auth/logout', { method: 'POST' }),

  // Dashboard & Inventory
  getDashboard: () => request<DashboardSummary>('/api/dashboard'),
  listRepositories: (params?: { search?: string; ecosystem?: string; teamId?: string }) =>
    request<RepositoryListItem[]>(`/api/repositories${buildQuery(params ?? {})}`),
  getRepository: (id: string) => request<RepositoryDetail>(`/api/repositories/${id}`),
  triggerRepoScan: (id: string, force = true) =>
    request<{ status: string; message: string; id?: string }>(`/api/repositories/${id}/scan`, {
      method: 'POST',
      body: JSON.stringify({ force }),
    }),
  listSnapshotComponents: (snapshotId: string, params?: { search?: string; ecosystem?: string; directOnly?: boolean }) =>
    request<SbomComponent[]>(`/api/snapshots/${snapshotId}/components${buildQuery(params ?? {})}`),
  listSnapshotDiffs: (snapshotId: string) => request<SbomDiff[]>(`/api/snapshots/${snapshotId}/diffs`),
  snapshotExportUrl: (snapshotId: string, format: 'cyclonedx' | 'spdx' | 'csv' | 'html') =>
    `/api/snapshots/${snapshotId}/export?format=${format}`,

  // Findings & Triage
  listFindings: (params?: {
    search?: string;
    severity?: string;
    ecosystem?: string;
    status?: string;
    kevOnly?: boolean;
    pwnWatchOnly?: boolean;
    cveNowOnly?: boolean;
    minEpss?: number;
    teamId?: string;
    repositoryId?: string;
    hasTicket?: boolean;
    verification?: 'Pending' | 'Verified' | 'Rejected';
  }) => request<FindingListItem[]>(`/api/findings${buildQuery(params ?? {})}`),
  verifyResolution: (id: string, approve: boolean, note?: string) =>
    request<{ status: string; message: string }>(`/api/findings/${id}/verify`, {
      method: 'POST',
      body: JSON.stringify({ approve, note: note ?? null }),
    }),
  getFinding: (id: string) => request<FindingDetail>(`/api/findings/${id}`),
  updateFinding: (
    id: string,
    payload: {
      status?: string;
      assignedTeamId?: string | null;
      assignedUserId?: string | null;
      slaDueAt?: string | null;
      riskAcceptanceReason?: string | null;
      riskExpiresAt?: string | null;
    }
  ) =>
    request<{ status: string; message: string }>(`/api/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  bulkTriage: (payload: { findingIds: string[]; status: string; assignedTeamId?: string; note?: string }) =>
    request<{ status: string; message: string }>('/api/findings/bulk-triage', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  addFindingComment: (id: string, body: string) =>
    request<FindingComment>(`/api/findings/${id}/comments`, {
      method: 'POST',
      body: JSON.stringify({ body }),
    }),

  // Assigned Reports
  listReports: (params?: { teamId?: string; status?: string }) =>
    request<SbomReportListItem[]>(`/api/reports${buildQuery(params ?? {})}`),
  getReport: (id: string) => request<SbomReportDetail>(`/api/reports/${id}`),
  createReport: (payload: {
    title: string;
    repositoryId: string;
    snapshotId?: string;
    assignedTeamId: string;
    assignedOwnerId?: string | null;
    slaDueAt?: string | null;
    notes: string;
    findingIds?: string[];
    minSeverity?: string;
    onlyKev: boolean;
    createTicket: boolean;
    ticketConnectorId?: string | null;
  }) =>
    request<{ status: string; message: string; id?: string }>('/api/reports', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateReport: (id: string, payload: { status?: string; notes?: string }) =>
    request<{ status: string; message: string }>(`/api/reports/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  addReportComment: (id: string, body: string) =>
    request<FindingComment>(`/api/reports/${id}/comments`, {
      method: 'POST',
      body: JSON.stringify({ body }),
    }),
  reportExportUrl: (reportId: string, format: 'cyclonedx' | 'spdx' | 'csv' | 'html') =>
    `/api/reports/${reportId}/export?format=${format}`,

  // Tickets
  listActiveTicketingConnectors: () => request<TicketingConnector[]>('/api/ticketing-connectors'),
  createTicket: (payload: {
    connectorId: string;
    findingId?: string;
    reportId?: string;
    summaryOverride?: string;
    descriptionOverride?: string;
  }) =>
    request<LinkedTicket>('/api/tickets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Reference & Admin
  listTeams: () => request<TeamRecord[]>('/api/teams'),
  listUsers: () => request<UserRecord[]>('/api/users'),
  createTeam: (payload: Partial<TeamRecord> & { name: string }) =>
    request<TeamRecord>('/api/admin/teams', { method: 'POST', body: JSON.stringify(payload) }),
  updateTeam: (id: string, payload: Partial<TeamRecord> & { name: string }) =>
    request<TeamRecord>('/api/admin/teams/' + id, { method: 'PUT', body: JSON.stringify(payload) }),
  deleteTeam: (id: string) => request('/api/admin/teams/' + id, { method: 'DELETE' }),

  // Project Access Control
  listAdminProjects: () => request<ProjectSummary[]>('/api/admin/projects'),
  createProjectGrant: (payload: {
    orgId: string;
    projectName: string;
    principalType: string;
    principalId: string;
    principalDisplayName: string;
    accessLevel: string;
  }) => request<ProjectAccessGrant>('/api/admin/project-grants', { method: 'POST', body: JSON.stringify(payload) }),
  deleteProjectGrant: (id: string) => request('/api/admin/project-grants/' + id, { method: 'DELETE' }),

  // ACS Email, Custom Themed Templates & Nudging
  getAcsEmailSettings: () => request<AcsEmailSettings>('/api/admin/acs-email'),
  saveAcsEmailSettings: (payload: Record<string, unknown>) =>
    request<AcsEmailSettings>('/api/admin/acs-email', { method: 'PUT', body: JSON.stringify(payload) }),
  listEmailTemplates: () => request<EmailTemplate[]>('/api/admin/email-templates'),
  saveEmailTemplate: (payload: Record<string, unknown>) =>
    request<EmailTemplate>('/api/admin/email-templates', { method: 'POST', body: JSON.stringify(payload) }),
  deleteEmailTemplate: (id: string) => request('/api/admin/email-templates/' + id, { method: 'DELETE' }),
  previewEmailTemplate: (payload: Record<string, unknown>) =>
    request<{ renderedSubject: string; renderedHtml: string }>('/api/admin/email-templates/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listEmailLogs: () => request<EmailDispatchLog[]>('/api/admin/email-logs'),
  sendEmailNudge: (payload: {
    teamId?: string;
    reportId?: string;
    findingId?: string;
    templateSlug?: string;
    overrideRecipients?: string;
    customNote?: string;
  }) => request<EmailDispatchLog>('/api/emails/nudge', { method: 'POST', body: JSON.stringify(payload) }),

  getSamlSettings: () => request<SamlSettings>('/api/admin/saml'),
  saveSamlSettings: (payload: Record<string, unknown>) =>
    request<SamlSettings>('/api/admin/saml', { method: 'PUT', body: JSON.stringify(payload) }),
  listGroupMappings: () => request<GroupRoleMapping[]>('/api/admin/group-mappings'),
  createGroupMapping: (payload: { entraGroupId: string; groupDisplayName: string; role: string; teamId?: string | null }) =>
    request<GroupRoleMapping>('/api/admin/group-mappings', { method: 'POST', body: JSON.stringify(payload) }),
  deleteGroupMapping: (id: string) => request('/api/admin/group-mappings/' + id, { method: 'DELETE' }),

  listAzDoOrgs: () => request<AzureDevOpsOrg[]>('/api/admin/azdo-orgs'),
  createAzDoOrg: (payload: Record<string, unknown>) =>
    request<AzureDevOpsOrg>('/api/admin/azdo-orgs', { method: 'POST', body: JSON.stringify(payload) }),
  deleteAzDoOrg: (id: string) => request('/api/admin/azdo-orgs/' + id, { method: 'DELETE' }),
  pollAzDoOrg: (id: string, force = false) =>
    request<{ status: string; message: string }>(`/api/admin/azdo-orgs/${id}/poll?force=${force}`, { method: 'POST' }),

  listThreatFeeds: () => request<ThreatIntelFeed[]>('/api/admin/threat-feeds'),

  // Scheduler (Settings → Schedules)
  listSchedules: () => request<ScheduledJob[]>('/api/admin/schedules'),
  updateSchedule: (key: string, payload: { cronExpression: string; timeZone: string; isEnabled: boolean }) =>
    request<ScheduledJob>(`/api/admin/schedules/${encodeURIComponent(key)}`, { method: 'PUT', body: JSON.stringify(payload) }),
  runSchedule: (key: string) =>
    request<{ status: string; message: string }>(`/api/admin/schedules/${encodeURIComponent(key)}/run`, { method: 'POST' }),
  listScheduleRuns: (key: string) => request<JobRun[]>(`/api/admin/schedules/${encodeURIComponent(key)}/runs`),
  previewSchedule: (payload: { cronExpression: string; timeZone: string; jobType?: string }) =>
    request<{ valid: boolean; error?: string | null; upcomingRuns: string[] }>('/api/admin/schedules/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // User-added CVE sources
  saveCveSource: (payload: Record<string, unknown>) =>
    request<{ status: string; message: string }>('/api/admin/cve-sources', { method: 'POST', body: JSON.stringify(payload) }),
  testCveSource: (payload: Record<string, unknown>) =>
    request<CveSourceTestResult>('/api/admin/cve-sources/test', { method: 'POST', body: JSON.stringify(payload) }),
  deleteCveSource: (providerKey: string) =>
    request<{ status: string; message: string }>(`/api/admin/cve-sources/${encodeURIComponent(providerKey)}`, { method: 'DELETE' }),

  // MTTR definition
  getMttrSettings: () => request<MttrSettings>('/api/admin/mttr-settings'),
  updateMttrSettings: (payload: { startMode?: MttrStartMode; verificationPolicy?: VerificationPolicy; reviewWindowHours?: number }) =>
    request<MttrSettings>('/api/admin/mttr-settings', { method: 'PUT', body: JSON.stringify(payload) }),
  upsertThreatFeed: (payload: Record<string, unknown>) =>
    request<ThreatIntelFeed>('/api/admin/threat-feeds', { method: 'POST', body: JSON.stringify(payload) }),
  syncThreatFeed: (providerKey: string) =>
    request<{ status: string; message: string }>(`/api/admin/threat-feeds/${providerKey}/sync`, { method: 'POST' }),

  listAdminConnectors: () => request<TicketingConnector[]>('/api/admin/ticketing-connectors'),
  createTicketingConnector: (payload: Record<string, unknown>) =>
    request<TicketingConnector>('/api/admin/ticketing-connectors', { method: 'POST', body: JSON.stringify(payload) }),
  deleteTicketingConnector: (id: string) => request('/api/admin/ticketing-connectors/' + id, { method: 'DELETE' }),

  listAutoTicketRules: () => request<AutoTicketRule[]>('/api/admin/auto-ticket-rules'),
  createAutoTicketRule: (payload: Record<string, unknown>) =>
    request<AutoTicketRule>('/api/admin/auto-ticket-rules', { method: 'POST', body: JSON.stringify(payload) }),
  deleteAutoTicketRule: (id: string) => request('/api/admin/auto-ticket-rules/' + id, { method: 'DELETE' }),

  listNotificationChannels: () => request<NotificationChannel[]>('/api/admin/notification-channels'),
  createNotificationChannel: (payload: Record<string, unknown>) =>
    request<NotificationChannel>('/api/admin/notification-channels', { method: 'POST', body: JSON.stringify(payload) }),
  deleteNotificationChannel: (id: string) => request('/api/admin/notification-channels/' + id, { method: 'DELETE' }),

  // Tamper-evident audit log
  listAuditLogs: (params?: AuditLogQuery) =>
    request<AuditLogPage>(`/api/admin/audit-logs${buildQuery({ ...(params ?? {}) })}`),
  auditLogExportUrl: (format: 'jsonl' | 'csv', params?: Pick<AuditLogQuery, 'actor' | 'action' | 'entityType' | 'from' | 'to'>) =>
    `/api/admin/audit-logs/export${buildQuery({ format, ...(params ?? {}) })}`,
  verifyAuditChain: () => request<AuditIntegrity>('/api/admin/audit-logs/verify'),
  createAuditCheckpoint: () =>
    request<AuditCheckpoint | { status: string; message: string }>('/api/admin/audit-logs/checkpoint', { method: 'POST' }),

  // SIEM forwarding
  listSiemDestinations: () => request<SiemDestination[]>('/api/admin/siem-destinations'),
  createSiemDestination: (payload: UpsertSiemDestinationRequest) =>
    request<SiemDestination>('/api/admin/siem-destinations', { method: 'POST', body: JSON.stringify(payload) }),
  updateSiemDestination: (id: string, payload: UpsertSiemDestinationRequest) =>
    request<SiemDestination>(`/api/admin/siem-destinations/${id}`, { method: 'PUT', body: JSON.stringify(payload) }),
  deleteSiemDestination: (id: string) => request(`/api/admin/siem-destinations/${id}`, { method: 'DELETE' }),
  testSiemDestination: (id: string) =>
    request<SiemTestResult>(`/api/admin/siem-destinations/${id}/test`, { method: 'POST' }),
  testSiemSettings: (payload: UpsertSiemDestinationRequest) =>
    request<SiemTestResult>('/api/admin/siem-destinations/test', { method: 'POST', body: JSON.stringify(payload) }),
  sendSiemNow: (id: string) =>
    request<{ status: string; message: string }>(`/api/admin/siem-destinations/${id}/send-now`, { method: 'POST' }),

  // Session governance
  listSessions: () => request<ActiveSession[]>('/api/admin/sessions'),
  revokeSession: (id: string) => request(`/api/admin/sessions/${id}`, { method: 'DELETE' }),
  revokeUserSessions: (userId: string) =>
    request<{ status: string; message: string }>(`/api/admin/users/${userId}/revoke-sessions`, { method: 'POST' }),
  getSessionPolicy: () => request<SessionPolicy>('/api/admin/session-policy'),
  updateSessionPolicy: (payload: { idleTimeoutMinutes?: number; maxConcurrentSessions?: number }) =>
    request<SessionPolicy>('/api/admin/session-policy', { method: 'PUT', body: JSON.stringify(payload) }),

  // API tokens
  listApiTokens: () => request<ApiToken[]>('/api/admin/api-tokens'),
  createApiToken: (payload: { name: string; role: ApiTokenRole; teamIds: string[]; expiresInDays: number }) =>
    request<CreateApiTokenResult>('/api/admin/api-tokens', { method: 'POST', body: JSON.stringify(payload) }),
  revokeApiToken: (id: string) =>
    request<{ status: string; message: string }>(`/api/admin/api-tokens/${id}/revoke`, { method: 'POST' }),

  // VEX
  updateFindingVex: (id: string, payload: { justification: string | null; impactStatement: string | null }) =>
    request<FindingVex>(`/api/findings/${id}/vex`, { method: 'PUT', body: JSON.stringify(payload) }),
  repositoryVexUrl: (repoId: string, format: 'openvex' | 'cyclonedx') => `/api/repositories/${repoId}/vex?format=${format}`,
};
