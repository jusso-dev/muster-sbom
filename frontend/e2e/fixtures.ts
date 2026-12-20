import type { Page, Route } from '@playwright/test';

/**
 * Deterministic demo data for e2e tests and README screenshots.
 * Names are fictional (Contoso). No real tenants, repos or people.
 */

const now = new Date('2026-12-19T09:30:00Z');
const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();
const daysAhead = (d: number) => new Date(now.getTime() + d * 86_400_000).toISOString();

export type Persona = 'admin' | 'platform-lead' | 'payments-member';

export const personas = {
  admin: {
    userId: 'u-admin',
    email: 'alex.rivera@contoso.dev',
    displayName: 'Alex Rivera',
    roles: ['SecurityAdmin'],
    teamIds: [],
    entraGroups: ['g-sec-admins'],
  },
  'platform-lead': {
    userId: 'u-lead',
    email: 'priya.nair@contoso.dev',
    displayName: 'Priya Nair',
    roles: ['TeamLead'],
    teamIds: ['t-platform'],
    entraGroups: ['g-platform'],
  },
  'payments-member': {
    userId: 'u-member',
    email: 'sam.okafor@contoso.dev',
    displayName: 'Sam Okafor',
    roles: ['TeamMember'],
    teamIds: ['t-payments'],
    entraGroups: ['g-payments'],
  },
} as const;

export const authConfig = {
  samlConfigured: true,
  devModeEnabled: true,
  samlLoginUrl: '/api/auth/saml/login',
  samlMetadataUrl: '/api/auth/saml/metadata',
  devPersonas: [
    { key: 'security-admin', displayName: 'Alex Rivera', email: personas.admin.email, description: 'Full configuration and all team data', roles: ['SecurityAdmin'], entraGroups: ['g-sec-admins'] },
    { key: 'platform-lead', displayName: 'Priya Nair', email: personas['platform-lead'].email, description: 'Leads Platform Engineering (CorePlatform project only)', roles: ['TeamLead'], entraGroups: ['g-platform'] },
    { key: 'payments-member', displayName: 'Sam Okafor', email: personas['payments-member'].email, description: 'Member of Payments Core (FinTech project only)', roles: ['TeamMember'], entraGroups: ['g-payments'] },
  ],
};

const teams = [
  { id: 't-platform', name: 'Platform Engineering', slug: 'platform', description: 'Edge, gateway and shared services', entraGroupId: 'g-platform', defaultSlaKevDays: 7, defaultSlaCriticalDays: 14, defaultSlaHighDays: 30, defaultSlaMediumDays: 90, defaultSlaLowDays: 180, notificationEmails: 'platform@contoso.dev' },
  { id: 't-payments', name: 'Payments Core', slug: 'payments', description: 'Settlement and ledger services', entraGroupId: 'g-payments', defaultSlaKevDays: 7, defaultSlaCriticalDays: 14, defaultSlaHighDays: 30, defaultSlaMediumDays: 90, defaultSlaLowDays: 180, notificationEmails: 'payments@contoso.dev' },
  { id: 't-data', name: 'Data & ML Platform', slug: 'data-ml', description: 'Fraud scoring and pipelines', entraGroupId: 'g-data', defaultSlaKevDays: 7, defaultSlaCriticalDays: 14, defaultSlaHighDays: 30, defaultSlaMediumDays: 90, defaultSlaLowDays: 180, notificationEmails: 'data-ml@contoso.dev' },
];

const repo = (id: string, project: string, name: string, teamId: string, teamName: string, ecosystems: string[], components: number, open: number, kev: number, crit: number) => ({
  id, orgId: 'org-1', orgName: 'contoso', projectName: project, name, defaultBranch: 'main',
  remoteUrl: `https://dev.azure.com/contoso/${project}/_git/${name}`, tags: [], defaultTeamId: teamId, defaultTeamName: teamName,
  lastScannedCommitSha: '9f2c4e1a7b3d', lastScannedAt: daysAgo(0.2), lastScanStatus: 'Succeeded', isEnabled: true,
  componentCount: components, ecosystems, openFindingsCount: open, kevCount: kev, criticalCount: crit,
});

const repos = [
  repo('r-edge', 'CorePlatform', 'edge-api-gateway', 't-platform', 'Platform Engineering', ['nuget', 'npm', 'golang', 'docker'], 412, 46, 1, 6),
  repo('r-pay', 'FinTech', 'payments-settlement-service', 't-payments', 'Payments Core', ['maven', 'cargo'], 238, 31, 1, 4),
  repo('r-fraud', 'DataScience', 'fraud-scoring-pipeline', 't-data', 'Data & ML Platform', ['pypi', 'composer', 'rubygems'], 197, 28, 2, 3),
];

const finding = (id: string, repoId: string, cve: string, pkg: string, version: string, eco: string, fixed: string, severity: string, cvss: number, epss: number, kev: boolean, priority: number, status: string, teamId: string, teamName: string, firstSeen: number, sla: number, extra: Record<string, unknown> = {}) => {
  const r = repos.find((x) => x.id === repoId)!;
  return {
    id, repositoryId: repoId, repositoryName: r.name, projectName: r.projectName, snapshotId: `s-${repoId}`,
    cveId: cve, advisoryId: `GHSA-${id.slice(-4)}-demo`, title: `${pkg} ${severity.toLowerCase()} vulnerability`,
    description: `Vulnerable ${pkg}@${version}. Upgrade to ${fixed}.`, packagePurl: `pkg:${eco}/${pkg}@${version}`,
    packageName: pkg, packageVersion: version, ecosystem: eco, fixedVersion: fixed, isDirect: true, severity,
    cvssScore: cvss, epssScore: epss, epssPercentile: Math.min(0.999, epss + 0.2), isKev: kev,
    kevDateAdded: kev ? daysAgo(12).slice(0, 10) : null, kevDueDate: kev ? daysAhead(9).slice(0, 10) : null, kevRansomwareUse: false,
    pwnWatchActive: false, pwnWatchUrl: null, cveNowActive: false, cveNowUrl: null, priorityScore: priority, status,
    assignedTeamId: teamId, assignedTeamName: teamName, assignedUserId: null, slaDueAt: daysAhead(sla), isOverdue: sla < 0,
    riskAcceptanceReason: null, riskApprovedBy: null, riskExpiresAt: null, tickets: [],
    firstSeenAt: daysAgo(firstSeen), lastSeenAt: daysAgo(0.2), updatedAt: daysAgo(1),
    disclosedAt: daysAgo(firstSeen + 3), acknowledgedAt: status === 'New' ? null : daysAgo(firstSeen - 0.5),
    acknowledgedBy: status === 'New' ? null : 'priya.nair@contoso.dev', hoursToAcknowledge: status === 'New' ? null : 84,
    ...extra,
  };
};

const allFindings = [
  finding('f-0001', 'r-fraud', 'CVE-2026-48710', 'starlette', '0.37.2', 'pypi', '0.40.0', 'Critical', 9.1, 0.74, true, 66, 'Assigned', 't-data', 'Data & ML Platform', 12, 2, { pwnWatchActive: true }),
  finding('f-0002', 'r-pay', 'CVE-2021-44832', 'log4j-core', '2.17.0', 'maven', '2.17.1', 'Critical', 9.0, 0.979, true, 64, 'InProgress', 't-payments', 'Payments Core', 21, -3),
  finding('f-0003', 'r-edge', 'CVE-2024-21907', 'Newtonsoft.Json', '12.0.3', 'nuget', '13.0.1', 'High', 7.5, 0.31, false, 41, 'New', 't-platform', 'Platform Engineering', 4, 26, { cveNowActive: true }),
  finding('f-0004', 'r-edge', 'CVE-2024-24790', 'golang.org/x/net', '0.17.0', 'golang', '0.23.0', 'Critical', 9.8, 0.12, false, 48, 'Assigned', 't-platform', 'Platform Engineering', 9, 5),
  finding('f-0005', 'r-edge', 'CVE-2024-29041', 'express', '4.18.2', 'npm', '4.19.2', 'Medium', 6.1, 0.04, false, 22, 'New', 't-platform', 'Platform Engineering', 3, 87),
  finding('f-0006', 'r-pay', 'CVE-2024-24576', 'tokio', '1.28.0', 'cargo', '1.38.1', 'High', 7.3, 0.08, false, 33, 'Assigned', 't-payments', 'Payments Core', 15, 15),
  finding('f-0007', 'r-fraud', 'CVE-2024-35195', 'requests', '2.31.0', 'pypi', '2.32.0', 'Medium', 5.6, 0.02, false, 19, 'Mitigated', 't-data', 'Data & ML Platform', 30, 60, {
    resolutionClaimedAt: daysAgo(2), resolutionClaimedBy: 'dev@contoso.dev', verificationState: 'Pending',
    verificationNote: "Mitigation claimed: needs confirmation from the security team (a scan can't prove a mitigation).",
  }),
  finding('f-0008', 'r-edge', 'CVE-2023-45857', 'axios', '1.5.0', 'npm', '1.6.0', 'Medium', 6.5, 0.05, false, 24, 'Resolved', 't-platform', 'Platform Engineering', 20, 40, {
    resolutionClaimedAt: daysAgo(6), resolutionClaimedBy: 'priya.nair@contoso.dev', verificationState: 'Verified', verificationMethod: 'Rescan',
    verifiedAt: daysAgo(5.8), verifiedBy: 'scan:9f2c4e1a', verificationNote: 'Scan of commit 9f2c4e1a no longer detects axios@1.5.0.', hoursToRemediate: 17 * 24,
  }),
];

function visibleTeams(p: Persona) {
  return p === 'admin' ? teams : teams.filter((t) => (personas[p].teamIds as readonly string[]).includes(t.id));
}
function visibleRepos(p: Persona) {
  const ids = visibleTeams(p).map((t) => t.id);
  return repos.filter((r) => ids.includes(r.defaultTeamId));
}
// Per-page state changes (verify/reject) so tests stay independent.
let overrides: Record<string, Record<string, unknown>> = {};

function visibleFindings(p: Persona) {
  const ids = visibleRepos(p).map((r) => r.id);
  return allFindings.filter((f) => ids.includes(f.repositoryId)).map((f) => ({ ...f, ...(overrides[f.id] ?? {}) }));
}

function dashboard(p: Persona) {
  const fs = visibleFindings(p);
  const rs = visibleRepos(p);
  const ts = visibleTeams(p);
  const teamRow = (t: (typeof teams)[number], i: number) => {
    const tf = fs.filter((f) => f.assignedTeamId === t.id);
    return {
      teamId: t.id, teamName: t.name, openFindings: tf.length * 6 + 4, criticalOpen: tf.filter((f) => f.severity === 'Critical').length,
      kevOpen: tf.filter((f) => f.isKev).length, overdueFindings: tf.filter((f) => f.isOverdue).length, resolvedFindings: 18 + i * 7,
      mttrHours: [16.5, 52, 31.2][i % 3], avgOpenAgeHours: [96, 210, 140][i % 3], slaCompliancePercent: [95, 72, 88][i % 3], notificationEmails: t.notificationEmails,
    };
  };
  return {
    totalRepositories: p === 'admin' ? 12 : rs.length + 1, scannedRepositories: p === 'admin' ? 10 : rs.length,
    totalComponents: rs.reduce((a, r) => a + r.componentCount, 0), openFindings: rs.reduce((a, r) => a + r.openFindingsCount, 0),
    kevFindings: fs.filter((f) => f.isKev).length, criticalFindings: rs.reduce((a, r) => a + r.criticalCount, 0), highFindings: 38,
    mediumFindings: 44, lowFindings: 9, pwnWatchHits: fs.filter((f) => f.pwnWatchActive).length, cveNowHits: fs.filter((f) => f.cveNowActive).length,
    overdueFindings: fs.filter((f) => f.isOverdue).length, openReports: p === 'admin' ? 5 : 2,
    overallMttrHours: 33.4, criticalMttrHours: 21.8, highMttrHours: 49.0, kevMttrHours: 16.5, avgOpenAgeHours: 148,
    remediatedCount: 64, remediatedLast30Days: 23, remediationRatePercent: 61,
    mttr: {
      startMode: 'EarliestOfDisclosedOrFound',
      description: 'MTTR is measured from the earlier of public disclosure or first detection by a Muster scan to when the team marked the finding resolved. A fix only counts once a later scan no longer detects it, or the security team confirms it.',
      acknowledgedCount: 58, awaitingAcknowledgement: 7, awaitingAverageAgeHours: 31.5,
      verificationPolicy: 'RescanOrAdmin', verifiedFixes: 41, awaitingVerification: 2, awaitingVerificationOverdue: 1, rejectedLast30Days: 3,
      meanTimeToAcknowledgeHours: 19.2,
    },
    outstandingByAge: [{ bucket: '0-7 days', count: 22 }, { bucket: '7-30 days', count: 41 }, { bucket: '30-90 days', count: 29 }, { bucket: '> 90 days', count: 13 }],
    teamSlaCompliance: ts.map(teamRow),
    recentScans: rs.map((r, i) => ({ id: `j-${r.id}`, repositoryId: r.id, repositoryName: `${r.projectName}/${r.name}`, triggerType: i === 0 ? 'Schedule' : 'Manual', triggeredBy: 'scheduler', status: 'Succeeded', commitSha: '9f2c4e1a7b3d', attemptCount: 1, startedAt: daysAgo(0.21), completedAt: daysAgo(0.2), errorMessage: null, createdAt: daysAgo(0.21) })),
    ecosystemBreakdown: [
      { ecosystem: 'npm', componentCount: 214 }, { ecosystem: 'nuget', componentCount: 96 }, { ecosystem: 'maven', componentCount: 141 },
      { ecosystem: 'pypi', componentCount: 118 }, { ecosystem: 'golang', componentCount: 77 }, { ecosystem: 'cargo', componentCount: 97 },
    ].filter((e) => rs.some((r) => r.ecosystems.includes(e.ecosystem))),
  };
}

const components = (snapshotId: string) => [
  ['Newtonsoft.Json', '12.0.3', 'nuget', true, 'MIT', 'src/Gateway/Gateway.csproj'],
  ['Yarp.ReverseProxy', '2.1.0', 'nuget', true, 'MIT', 'src/Gateway/Gateway.csproj'],
  ['express', '4.18.2', 'npm', true, 'MIT', 'admin-ui/package.json'],
  ['body-parser', '1.20.1', 'npm', false, 'MIT', 'admin-ui/package-lock.json'],
  ['golang.org/x/net', '0.17.0', 'golang', true, 'BSD-3-Clause', 'sidecar/go.mod'],
  ['alpine', '3.19', 'docker', true, 'MIT', 'Dockerfile'],
].map(([name, version, eco, direct, license, manifest], i) => ({ id: `c-${i}`, snapshotId, purl: `pkg:${eco}/${name}@${version}`, name, version, ecosystem: eco, isDirect: direct, license, manifestPath: manifest }));

const diffs = (snapshotId: string) => [
  { id: 'd1', snapshotId, previousSnapshotId: 'prev', changeType: 'Upgraded', purl: 'pkg:npm/express@4.18.2', name: 'express', ecosystem: 'npm', previousVersion: '4.17.3', newVersion: '4.18.2' },
  { id: 'd2', snapshotId, previousSnapshotId: 'prev', changeType: 'Added', purl: 'pkg:nuget/Yarp.ReverseProxy@2.1.0', name: 'Yarp.ReverseProxy', ecosystem: 'nuget', previousVersion: null, newVersion: '2.1.0' },
  { id: 'd3', snapshotId, previousSnapshotId: 'prev', changeType: 'Removed', purl: 'pkg:npm/request@2.88.2', name: 'request', ecosystem: 'npm', previousVersion: '2.88.2', newVersion: null },
];

function report(p: Persona) {
  return visibleRepos(p).map((r, i) => {
    const fs = visibleFindings(p).filter((f) => f.repositoryId === r.id);
    return {
      id: `rep-${r.id}`, title: `${r.name} — December remediation`, repositoryId: r.id, repositoryName: r.name, projectName: r.projectName,
      snapshotId: `s-${r.id}`, assignedTeamId: r.defaultTeamId, assignedTeamName: r.defaultTeamName, assignedOwnerId: null, assignedBy: 'alex.rivera@contoso.dev',
      status: i === 0 ? 'InProgress' : 'Assigned', slaDueAt: daysAhead(i === 1 ? -2 : 12), isOverdue: i === 1, notes: 'Prioritise KEV and direct dependencies first.',
      totalFindings: fs.length, openFindings: fs.filter((f) => !['Resolved', 'Mitigated'].includes(f.status)).length, kevFindings: fs.filter((f) => f.isKev).length,
      criticalFindings: fs.filter((f) => f.severity === 'Critical').length,
      tickets: i === 0 ? [{ id: 'tk1', connectorId: 'jira', provider: 'Jira', externalId: '10021', externalKey: 'SEC-142', externalUrl: '#', externalStatus: 'In Progress', findingId: null, reportId: `rep-${r.id}`, createdBy: 'priya.nair@contoso.dev', lastSyncedAt: daysAgo(0.1), createdAt: daysAgo(3) }] : [],
      createdAt: daysAgo(5), updatedAt: daysAgo(1),
    };
  });
}

const feed = (key: string, name: string, type: string, url: string, records: number) => ({
  id: `feed-${key}`, providerKey: key, displayName: name, feedType: type, endpointUrl: url, hasApiKey: false,
  syncIntervalMinutes: 120, isEnabled: true, lastSyncedAt: daysAgo(0.05), lastRecordCount: records, lastError: null, configJson: '{}', updatedAt: daysAgo(1),
});

const sched = (key: string, name: string, type: string, cron: string, tz = 'UTC', last: 'Succeeded' | 'Failed' | null = 'Succeeded') => ({
  key, displayName: name, jobType: type, target: key.startsWith('feed:') ? key.slice(5) : null, cronExpression: cron, timeZone: tz,
  isEnabled: true, nextRunAt: daysAhead(0.1), lastRunAt: last ? daysAgo(0.05) : null, lastStatus: last, lastDurationMs: last ? 1840 : null,
  lastMessage: last === 'Failed' ? 'Source returned HTTP 503.' : last ? 'Fetched 1,861 record(s); re-evaluated 12 finding(s).' : null,
  runRequested: false, updatedBy: 'system', updatedAt: daysAgo(3), upcomingRuns: [daysAhead(0.1), daysAhead(0.2), daysAhead(0.3)],
});

let feeds = [
  feed('cisa-kev', 'CISA Known Exploited Vulnerabilities (KEV)', 'CisaKev', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 1861),
  feed('osv', 'OSV / NVD / GHSA', 'Osv', 'https://api.osv.dev/v1/querybatch', 412),
  feed('epss', 'FIRST EPSS', 'Epss', 'https://api.first.org/data/v1/epss', 640),
  feed('acsc', 'ACSC advisories', 'ConfigurableJson', 'https://intel.contoso.dev/acsc.json', 88),
];

let schedules = [
  sched('feed:cisa-kev', 'Fetch CVE data: CISA Known Exploited Vulnerabilities (KEV)', 'FeedSync', '0 */2 * * *'),
  sched('feed:osv', 'Fetch CVE data: OSV / NVD / GHSA', 'FeedSync', '0 */6 * * *'),
  sched('feed:epss', 'Fetch CVE data: FIRST EPSS', 'FeedSync', '0 6 * * *', 'Australia/Sydney'),
  sched('feed:acsc', 'Fetch CVE data: ACSC advisories', 'FeedSync', '0 */12 * * *', 'Australia/Sydney', 'Failed'),
  sched('repo-poll', 'Poll repositories (Azure DevOps and GitHub)', 'RepoPoll', '*/15 * * * *'),
  sched('sla-check', 'SLA breaches and risk-acceptance expiry', 'SlaCheck', '*/15 * * * *'),
  sched('nag', 'Remediation reminder emails', 'Nag', '0 9 * * 1-5', 'Australia/Sydney'),
  sched('weekly-digest', 'Weekly team MTTR digest email', 'WeeklyDigest', '0 8 * * 1', 'Australia/Sydney'),
  sched('ticket-sync', 'Sync ServiceNow / Jira ticket status', 'TicketSync', '*/10 * * * *'),
  sched('session-purge', 'Purge expired sessions', 'SessionPurge', '0 * * * *', 'UTC', null),
];

const jobRuns = (key: string) => [
  { id: 3, jobKey: key, trigger: 'Schedule', triggeredBy: 'scheduler', startedAt: daysAgo(0.05), finishedAt: daysAgo(0.049), status: 'Succeeded', message: 'Fetched 1,861 record(s); re-evaluated 12 finding(s).' },
  { id: 2, jobKey: key, trigger: 'Manual', triggeredBy: 'alex.rivera@contoso.dev', startedAt: daysAgo(0.3), finishedAt: daysAgo(0.299), status: 'Succeeded', message: 'Fetched 1,860 record(s); re-evaluated 0 finding(s).' },
  { id: 1, jobKey: key, trigger: 'Schedule', triggeredBy: 'scheduler', startedAt: daysAgo(1.05), finishedAt: daysAgo(1.049), status: 'Failed', message: 'Source returned HTTP 503.' },
];

let mttrMode = 'EarliestOfDisclosedOrFound';
let verificationPolicy = 'RescanOrAdmin';
const mttrSettings = (mode: string) => ({
  startMode: mode,
  description: 'MTTR is measured from the earlier of public disclosure or first detection by a Muster scan to when the team marked the finding resolved. A fix only counts once a later scan no longer detects it, or the security team confirms it.',
  verificationPolicy: verificationPolicy,
  reviewWindowHours: 72,
  verificationOptions: [
    { value: 'RescanOrAdmin', label: 'Automatic rescan, or security team confirms', description: 'A fix is proven when the next scan no longer finds the vulnerable package. Recommended.' },
    { value: 'RescanOnly', label: 'Automatic rescan only', description: 'Only a clean scan proves a code fix.' },
    { value: 'AdminOnly', label: 'Security team confirms every fix', description: 'Every claim waits for a SecurityAdmin or Analyst.' },
  ],
  options: [
    { value: 'EarliestOfDisclosedOrFound', label: 'Disclosed or found, whichever is earlier', description: 'Starts at public disclosure, or at the first scan that found it if that was earlier. Recommended.' },
    { value: 'Disclosed', label: 'Public disclosure', description: "Starts at the advisory's published date. Uses the first scan date when no source knows the disclosure date." },
    { value: 'Found', label: 'Found by a scan', description: 'Starts when a Muster scan first found the vulnerability in the repository.' },
  ],
});

// ---- Enterprise controls: tamper-evident audit log, SIEM, sessions, API tokens, VEX ----
const hex = (seed: number) => Array.from({ length: 64 }, (_, i) => '0123456789abcdef'[(seed * 7 + i * 13 + ((seed * i) % 11)) % 16]).join('');
const auditActions: [string, string, string, string][] = [
  ['alex.rivera@contoso.dev', 'siem.destination.created', 'siem_destination', 'siem-sentinel'],
  ['priya.nair@contoso.dev', 'finding.status_changed', 'finding', 'f-0004'],
  ['alex.rivera@contoso.dev', 'api_token.created', 'api_token', 'tok-ci'],
  ['scheduler', 'finding.verified', 'finding', 'f-0008'],
  ['alex.rivera@contoso.dev', 'session_policy.updated', 'session_policy', 'global'],
  ['sam.okafor@contoso.dev', 'comment.added', 'finding', 'f-0002'],
  ['alex.rivera@contoso.dev', 'report.assigned', 'report', 'rep-r-edge'],
  ['alex.rivera@contoso.dev', 'auth.login', 'user', 'u-admin'],
];
const auditEntries = Array.from({ length: 60 }, (_, i) => {
  const id = 1240 - i;
  const [actorEmail, action, entityType, entityId] = auditActions[i % auditActions.length];
  return {
    id, actorId: actorEmail === 'scheduler' ? null : 'u-x', actorEmail, action, entityType, entityId,
    detailsJson: JSON.stringify({ via: i % 3 === 0 ? 'api' : 'ui' }), createdAt: daysAgo(i * 0.15),
    prevHash: hex(id - 1), entryHash: hex(id),
  };
});
const latestCheckpoint = { id: 41, lastEntryId: 1236, headHash: hex(1236), entryCount: 1236, keyId: 'muster-audit-2026', createdAt: daysAgo(0.03) };

type SiemDest = Record<string, unknown> & { id: string; name: string };
let siemDestinations: SiemDest[] = [];
const freshSiem = (): SiemDest[] => [
  { id: 'siem-sentinel', name: 'Sentinel (prod)', kind: 'Sentinel', endpointUrl: 'https://muster-dcr-x1y2.australiaeast-1.ingest.monitor.azure.com', authMode: 'ManagedIdentity', azureCloud: 'Public', tenantId: null, clientId: null, dcrImmutableId: 'dcr-4f1c0e2b9a7d4c3e8f6a5b4c3d2e1f00', streamName: 'Custom-MusterAudit', splunkIndex: null, splunkSourceType: null, hasSecret: false, isEnabled: true, cursorAuditId: 1238, eventsDelivered: 1238, pendingEvents: 2, lastDeliveryAt: daysAgo(0.002), lastError: null, createdAt: daysAgo(14) },
  { id: 'siem-splunk', name: 'Splunk Cloud', kind: 'Splunk', endpointUrl: 'https://contoso.splunkcloud.com:8088/services/collector/event', authMode: 'HecToken', azureCloud: 'Public', tenantId: null, clientId: null, dcrImmutableId: null, streamName: null, splunkIndex: 'security', splunkSourceType: 'muster:audit', hasSecret: true, isEnabled: true, cursorAuditId: 1190, eventsDelivered: 1190, pendingEvents: 50, lastDeliveryAt: daysAgo(0.4), lastError: 'HTTP 503 from HEC: server is busy. Retrying with backoff.', createdAt: daysAgo(30) },
];

let sessionList: Record<string, unknown>[] = [];
const freshSessions = () => [
  { id: 'sess-1', userId: 'u-admin', email: 'alex.rivera@contoso.dev', displayName: 'Alex Rivera', authMethod: 'SAML', ipAddress: '203.0.113.24', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Safari/605.1.15', createdAt: daysAgo(0.2), lastSeenAt: daysAgo(0.001), expiresAt: daysAhead(0.3), idleExpiresAt: daysAhead(0.02), isCurrent: true },
  { id: 'sess-2', userId: 'u-lead', email: 'priya.nair@contoso.dev', displayName: 'Priya Nair', authMethod: 'SAML', ipAddress: '198.51.100.7', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/132.0 Safari/537.36 Edg/132.0', createdAt: daysAgo(0.1), lastSeenAt: daysAgo(0.01), expiresAt: daysAhead(0.4), idleExpiresAt: daysAhead(0.01), isCurrent: false },
  { id: 'sess-3', userId: 'u-member', email: 'sam.okafor@contoso.dev', displayName: 'Sam Okafor', authMethod: 'SAML', ipAddress: '192.0.2.55', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148', createdAt: daysAgo(0.3), lastSeenAt: daysAgo(0.05), expiresAt: daysAhead(0.2), idleExpiresAt: daysAhead(0.005), isCurrent: false },
];
let sessionPolicy = { idleTimeoutMinutes: 60, maxConcurrentSessions: 3, absoluteLifetimeHours: 12 };

let apiTokens: Record<string, unknown>[] = [];
const freshTokens = () => [
  { id: 'tok-ci', name: 'release-gate pipeline', tokenPrefix: 'mst_4k9q2x7d', userId: null, ownerEmail: 'alex.rivera@contoso.dev', role: 'ReadOnly', teamIds: [], createdBy: 'alex.rivera@contoso.dev', createdAt: daysAgo(20), expiresAt: daysAhead(70), lastUsedAt: daysAgo(0.1), revokedAt: null, revokedBy: null, state: 'Active' },
  { id: 'tok-pay', name: 'payments nightly export', tokenPrefix: 'mst_p8m3v1ra', userId: null, ownerEmail: 'priya.nair@contoso.dev', role: 'TeamMember', teamIds: ['t-payments'], createdBy: 'alex.rivera@contoso.dev', createdAt: daysAgo(200), expiresAt: daysAgo(10), lastUsedAt: daysAgo(11), revokedAt: null, revokedBy: null, state: 'Expired' },
];

let vexByFinding: Record<string, { justification: string | null; impactStatement: string | null; updatedBy: string; updatedAt: string }> = {};

const json = (route: Route, body: unknown, status = 200) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

/**
 * Installs a fake Muster API that enforces the same team scoping the real backend does,
 * so the e2e suite can assert cross-team isolation in the UI.
 */
export async function mockApi(page: Page, opts: { persona?: Persona | null } = {}) {
  feeds = feeds.filter((f) => f.feedType !== 'ConfigurableJson' || f.providerKey === 'acsc');
  schedules = schedules.filter((x) => !x.key.startsWith('feed:') || feeds.some((f) => `feed:${f.providerKey}` === x.key));
  schedules.forEach((x) => (x.runRequested = false));
  mttrMode = 'EarliestOfDisclosedOrFound';
  verificationPolicy = 'RescanOrAdmin';
  overrides = {};
  siemDestinations = freshSiem();
  sessionList = freshSessions();
  sessionPolicy = { idleTimeoutMinutes: 60, maxConcurrentSessions: 3, absoluteLifetimeHours: 12 };
  apiTokens = freshTokens();
  vexByFinding = { 'f-0005': { justification: 'vulnerable_code_not_in_execute_path', impactStatement: 'The admin UI only serves static files; the open-redirect handler is unused.', updatedBy: 'priya.nair@contoso.dev', updatedAt: daysAgo(2) } };
  let persona: Persona | null = opts.persona ?? null;
  const keyToPersona: Record<string, Persona> = { 'security-admin': 'admin', 'platform-lead': 'platform-lead', 'payments-member': 'payments-member' };

  await page.route((url) => url.pathname.startsWith('/api/'), async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const method = route.request().method();

    if (path === '/api/auth/config') return json(route, authConfig);
    if (path === '/api/auth/dev/login' && method === 'POST') {
      const body = route.request().postDataJSON() as { personaKey: string };
      persona = keyToPersona[body.personaKey] ?? 'admin';
      return json(route, personas[persona]);
    }
    if (path === '/api/auth/logout') { persona = null; return json(route, { status: 'ok', message: 'Signed out' }); }
    if (!persona) return json(route, { error: 'Unauthorized' }, 401);
    const p = persona;
    const isAdmin = p === 'admin';

    if (path === '/api/auth/me') return json(route, personas[p]);
    if (path === '/api/dashboard') return json(route, dashboard(p));
    if (path === '/api/repositories') return json(route, visibleRepos(p));
    const repoMatch = path.match(/^\/api\/repositories\/([^/]+)$/);
    if (repoMatch) {
      const r = visibleRepos(p).find((x) => x.id === repoMatch[1]);
      if (!r) return json(route, { error: 'Forbidden' }, 403);
      const snap = { id: `s-${r.id}`, repositoryId: r.id, commitSha: '9f2c4e1a7b3d', branch: 'main', scannerName: 'syft+builtin', componentCount: r.componentCount, ecosystems: r.ecosystems, createdAt: daysAgo(0.2) };
      return json(route, { summary: r, latestSnapshot: snap, recentSnapshots: [snap], recentJobs: dashboard(p).recentScans.filter((j) => j.repositoryId === r.id) });
    }
    const compMatch = path.match(/^\/api\/snapshots\/([^/]+)\/components$/);
    if (compMatch) return json(route, components(compMatch[1]));
    const diffMatch = path.match(/^\/api\/snapshots\/([^/]+)\/diffs$/);
    if (diffMatch) return json(route, diffs(diffMatch[1]));
    if (path === '/api/findings') {
      let fs = visibleFindings(p);
      if (url.searchParams.get('kevOnly') === 'true') fs = fs.filter((f) => f.isKev);
      const ver = url.searchParams.get('verification');
      if (ver) fs = fs.filter((f) => (f as { verificationState?: string }).verificationState === ver);
      return json(route, fs.sort((a, b) => b.priorityScore - a.priorityScore));
    }
    const verifyMatch = path.match(/^\/api\/findings\/([^/]+)\/verify$/);
    if (verifyMatch && method === 'POST') {
      if (!isAdmin) return json(route, { error: 'Forbidden' }, 403);
      const body = route.request().postDataJSON() as { approve: boolean; note?: string | null };
      const base = allFindings.find((x) => x.id === verifyMatch[1]);
      if (!base) return json(route, { error: 'Not found' }, 404);
      const f = (overrides[base.id] ??= {}) as Record<string, unknown>;
      if (!body.approve && !body.note) return json(route, { error: 'Say why the fix is rejected, so the team knows what to do.' }, 400);
      Object.assign(f, body.approve
        ? { verificationState: 'Verified', verificationMethod: 'AdminConfirmed', verifiedBy: personas[p].email, verifiedAt: now.toISOString(), verificationNote: body.note ?? 'Confirmed by the security team.' }
        : { verificationState: 'Rejected', verificationMethod: 'AdminConfirmed', verifiedBy: personas[p].email, verifiedAt: now.toISOString(), verificationNote: body.note, status: 'InProgress' });
      return json(route, { status: body.approve ? 'Verified' : 'Rejected', message: body.approve ? 'Fix verified. It now counts towards MTTR.' : 'Fix rejected and the finding reopened.' });
    }
    const vexMatch = path.match(/^\/api\/findings\/([^/]+)\/vex$/);
    if (vexMatch && method === 'PUT') {
      if (!visibleFindings(p).some((x) => x.id === vexMatch[1])) return json(route, { error: 'Forbidden' }, 403);
      const body = route.request().postDataJSON() as { justification: string | null; impactStatement: string | null };
      const v = { justification: body.justification, impactStatement: body.impactStatement, updatedBy: personas[p].email, updatedAt: now.toISOString() };
      vexByFinding[vexMatch[1]] = v;
      return json(route, v);
    }
    const findingMatch = path.match(/^\/api\/findings\/([^/]+)$/);
    if (findingMatch && method === 'GET') {
      const f = visibleFindings(p).find((x) => x.id === findingMatch[1]);
      if (!f) return json(route, { error: 'Forbidden' }, 403);
      return json(route, {
        finding: f, comments: [{ id: 'cm1', findingId: f.id, reportId: null, authorId: 'u-lead', authorName: 'Priya Nair', body: 'Upgrade PR is open; rolling out with the next release train.', createdAt: daysAgo(1) }],
        auditTrail: [{ id: 1, actorId: 'u-admin', actorEmail: 'alex.rivera@contoso.dev', action: 'finding.assigned', entityType: 'finding', entityId: f.id, detailsJson: '{}', createdAt: daysAgo(2) }],
        priorityBreakdown: { totalScore: f.priorityScore, severityPoints: 30, kevPoints: f.isKev ? 25 : 0, ransomwarePoints: 0, pwnWatchPoints: f.pwnWatchActive ? 5 : 0, cveNowPoints: f.cveNowActive ? 3 : 0, epssPoints: Math.round(f.epssScore * 10), directDependencyPoints: 3 },
        vex: vexByFinding[f.id] ?? null,
      });
    }
    if (path === '/api/reports') return json(route, report(p));
    const reportMatch = path.match(/^\/api\/reports\/([^/]+)$/);
    if (reportMatch && method === 'GET') {
      const r = report(p).find((x) => x.id === reportMatch[1]);
      if (!r) return json(route, { error: 'Forbidden' }, 403);
      return json(route, { summary: r, findings: visibleFindings(p).filter((f) => f.repositoryId === r.repositoryId), comments: [], auditTrail: [] });
    }
    if (path === '/api/teams') return json(route, visibleTeams(p));
    if (path === '/api/users') return json(route, isAdmin ? Object.values(personas).map((u) => ({ id: u.userId, entraOid: u.userId, email: u.email, displayName: u.displayName })) : [], isAdmin ? 200 : 403);
    if (path === '/api/ticketing-connectors') return json(route, [{ id: 'jira', provider: 'Jira', name: 'Jira Cloud (SEC)', baseUrl: 'https://contoso.atlassian.net', authType: 'ApiToken', username: 'svc-muster', hasSecret: true, hasWebhookSecret: true, configJson: '{}', isEnabled: true, lastSyncedAt: daysAgo(0.1) }]);
    if (path === '/api/emails/nudge') return json(route, { id: 1, templateSlug: 'sla-nag-reminder', eventType: 'nudge', entityType: 'team', entityId: 't', recipients: 'platform@contoso.dev', subject: 'Remediation update', provider: 'ACS', status: 'Sent', sentAt: now.toISOString() });

    if (path.startsWith('/api/admin/')) {
      if (!isAdmin) return json(route, { error: 'Forbidden' }, 403);
      const admin: Record<string, unknown> = {
        '/api/admin/saml': { entityId: 'https://muster.contoso.dev/saml', acsUrl: 'https://muster.contoso.dev/api/auth/saml/acs', slsUrl: 'https://muster.contoso.dev/api/auth/saml/logout', idpEntityId: 'https://sts.windows.net/00000000-0000-0000-0000-000000000000/', idpSsoUrl: 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/saml2', idpSloUrl: '', idpSigningCertPem: '-----BEGIN CERTIFICATE-----\nMIIC…demo…\n-----END CERTIFICATE-----', hasSpSigningKey: true, spSigningCertPem: '', groupClaimUri: 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups', graphTenantId: '', graphClientId: '', hasGraphClientSecret: false, allowIdpInitiated: true, updatedAt: daysAgo(4) },
        '/api/admin/group-mappings': [
          { id: 'gm1', entraGroupId: 'g-sec-admins', groupDisplayName: 'Muster-SecurityAdmins', role: 'SecurityAdmin', teamId: null, createdAt: daysAgo(30) },
          { id: 'gm2', entraGroupId: 'g-platform', groupDisplayName: 'Muster-Platform-Leads', role: 'TeamLead', teamId: 't-platform', createdAt: daysAgo(30) },
          { id: 'gm3', entraGroupId: 'g-payments', groupDisplayName: 'Muster-Payments', role: 'TeamMember', teamId: 't-payments', createdAt: daysAgo(30) },
        ],
        '/api/admin/teams': teams,
        '/api/admin/projects': ['CorePlatform', 'FinTech', 'DataScience'].map((proj, i) => ({ orgId: 'org-1', orgName: 'contoso', projectName: proj, repositoryCount: 1, openFindingsCount: [46, 31, 28][i], grantCount: 1, grants: [{ id: `pg${i}`, orgId: 'org-1', projectName: proj, principalType: 'Team', principalId: teams[i].id, principalDisplayName: teams[i].name, accessLevel: 'Lead', createdBy: 'alex.rivera@contoso.dev', createdAt: daysAgo(20) }] })),
        '/api/admin/acs-email': { endpointUrl: 'https://acs-muster.australia.communication.azure.com', hasAccessKey: true, senderAddress: 'DoNotReply@muster.contoso.dev', senderDisplayName: 'Muster', isEnabled: true, nagEnabled: true, nagIntervalHours: 72, nagOverdueOnly: true, nagKevIntervalHours: 24, defaultEscalationEmails: 'secops@contoso.dev', updatedAt: daysAgo(2) },
        '/api/admin/email-templates': [{ id: 'et1', slug: 'sla-nag-reminder', name: 'SLA reminder', eventType: 'nudge', subjectTemplate: '[Muster] {{team_name}}: {{open_count}} findings need attention', headerTitle: 'Remediation update', bodyHtmlTemplate: '<p>Hi {{team_name}},</p><p>{{open_count}} findings are open.</p>', footerText: 'Sent by Muster', primaryColor: '#1e3a8a', accentColor: '#2563eb', backgroundColor: '#f8fafc', logoUrl: '', tone: 'Constructive', isDefault: true, updatedAt: daysAgo(2) }],
        '/api/admin/email-logs': [],
        '/api/admin/azdo-orgs': [{ id: 'org-gh', provider: 'GitHub', name: 'contoso-oss', organizationUrl: 'https://github.com/contoso-oss', authType: 'GitHubApp', hasSecret: true, tenantId: '51234567', clientId: 'Iv1.demo', includeProjectsFilter: '', excludeProjectsFilter: '', includeReposFilter: '', excludeReposFilter: '*-archive', tagFilter: 'production', pollIntervalMinutes: 60, isEnabled: true, lastPolledAt: daysAgo(0.1), lastError: null }, { id: 'org-1', provider: 'AzureDevOps', name: 'contoso', organizationUrl: 'https://dev.azure.com/contoso', authType: 'ServicePrincipal', hasSecret: true, tenantId: '00000000-0000-0000-0000-000000000000', clientId: '11111111-1111-1111-1111-111111111111', includeProjectsFilter: '', excludeProjectsFilter: '', includeReposFilter: '', excludeReposFilter: '', tagFilter: '', pollIntervalMinutes: 60, isEnabled: true, lastPolledAt: daysAgo(0.2), lastError: null }],
        '/api/admin/threat-feeds': feeds,
        '/api/admin/ticketing-connectors': [],
        '/api/admin/auto-ticket-rules': [],
        '/api/admin/notification-channels': [],
      };
      if (path === '/api/admin/audit-logs' && method === 'GET') {
        const q = url.searchParams;
        const limit = Number(q.get('limit') ?? 50);
        const beforeId = q.get('beforeId') ? Number(q.get('beforeId')) : Infinity;
        const actor = q.get('actor')?.toLowerCase();
        const action = q.get('action')?.toLowerCase();
        const entityType = q.get('entityType')?.toLowerCase();
        const matching = auditEntries.filter((a) => a.id < beforeId
          && (!actor || a.actorEmail.toLowerCase().includes(actor))
          && (!action || a.action.toLowerCase().includes(action))
          && (!entityType || a.entityType.toLowerCase() === entityType));
        const items = matching.slice(0, limit);
        return json(route, { items, nextBeforeId: matching.length > limit ? items[items.length - 1].id : null });
      }
      if (path === '/api/admin/audit-logs/verify') {
        return json(route, { valid: true, entriesChecked: 1240, headEntryId: 1240, headHash: hex(1240), brokenAtEntryId: null, problem: null, checkpointsChecked: 41, latestCheckpoint, verifiedAt: now.toISOString() });
      }
      if (path === '/api/admin/audit-logs/checkpoint' && method === 'POST') {
        return json(route, { id: 42, lastEntryId: 1240, headHash: hex(1240), entryCount: 1240, keyId: 'muster-audit-2026', createdAt: now.toISOString() });
      }

      if (path === '/api/admin/siem-destinations' && method === 'GET') return json(route, siemDestinations);
      if (path === '/api/admin/siem-destinations/test' && method === 'POST') {
        const b = route.request().postDataJSON() as { kind: string; authMode: string };
        const tokenSource = b.kind === 'Sentinel' ? (b.authMode === 'ManagedIdentity' ? 'Azure VM managed identity (IMDS)' : 'Entra app registration (client secret)') : null;
        return json(route, { success: true, message: 'Sent a test event; the destination accepted it (HTTP 204).', tokenSource });
      }
      if (path === '/api/admin/siem-destinations' && method === 'POST') {
        const b = route.request().postDataJSON() as Record<string, unknown>;
        const d: SiemDest = { id: `siem-${siemDestinations.length + 1}`, name: String(b.name), ...b, secret: undefined, hasSecret: Boolean(b.secret), cursorAuditId: b.startFrom === 'Beginning' ? 0 : 1240, eventsDelivered: 0, pendingEvents: b.startFrom === 'Beginning' ? 1240 : 0, lastDeliveryAt: null, lastError: null, createdAt: now.toISOString() };
        siemDestinations.push(d);
        return json(route, d);
      }
      const siemTest = path.match(/^\/api\/admin\/siem-destinations\/([^/]+)\/test$/);
      if (siemTest && method === 'POST') {
        const d = siemDestinations.find((x) => x.id === siemTest[1]);
        if (!d) return json(route, { error: 'Not found' }, 404);
        return json(route, d.kind === 'Sentinel'
          ? { success: true, message: 'Sent a test event to Custom-MusterAudit (HTTP 204).', tokenSource: d.authMode === 'ManagedIdentity' ? 'Azure VM managed identity (IMDS)' : 'Entra app registration (client secret)' }
          : { success: false, message: 'HEC returned HTTP 403: invalid token.', tokenSource: null });
      }
      const siemSend = path.match(/^\/api\/admin\/siem-destinations\/([^/]+)\/send-now$/);
      if (siemSend && method === 'POST') return json(route, { status: 'Queued', message: 'Delivery will start within a few seconds.' }, 202);
      const siemOne = path.match(/^\/api\/admin\/siem-destinations\/([^/]+)$/);
      if (siemOne && method === 'PUT') {
        const d = siemDestinations.find((x) => x.id === siemOne[1]);
        if (!d) return json(route, { error: 'Not found' }, 404);
        const b = route.request().postDataJSON() as Record<string, unknown>;
        Object.assign(d, b, { secret: undefined, hasSecret: Boolean(b.secret) || d.hasSecret });
        return json(route, d);
      }
      if (siemOne && method === 'DELETE') {
        siemDestinations = siemDestinations.filter((x) => x.id !== siemOne[1]);
        return route.fulfill({ status: 204 });
      }

      if (path === '/api/admin/sessions' && method === 'GET') return json(route, sessionList);
      const sessOne = path.match(/^\/api\/admin\/sessions\/([^/]+)$/);
      if (sessOne && method === 'DELETE') {
        const s = sessionList.find((x) => x.id === sessOne[1]);
        if (s?.isCurrent) return json(route, { error: 'Use Sign out to end your own session.' }, 400);
        sessionList = sessionList.filter((x) => x.id !== sessOne[1]);
        return route.fulfill({ status: 204 });
      }
      const revokeAll = path.match(/^\/api\/admin\/users\/([^/]+)\/revoke-sessions$/);
      if (revokeAll && method === 'POST') {
        const n = sessionList.filter((x) => x.userId === revokeAll[1]).length;
        sessionList = sessionList.filter((x) => x.userId !== revokeAll[1]);
        return json(route, { status: 'Revoked', message: `Signed out of ${n} session(s).` });
      }
      if (path === '/api/admin/session-policy') {
        if (method === 'PUT') {
          const b = route.request().postDataJSON() as { idleTimeoutMinutes?: number; maxConcurrentSessions?: number };
          sessionPolicy = { ...sessionPolicy, ...b };
        }
        return json(route, sessionPolicy);
      }

      if (path === '/api/admin/api-tokens' && method === 'GET') return json(route, apiTokens);
      if (path === '/api/admin/api-tokens' && method === 'POST') {
        const b = route.request().postDataJSON() as { name: string; role: string; teamIds: string[]; expiresInDays: number };
        if (!['ReadOnly', 'TeamMember', 'TeamLead', 'SecurityAnalyst'].includes(b.role)) return json(route, { error: 'Role not allowed for API tokens.' }, 400);
        const t = { id: `tok-${apiTokens.length + 1}`, name: b.name, tokenPrefix: 'mst_examples', userId: null, ownerEmail: personas[p].email, role: b.role, teamIds: b.teamIds, createdBy: personas[p].email, createdAt: now.toISOString(), expiresAt: daysAhead(b.expiresInDays), lastUsedAt: null, revokedAt: null, revokedBy: null, state: 'Active' };
        apiTokens.unshift(t);
        return json(route, { token: t, secret: 'mst_examplesecretvalue' });
      }
      const tokRevoke = path.match(/^\/api\/admin\/api-tokens\/([^/]+)\/revoke$/);
      if (tokRevoke && method === 'POST') {
        const t = apiTokens.find((x) => x.id === tokRevoke[1]);
        if (t) Object.assign(t, { state: 'Revoked', revokedAt: now.toISOString(), revokedBy: personas[p].email });
        return json(route, { status: 'Revoked', message: 'Token revoked.' });
      }
      if (path === '/api/admin/schedules' && method === 'GET') return json(route, schedules);
      const runMatch = path.match(/^\/api\/admin\/schedules\/([^/]+)\/run$/);
      if (runMatch && method === 'POST') {
        const j = schedules.find((x) => x.key === decodeURIComponent(runMatch[1]));
        if (j) j.runRequested = true;
        return json(route, { status: 'Queued', message: 'The job will start within 15 seconds.' }, 202);
      }
      const runsMatch = path.match(/^\/api\/admin\/schedules\/([^/]+)\/runs$/);
      if (runsMatch) return json(route, jobRuns(decodeURIComponent(runsMatch[1])));
      const schedMatch = path.match(/^\/api\/admin\/schedules\/([^/]+)$/);
      if (schedMatch && method === 'PUT') {
        const body = route.request().postDataJSON() as { cronExpression: string; timeZone: string; isEnabled: boolean };
        const j = schedules.find((x) => x.key === decodeURIComponent(schedMatch[1]));
        if (!j) return json(route, { error: 'Schedule not found.' }, 404);
        Object.assign(j, body, { nextRunAt: daysAhead(0.3), upcomingRuns: [daysAhead(0.3), daysAhead(1.3), daysAhead(2.3)] });
        return json(route, j);
      }
      if (path === '/api/admin/schedules/preview') {
        const body = route.request().postDataJSON() as { cronExpression: string; jobType?: string };
        if (!/^\S+ \S+ \S+ \S+ \S+$/.test(body.cronExpression.trim()))
          return json(route, { valid: false, error: 'Invalid cron expression.', upcomingRuns: [] });
        if (body.jobType === 'FeedSync' && body.cronExpression.trim().startsWith('*/2'))
          return json(route, { valid: false, error: 'This job can run at most every 15 minutes.', upcomingRuns: [] });
        return json(route, { valid: true, error: null, upcomingRuns: [daysAhead(0.25), daysAhead(0.5), daysAhead(0.75)] });
      }
      if (path === '/api/admin/mttr-settings') {
        if (method === 'PUT') {
          const b = route.request().postDataJSON() as { startMode?: string; verificationPolicy?: string };
          if (b.startMode) mttrMode = b.startMode;
          if (b.verificationPolicy) verificationPolicy = b.verificationPolicy;
        }
        return json(route, mttrSettings(mttrMode));
      }
      if (path === '/api/admin/cve-sources/test') {
        return json(route, { ok: true, message: 'Read 1,861 CVE record(s).', count: 1861, sample: [
          { cveId: 'CVE-2026-152070', title: 'Example KEV entry', severity: 'Medium', cvss: null, publishedAt: daysAgo(1), knownExploited: true },
        ] });
      }
      if (path === '/api/admin/cve-sources' && method === 'POST') {
        const body = route.request().postDataJSON() as { providerKey: string; displayName: string; endpointUrl: string; cronExpression: string; timeZone: string };
        feeds.push({ id: `feed-${body.providerKey}`, providerKey: body.providerKey, displayName: body.displayName, feedType: 'ConfigurableJson',
          endpointUrl: body.endpointUrl, hasApiKey: false, syncIntervalMinutes: 360, isEnabled: true, lastSyncedAt: null, lastRecordCount: 0, lastError: null, configJson: '{}', updatedAt: now.toISOString() });
        schedules.push(sched(`feed:${body.providerKey}`, `Fetch CVE data: ${body.displayName}`, 'FeedSync', body.cronExpression, body.timeZone));
        return json(route, { status: 'Saved', message: `CVE source '${body.displayName}' saved.` });
      }
      if (path === '/api/admin/azdo-orgs' && method === 'POST') {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        return json(route, { id: 'org-new', hasSecret: true, lastPolledAt: null, lastError: null, ...body, secret: undefined });
      }
      if (path in admin) return json(route, admin[path]);
      return json(route, []);
    }
    return json(route, { error: `No mock for ${method} ${path}` }, 404);
  });
}
