import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider } from '@/auth/AuthContext';
import { LoginPage } from '@/pages/LoginPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { ReportAssignmentDrawer } from '@/components/ReportAssignmentDrawer';
import { api } from '@/api/client';

vi.mock('@/api/client', () => ({
  api: {
    getAuthConfig: vi.fn(),
    getMe: vi.fn(),
    devLogin: vi.fn(),
    logout: vi.fn(),
    getDashboard: vi.fn(),
    listTeams: vi.fn(),
    listUsers: vi.fn(),
    listActiveTicketingConnectors: vi.fn(),
    createReport: vi.fn(),
  },
}));

describe('SBOM Sentinel Frontend', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders Entra ID SAML SSO and dev mode personas when devModeEnabled is true', async () => {
    vi.mocked(api.getAuthConfig).mockResolvedValue({
      samlConfigured: true,
      devModeEnabled: true,
      samlLoginUrl: '/api/auth/saml/login',
      samlMetadataUrl: '/api/auth/saml/metadata',
      devPersonas: [
        {
          key: 'security-admin',
          displayName: 'Alex Rivera (Security Admin)',
          email: 'alex.rivera@contoso.dev',
          description: 'Full admin access',
          roles: ['SecurityAdmin'],
          entraGroups: ['g1'],
        },
      ],
    });
    vi.mocked(api.getMe).mockRejectedValue(new Error('401'));
    vi.mocked(api.devLogin).mockResolvedValue({
      userId: 'u1',
      email: 'alex.rivera@contoso.dev',
      displayName: 'Alex Rivera',
      roles: ['SecurityAdmin'],
      teamIds: [],
      entraGroups: ['g1'],
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Sign in with Microsoft Entra ID/i)).toBeInTheDocument();
      expect(screen.getByText(/Local Development Mode/i)).toBeInTheDocument();
    });

    await userEvent.click(screen.getByText(/Alex Rivera \(Security Admin\)/i));
    expect(api.devLogin).toHaveBeenCalledWith('security-admin');
  });

  it('hides dev personas when devModeEnabled is false', async () => {
    vi.mocked(api.getAuthConfig).mockResolvedValue({
      samlConfigured: true,
      devModeEnabled: false,
      samlLoginUrl: '/api/auth/saml/login',
      samlMetadataUrl: '/api/auth/saml/metadata',
      devPersonas: [],
    });
    vi.mocked(api.getMe).mockRejectedValue(new Error('401'));

    render(
      <MemoryRouter>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Sign in with Microsoft Entra ID/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/Local Development Mode/i)).not.toBeInTheDocument();
  });

  it('renders Dashboard KPIs, MTTR, KEV count, pwn.watch/cve.now hits and Team SLA compliance', async () => {
    vi.mocked(api.getDashboard).mockResolvedValue({
      totalRepositories: 12,
      scannedRepositories: 10,
      totalComponents: 842,
      openFindings: 19,
      kevFindings: 3,
      criticalFindings: 4,
      highFindings: 7,
      mediumFindings: 5,
      lowFindings: 3,
      pwnWatchHits: 2,
      cveNowHits: 5,
      overdueFindings: 1,
      openReports: 2,
      overallMttrHours: 18.4,
      criticalMttrHours: 9.2,
      highMttrHours: 24.5,
      kevMttrHours: 6.0,
      avgOpenAgeHours: 72.0,
      remediatedCount: 14,
      remediatedLast30Days: 11,
      remediationRatePercent: 42.4,
      outstandingByAge: [
        { bucket: '< 7d', count: 10 },
        { bucket: '7-30d', count: 6 },
        { bucket: '30-90d', count: 2 },
        { bucket: '> 90d', count: 1 },
      ],
      teamSlaCompliance: [
        {
          teamId: 't1',
          teamName: 'Platform Engineering',
          openFindings: 6,
          criticalOpen: 2,
          kevOpen: 1,
          overdueFindings: 1,
          resolvedFindings: 14,
          mttrHours: 16.5,
          avgOpenAgeHours: 48.0,
          slaCompliancePercent: 95.0,
          notificationEmails: 'platform@yumait.au',
        },
      ],
      recentScans: [],
      ecosystemBreakdown: [{ ecosystem: 'nuget', componentCount: 320 }],
    });

    vi.mocked(api.getAuthConfig).mockResolvedValue({
      samlConfigured: true,
      devModeEnabled: false,
      samlLoginUrl: '/api/auth/saml/login',
      samlMetadataUrl: '/api/auth/saml/metadata',
      devPersonas: [],
    });
    vi.mocked(api.getMe).mockResolvedValue({
      userId: 'u1',
      email: 'admin@yumait.au',
      displayName: 'Admin',
      roles: ['SecurityAdmin'],
      teamIds: [],
      entraGroups: [],
    });

    render(
      <MemoryRouter>
        <AuthProvider>
          <DashboardPage />
        </AuthProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
      expect(screen.getByText('10 / 12')).toBeInTheDocument();
      expect(screen.getByText('2 / 5')).toBeInTheDocument();
      expect(screen.getByText('Platform Engineering')).toBeInTheDocument();
      expect(screen.getByText('16.5h')).toBeInTheDocument();
      expect(screen.getByText('95%')).toBeInTheDocument();
    });
  });

  it('submits ReportAssignmentDrawer with selected team and optional ticket creation', async () => {
    vi.mocked(api.listTeams).mockResolvedValue([
      {
        id: 'team-1',
        name: 'Payments Core',
        slug: 'payments-core',
        description: '',
        defaultSlaKevDays: 7,
        defaultSlaCriticalDays: 14,
        defaultSlaHighDays: 30,
        defaultSlaMediumDays: 60,
        defaultSlaLowDays: 90,
      },
    ]);
    vi.mocked(api.listUsers).mockResolvedValue([]);
    vi.mocked(api.listActiveTicketingConnectors).mockResolvedValue([
      {
        id: 'conn-1',
        provider: 'Jira',
        name: 'Enterprise Jira',
        baseUrl: 'https://jira.example.com',
        authType: 'Basic',
        username: 'sec',
        hasSecret: true,
        hasWebhookSecret: false,
        configJson: '{}',
        isEnabled: true,
      },
    ]);
    vi.mocked(api.createReport).mockResolvedValue({ status: 'Created', message: 'Assigned', id: 'rep-1' });

    const onAssigned = vi.fn();
    const onClose = vi.fn();

    render(
      <ReportAssignmentDrawer
        open
        onClose={onClose}
        onAssigned={onAssigned}
        repository={{
          id: 'repo-1',
          orgId: 'org-1',
          orgName: 'Contoso',
          projectName: 'FinTech',
          name: 'payments-api',
          defaultBranch: 'main',
          remoteUrl: 'https://dev.azure.com/contoso/FinTech/_git/payments-api',
          tags: [],
          defaultTeamId: 'team-1',
          defaultTeamName: 'Payments Core',
          lastScanStatus: 'Succeeded',
          isEnabled: true,
          componentCount: 42,
          ecosystems: ['nuget'],
          openFindingsCount: 4,
          kevCount: 1,
          criticalCount: 1,
        }}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('Assign SBOM Remediation Report')).toBeInTheDocument();
    });

    await userEvent.click(screen.getByText(/Also raise a ServiceNow \/ Jira ticket/i));
    await userEvent.click(screen.getByRole('button', { name: /Assign Report/i }));

    await waitFor(() => {
      expect(api.createReport).toHaveBeenCalledWith(
        expect.objectContaining({
          repositoryId: 'repo-1',
          assignedTeamId: 'team-1',
          createTicket: true,
          ticketConnectorId: 'conn-1',
        })
      );
      expect(onAssigned).toHaveBeenCalled();
    });
  });
});
