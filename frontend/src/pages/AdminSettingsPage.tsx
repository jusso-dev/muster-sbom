import React, { useEffect, useState } from 'react';
import {
  Shield,
  Users,
  GitBranch,
  Radio,
  Ticket,
  Bell,
  RefreshCw,
  Trash2,
  Plus,
  History,
  FolderLock,
  Mail,
  CalendarClock,
} from 'lucide-react';
import { api } from '@/api/client';
import type {
  AcsEmailSettings,
  AuditLog,
  AutoTicketRule,
  AzureDevOpsOrg,
  EmailDispatchLog,
  EmailTemplate,
  GroupRoleMapping,
  NotificationChannel,
  ProjectSummary,
  SamlSettings,
  TeamRecord,
  ThreatIntelFeed,
  TicketingConnector,
  UserRecord,
} from '@/api/types';
import { Badge, Button, Card, Input, Select, Spinner, Textarea, PageHeader } from '@/components/ui/primitives';
import { ProjectAccessTab } from '@/components/admin/ProjectAccessTab';
import { AcsEmailTemplatesTab } from '@/components/admin/AcsEmailTemplatesTab';
import { SchedulesTab } from '@/components/admin/SchedulesTab';
import { CveSourcesTab } from '@/components/admin/CveSourcesTab';
import { useAuth } from '@/auth/AuthContext';
import { formatDateTime } from '@/lib/utils';

type Tab = 'saml' | 'projects' | 'teams' | 'azdo' | 'feeds' | 'schedules' | 'acs' | 'ticketing' | 'notifications' | 'audit';

export function AdminSettingsPage() {
  const { isSecurityAdmin } = useAuth();
  const [tab, setTab] = useState<Tab>('saml');
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<string | null>(null);

  const [saml, setSaml] = useState<SamlSettings | null>(null);
  const [mappings, setMappings] = useState<GroupRoleMapping[]>([]);
  const [teams, setTeams] = useState<TeamRecord[]>([]);
  const [orgs, setOrgs] = useState<AzureDevOpsOrg[]>([]);
  const [feeds, setFeeds] = useState<ThreatIntelFeed[]>([]);
  const [connectors, setConnectors] = useState<TicketingConnector[]>([]);
  const [autoRules, setAutoRules] = useState<AutoTicketRule[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [acsSettings, setAcsSettings] = useState<AcsEmailSettings | null>(null);
  const [emailTemplates, setEmailTemplates] = useState<EmailTemplate[]>([]);
  const [emailLogs, setEmailLogs] = useState<EmailDispatchLog[]>([]);

  // Form states
  const [newMapping, setNewMapping] = useState({ entraGroupId: '', groupDisplayName: '', role: 'TeamMember', teamId: '' });
  const [newTeam, setNewTeam] = useState({ name: '', description: '', entraGroupId: '', notificationEmails: '' });
  const [newOrg, setNewOrg] = useState({
    provider: 'AzureDevOps' as 'AzureDevOps' | 'GitHub',
    name: '', organizationUrl: 'https://dev.azure.com/', authType: 'Pat', secret: '',
    tenantId: '', clientId: '', includeProjectsFilter: '', excludeProjectsFilter: '',
    includeReposFilter: '', excludeReposFilter: '', tagFilter: '', pollIntervalMinutes: 60, isEnabled: true,
  });
  const [newConnector, setNewConnector] = useState({
    provider: 'Jira', name: '', baseUrl: '', authType: 'Basic', username: '', secret: '',
    webhookSecret: '', configJson: '{"projectKey":"SEC","issueType":"Bug","apiVersion":"2"}', isEnabled: true,
  });
  const [newChannel, setNewChannel] = useState({
    channelType: 'Slack', name: '', endpointOrHost: '', secret: '', configJson: '{}',
    notifyOnAssignment: true, notifyOnKev: true, notifyOnSlaBreach: true, isEnabled: true,
  });
  const [graphSecretInput, setGraphSecretInput] = useState('');

  const notify = (msg: string) => {
    setBanner(msg);
    setTimeout(() => setBanner(null), 4500);
  };

  const loadAll = async () => {
    setLoading(true);
    try {
      const [s, m, t, o, f, c, ar, ch, al, prj, usrs, acs, tpls, elogs] = await Promise.all([
        api.getSamlSettings(),
        api.listGroupMappings(),
        api.listTeams(),
        api.listAzDoOrgs(),
        api.listThreatFeeds(),
        api.listAdminConnectors(),
        api.listAutoTicketRules(),
        api.listNotificationChannels(),
        api.listAuditLogs(),
        api.listAdminProjects(),
        api.listUsers(),
        api.getAcsEmailSettings(),
        api.listEmailTemplates(),
        api.listEmailLogs(),
      ]);
      setSaml(s);
      setMappings(m);
      setTeams(t);
      setOrgs(o);
      setFeeds(f);
      setConnectors(c);
      setAutoRules(ar);
      setChannels(ch);
      setAuditLogs(al);
      setProjects(prj);
      setUsers(usrs);
      setAcsSettings(acs);
      setEmailTemplates(tpls);
      setEmailLogs(elogs);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleSaveSaml = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!saml) return;
    await api.saveSamlSettings({
      ...saml,
      graphClientSecret: graphSecretInput || undefined,
    });
    setGraphSecretInput('');
    notify('Entra ID SAML 2.0 configuration saved (secrets encrypted at rest).');
    await loadAll();
  };

  const tabs: { key: Tab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { key: 'saml', label: 'Entra ID SAML & Roles', icon: Shield },
    { key: 'projects', label: 'Project Access Isolation', icon: FolderLock },
    { key: 'acs', label: 'ACS Email & Templates', icon: Mail },
    { key: 'teams', label: 'Teams & SLAs', icon: Users },
    { key: 'azdo', label: 'Source connections', icon: GitBranch },
    { key: 'feeds', label: 'CVE sources & MTTR', icon: Radio },
    { key: 'schedules', label: 'Schedules', icon: CalendarClock },
    { key: 'ticketing', label: 'ServiceNow & Jira', icon: Ticket },
    { key: 'notifications', label: 'Webhooks & Chat', icon: Bell },
    { key: 'audit', label: 'Audit Log', icon: History },
  ];

  if (loading) return <Spinner label="Loading admin configuration..." />;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Entra ID SAML and group-to-role mappings, project access, Azure DevOps and GitHub connections, threat-intel feeds, ticketing, email and notifications."
        actions={
          banner && (
            <span role="status" className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs text-emerald-300">
              {banner}
            </span>
          )
        }
      />

      <div role="tablist" aria-label="Settings sections" className="-mx-4 flex gap-1 overflow-x-auto border-b border-slate-800 px-4 sm:mx-0 sm:px-0">
        {tabs.map((t) => {
          const Icon = t.icon;
          const active = tab === t.key;
          return (
            <button
              key={t.key}
              role="tab"
              aria-selected={active}
              onClick={() => setTab(t.key)}
              className={`-mb-px flex shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 py-2.5 text-xs font-medium cursor-pointer transition-colors duration-150 ${
                active
                  ? 'border-indigo-500 text-white'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* SAML & Group Mappings */}
      {tab === 'saml' && saml && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card className="p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Microsoft Entra ID SAML 2.0 Settings</h2>
              <a
                href="/api/auth/saml/metadata"
                target="_blank"
                rel="noreferrer"
                className="text-xs text-indigo-400 hover:underline"
              >
                Download SP Metadata XML
              </a>
            </div>
            <form onSubmit={(e) => void handleSaveSaml(e)} className="space-y-3 text-xs">
              <div>
                <label className="block mb-1 text-slate-400">SP Entity ID (Identifier)</label>
                <Input value={saml.entityId} onChange={(e) => setSaml({ ...saml, entityId: e.target.value })} />
              </div>
              <div>
                <label className="block mb-1 text-slate-400">Assertion Consumer Service (ACS) URL</label>
                <Input value={saml.acsUrl} onChange={(e) => setSaml({ ...saml, acsUrl: e.target.value })} />
              </div>
              <div>
                <label className="block mb-1 text-slate-400">Entra ID IdP Entity ID</label>
                <Input value={saml.idpEntityId} onChange={(e) => setSaml({ ...saml, idpEntityId: e.target.value })} />
              </div>
              <div>
                <label className="block mb-1 text-slate-400">Entra ID Login URL (SSO)</label>
                <Input value={saml.idpSsoUrl} onChange={(e) => setSaml({ ...saml, idpSsoUrl: e.target.value })} />
              </div>
              <div>
                <label className="block mb-1 text-slate-400">Entra ID Logout URL (SLO)</label>
                <Input value={saml.idpSloUrl} onChange={(e) => setSaml({ ...saml, idpSloUrl: e.target.value })} />
              </div>
              <div>
                <label className="block mb-1 text-slate-400">IdP Token Signing Certificate (PEM)</label>
                <Textarea
                  rows={4}
                  placeholder="-----BEGIN CERTIFICATE-----..."
                  value={saml.idpSigningCertPem}
                  onChange={(e) => setSaml({ ...saml, idpSigningCertPem: e.target.value })}
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block mb-1 text-slate-400">Graph Tenant ID (Overage)</label>
                  <Input value={saml.graphTenantId} onChange={(e) => setSaml({ ...saml, graphTenantId: e.target.value })} />
                </div>
                <div>
                  <label className="block mb-1 text-slate-400">Graph Client ID</label>
                  <Input value={saml.graphClientId} onChange={(e) => setSaml({ ...saml, graphClientId: e.target.value })} />
                </div>
              </div>
              <div>
                <label className="block mb-1 text-slate-400">
                  Graph Client Secret {saml.hasGraphClientSecret ? '(stored encrypted — leave blank to keep)' : ''}
                </label>
                <Input
                  type="password"
                  placeholder="Enter new client secret..."
                  value={graphSecretInput}
                  onChange={(e) => setGraphSecretInput(e.target.value)}
                />
              </div>
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={saml.allowIdpInitiated}
                  onChange={(e) => setSaml({ ...saml, allowIdpInitiated: e.target.checked })}
                />
                Allow IdP-initiated SAML assertions (MyApps portal)
              </label>
              <Button type="submit" size="sm">Save SAML Configuration</Button>
            </form>
          </Card>

          <Card className="p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Entra ID Group-to-Role Mappings</h2>
            <div className="space-y-2">
              {mappings.map((m) => (
                <div key={m.id} className="flex items-center justify-between rounded-lg border border-slate-800 px-3 py-2 text-xs">
                  <div>
                    <div className="font-semibold text-white">{m.groupDisplayName || m.entraGroupId}</div>
                    <div className="font-mono text-[10px] text-slate-400">{m.entraGroupId}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge className="bg-indigo-500/15 text-indigo-300 border-indigo-500/30">{m.role}</Badge>
                    <button
                      onClick={() => void api.deleteGroupMapping(m.id).then(loadAll)}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <div className="space-y-2 border-t border-slate-800 pt-4 text-xs">
              <div className="font-semibold text-slate-300">Add Group Mapping</div>
              <Input
                placeholder="Entra Group Object ID (GUID)"
                value={newMapping.entraGroupId}
                onChange={(e) => setNewMapping({ ...newMapping, entraGroupId: e.target.value })}
              />
              <Input
                placeholder="Display Name (e.g. SG-AppSec-Analysts)"
                value={newMapping.groupDisplayName}
                onChange={(e) => setNewMapping({ ...newMapping, groupDisplayName: e.target.value })}
              />
              <div className="grid grid-cols-2 gap-2">
                <Select value={newMapping.role} onChange={(e) => setNewMapping({ ...newMapping, role: e.target.value })}>
                  <option value="SecurityAdmin">SecurityAdmin</option>
                  <option value="SecurityAnalyst">SecurityAnalyst</option>
                  <option value="TeamLead">TeamLead</option>
                  <option value="TeamMember">TeamMember</option>
                  <option value="ReadOnly">ReadOnly</option>
                </Select>
                <Select value={newMapping.teamId} onChange={(e) => setNewMapping({ ...newMapping, teamId: e.target.value })}>
                  <option value="">Global (no specific team)</option>
                  {teams.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </Select>
              </div>
              <Button
                size="sm"
                onClick={async () => {
                  await api.createGroupMapping({
                    ...newMapping,
                    teamId: newMapping.teamId || null,
                  });
                  setNewMapping({ entraGroupId: '', groupDisplayName: '', role: 'TeamMember', teamId: '' });
                  notify('Group mapping added.');
                  await loadAll();
                }}
              >
                <Plus className="h-3.5 w-3.5" /> Add Mapping
              </Button>
            </div>
          </Card>
        </div>
      )}

      {/* Project-Level Isolation */}
      {tab === 'projects' && (
        <ProjectAccessTab
          projects={projects}
          users={users}
          teams={teams}
          groupMappings={mappings}
          onChanged={async (msg) => {
            notify(msg);
            await loadAll();
          }}
        />
      )}

      {/* Azure Communication Services Email & Custom Themed Templates */}
      {tab === 'acs' && acsSettings && (
        <AcsEmailTemplatesTab
          acs={acsSettings}
          templates={emailTemplates}
          logs={emailLogs}
          onChanged={async (msg) => {
            notify(msg);
            await loadAll();
          }}
        />
      )}

      {/* Teams */}
      {tab === 'teams' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card className="p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Engineering Teams</h2>
            {teams.map((t) => (
              <div key={t.id} className="flex items-start justify-between rounded-lg border border-slate-800 p-3 text-xs">
                <div>
                  <div className="font-semibold text-white">{t.name}</div>
                  <div className="text-slate-400">{t.description}</div>
                  <div className="mt-1 text-[11px] text-slate-500">
                    SLAs: KEV {t.defaultSlaKevDays}d · Crit {t.defaultSlaCriticalDays}d · High {t.defaultSlaHighDays}d
                    {t.notificationEmails && <span className="ml-2 text-slate-300">Emails: {t.notificationEmails}</span>}
                  </div>
                </div>
                <button
                  onClick={() => void api.deleteTeam(t.id).then(loadAll)}
                  className="text-slate-500 hover:text-red-400 cursor-pointer"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </Card>
          <Card className="p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Create Team</h2>
            <Input placeholder="Team Name" value={newTeam.name} onChange={(e) => setNewTeam({ ...newTeam, name: e.target.value })} />
            <Input placeholder="Description" value={newTeam.description} onChange={(e) => setNewTeam({ ...newTeam, description: e.target.value })} />
            <Input placeholder="Entra Group Object ID (optional)" value={newTeam.entraGroupId} onChange={(e) => setNewTeam({ ...newTeam, entraGroupId: e.target.value })} />
            <Input placeholder="Reminder / Escalation Emails (comma-separated, e.g. lead@yumait.au)" value={newTeam.notificationEmails} onChange={(e) => setNewTeam({ ...newTeam, notificationEmails: e.target.value })} />
            <Button
              size="sm"
              onClick={async () => {
                await api.createTeam({
                  name: newTeam.name,
                  description: newTeam.description,
                  entraGroupId: newTeam.entraGroupId || null,
                  notificationEmails: newTeam.notificationEmails,
                });
                setNewTeam({ name: '', description: '', entraGroupId: '', notificationEmails: '' });
                notify('Team created.');
                await loadAll();
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Create Team
            </Button>
          </Card>
        </div>
      )}

      {/* Source connections: Azure DevOps organisations and GitHub organisations/users */}
      {tab === 'azdo' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card className="p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Connected sources</h2>
            {orgs.length === 0 && <p className="text-xs text-slate-500">No Azure DevOps or GitHub connections yet.</p>}
            {orgs.map((o) => (
              <div key={o.id} className="rounded-lg border border-slate-800 p-3 text-xs space-y-2">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white">{o.name}</span>
                      <span className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-400">
                        {o.provider === 'GitHub' ? 'GitHub' : 'Azure DevOps'}
                      </span>
                    </div>
                    <div className="truncate text-slate-400">{o.organizationUrl} ({o.authType === 'GitHubApp' ? 'GitHub App' : o.authType})</div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        try {
                          const r = await api.pollAzDoOrg(o.id, false);
                          notify(r.message);
                          await loadAll();
                        } catch (e) {
                          notify(e instanceof Error ? e.message : 'Poll failed');
                        }
                      }}
                    >
                      <RefreshCw className="h-3 w-3" /> Poll now
                    </Button>
                    <button
                      aria-label={`Delete ${o.name}`}
                      onClick={() => void api.deleteAzDoOrg(o.id).then(loadAll)}
                      className="text-slate-500 hover:text-red-400 cursor-pointer"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>
                <div className="text-[11px] text-slate-500">
                  Every {o.pollIntervalMinutes}m · Last polled {formatDateTime(o.lastPolledAt)}
                  {o.lastError && <span className="text-red-400 ml-2">Error: {o.lastError}</span>}
                </div>
              </div>
            ))}
          </Card>

          <Card className="p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Connect a source</h2>
            <div role="radiogroup" aria-label="Source provider" className="grid grid-cols-2 gap-1 rounded-lg border border-slate-800 p-1">
              {(['AzureDevOps', 'GitHub'] as const).map((p) => (
                <button
                  key={p}
                  role="radio"
                  aria-checked={newOrg.provider === p}
                  onClick={() =>
                    setNewOrg({
                      ...newOrg,
                      provider: p,
                      authType: 'Pat',
                      organizationUrl: p === 'GitHub' ? 'https://github.com/' : 'https://dev.azure.com/',
                    })
                  }
                  className={`rounded-md px-3 py-1.5 text-xs font-medium cursor-pointer transition-colors duration-150 ${
                    newOrg.provider === p ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {p === 'GitHub' ? 'GitHub' : 'Azure DevOps'}
                </button>
              ))}
            </div>
            <Input aria-label="Display name" placeholder="Display name" value={newOrg.name} onChange={(e) => setNewOrg({ ...newOrg, name: e.target.value })} />
            <Input
              aria-label="Organisation URL"
              placeholder={newOrg.provider === 'GitHub' ? 'https://github.com/my-org (or https://ghes.example.com/my-org)' : 'https://dev.azure.com/my-org'}
              value={newOrg.organizationUrl}
              onChange={(e) => setNewOrg({ ...newOrg, organizationUrl: e.target.value })}
            />
            <div className="grid grid-cols-2 gap-2">
              <Select aria-label="Authentication" value={newOrg.authType} onChange={(e) => setNewOrg({ ...newOrg, authType: e.target.value })}>
                {newOrg.provider === 'GitHub' ? (
                  <>
                    <option value="Pat">Personal access token</option>
                    <option value="GitHubApp">GitHub App</option>
                  </>
                ) : (
                  <>
                    <option value="Pat">Personal Access Token (PAT)</option>
                    <option value="ServicePrincipal">Entra Service Principal</option>
                    <option value="WorkloadIdentity">Entra Workload Identity</option>
                  </>
                )}
              </Select>
              <Input
                type="number"
                aria-label="Poll interval in minutes"
                placeholder="Poll interval (min)"
                value={newOrg.pollIntervalMinutes}
                onChange={(e) => setNewOrg({ ...newOrg, pollIntervalMinutes: Number(e.target.value) })}
              />
            </div>
            {newOrg.provider === 'GitHub' && newOrg.authType === 'GitHubApp' && (
              <div className="grid grid-cols-2 gap-2">
                <Input aria-label="GitHub App client ID" placeholder="App client ID (Iv1.…)" value={newOrg.clientId} onChange={(e) => setNewOrg({ ...newOrg, clientId: e.target.value })} />
                <Input aria-label="Installation ID" placeholder="Installation ID" inputMode="numeric" value={newOrg.tenantId} onChange={(e) => setNewOrg({ ...newOrg, tenantId: e.target.value })} />
              </div>
            )}
            {newOrg.provider === 'GitHub' && newOrg.authType === 'GitHubApp' ? (
              <Textarea
                aria-label="GitHub App private key"
                rows={4}
                className="font-mono text-[11px]"
                placeholder="-----BEGIN RSA PRIVATE KEY----- (encrypted at rest)"
                value={newOrg.secret}
                onChange={(e) => setNewOrg({ ...newOrg, secret: e.target.value })}
              />
            ) : (
              <Input
                type="password"
                aria-label="Secret"
                placeholder={
                  newOrg.provider === 'GitHub'
                    ? 'Fine-grained PAT with Contents: read and Metadata: read (encrypted at rest)'
                    : newOrg.authType === 'Pat'
                      ? 'Azure DevOps PAT (encrypted at rest)'
                      : 'Client Secret (optional for Workload Identity)'
                }
                value={newOrg.secret}
                onChange={(e) => setNewOrg({ ...newOrg, secret: e.target.value })}
              />
            )}
            <div className="grid grid-cols-2 gap-2">
              <Input
                aria-label={newOrg.provider === 'GitHub' ? 'Include repos' : 'Include projects'}
                placeholder={newOrg.provider === 'GitHub' ? 'Include repos (e.g. api-*,web-*)' : 'Include projects (e.g. Core*,Fin*)'}
                value={newOrg.provider === 'GitHub' ? newOrg.includeReposFilter : newOrg.includeProjectsFilter}
                onChange={(e) =>
                  setNewOrg(
                    newOrg.provider === 'GitHub'
                      ? { ...newOrg, includeReposFilter: e.target.value }
                      : { ...newOrg, includeProjectsFilter: e.target.value },
                  )
                }
              />
              <Input aria-label="Exclude repos" placeholder="Exclude repos (e.g. *-archive)" value={newOrg.excludeReposFilter} onChange={(e) => setNewOrg({ ...newOrg, excludeReposFilter: e.target.value })} />
            </div>
            {newOrg.provider === 'GitHub' && (
              <Input aria-label="Topic filter" placeholder="Only repos with topic (optional, e.g. production)" value={newOrg.tagFilter} onChange={(e) => setNewOrg({ ...newOrg, tagFilter: e.target.value })} />
            )}
            <Button
              size="sm"
              onClick={async () => {
                try {
                  await api.createAzDoOrg(newOrg);
                  notify(newOrg.provider === 'GitHub' ? 'GitHub connection added.' : 'Azure DevOps organisation connected.');
                  await loadAll();
                } catch (e) {
                  notify(e instanceof Error ? e.message : 'Could not add connection');
                }
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Add connection
            </Button>
            <p className="text-[11px] leading-relaxed text-slate-500">
              {newOrg.provider === 'GitHub'
                ? 'GitHub repositories are grouped by owner, so project access grants apply per GitHub organisation or user. Archived and empty repositories are skipped.'
                : 'Projects map to project access grants. Empty and disabled repositories are skipped.'}
            </p>
          </Card>
        </div>
      )}

      {/* CVE sources (built-in + user-added) and the MTTR definition */}
      {tab === 'feeds' && <CveSourcesTab feeds={feeds} canEdit={isSecurityAdmin} notify={notify} reload={loadAll} />}

      {/* Built-in job scheduler */}
      {tab === 'schedules' && <SchedulesTab canEdit={isSecurityAdmin} notify={notify} />}

      {/* Ticketing Connectors & Auto Rules */}
      {tab === 'ticketing' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card className="p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">ServiceNow & Jira Connectors</h2>
            {connectors.map((c) => (
              <div key={c.id} className="flex items-center justify-between rounded-lg border border-slate-800 p-3 text-xs">
                <div>
                  <div className="font-semibold text-white">[{c.provider}] {c.name}</div>
                  <div className="text-slate-400">{c.baseUrl}</div>
                  <div className="text-[10px] font-mono text-slate-500">
                    Webhook URL: /api/webhooks/{c.provider.toLowerCase()}/{c.id}
                  </div>
                </div>
                <button
                  onClick={() => void api.deleteTicketingConnector(c.id).then(loadAll)}
                  className="text-slate-500 hover:text-red-400 cursor-pointer"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
            {autoRules.length > 0 && (
              <div className="pt-2 border-t border-slate-800 space-y-1.5">
                <div className="text-xs font-semibold text-slate-300">Auto-Ticketing Rules</div>
                {autoRules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between text-xs text-slate-400">
                    <span>{r.name} (KEV: {r.triggerOnKev ? 'Yes' : 'No'}, Min: {r.minSeverity})</span>
                    <button onClick={() => void api.deleteAutoTicketRule(r.id).then(loadAll)} className="text-slate-500 hover:text-red-400 cursor-pointer">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card className="p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Add Ticketing Connector</h2>
            <div className="grid grid-cols-2 gap-2">
              <Select value={newConnector.provider} onChange={(e) => setNewConnector({ ...newConnector, provider: e.target.value })}>
                <option value="Jira">Jira (Cloud / Data Center)</option>
                <option value="ServiceNow">ServiceNow (Incident / VR)</option>
              </Select>
              <Input placeholder="Connector Name" value={newConnector.name} onChange={(e) => setNewConnector({ ...newConnector, name: e.target.value })} />
            </div>
            <Input placeholder="Base URL (e.g. https://company.atlassian.net)" value={newConnector.baseUrl} onChange={(e) => setNewConnector({ ...newConnector, baseUrl: e.target.value })} />
            <div className="grid grid-cols-2 gap-2">
              <Input placeholder="Username / Email" value={newConnector.username} onChange={(e) => setNewConnector({ ...newConnector, username: e.target.value })} />
              <Input type="password" placeholder="API Token / Password" value={newConnector.secret} onChange={(e) => setNewConnector({ ...newConnector, secret: e.target.value })} />
            </div>
            <Input type="password" placeholder="Inbound Webhook Secret (optional)" value={newConnector.webhookSecret} onChange={(e) => setNewConnector({ ...newConnector, webhookSecret: e.target.value })} />
            <Textarea rows={3} value={newConnector.configJson} onChange={(e) => setNewConnector({ ...newConnector, configJson: e.target.value })} />
            <Button
              size="sm"
              onClick={async () => {
                await api.createTicketingConnector(newConnector);
                notify('Ticketing connector saved.');
                await loadAll();
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Add Connector
            </Button>
          </Card>
        </div>
      )}

      {/* Notifications */}
      {tab === 'notifications' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card className="p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Configured Notification Channels</h2>
            {channels.length === 0 ? (
              <p className="text-xs text-slate-500">No notification channels configured yet.</p>
            ) : (
              channels.map((ch) => (
                <div key={ch.id} className="flex items-center justify-between rounded-lg border border-slate-800 p-3 text-xs">
                  <div>
                    <div className="font-semibold text-white">[{ch.channelType}] {ch.name}</div>
                    <div className="text-slate-400">{ch.endpointOrHost}</div>
                  </div>
                  <button
                    onClick={() => void api.deleteNotificationChannel(ch.id).then(loadAll)}
                    className="text-slate-500 hover:text-red-400 cursor-pointer"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              ))
            )}
          </Card>
          <Card className="p-5 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-white">Add Notification Channel</h2>
            <div className="grid grid-cols-2 gap-2">
              <Select value={newChannel.channelType} onChange={(e) => setNewChannel({ ...newChannel, channelType: e.target.value })}>
                <option value="Slack">Slack Webhook</option>
                <option value="Teams">Microsoft Teams</option>
                <option value="Webhook">Generic HMAC Webhook</option>
                <option value="Email">Email (SMTP)</option>
              </Select>
              <Input placeholder="Channel Name" value={newChannel.name} onChange={(e) => setNewChannel({ ...newChannel, name: e.target.value })} />
            </div>
            <Input placeholder="Webhook URL or SMTP Host" value={newChannel.endpointOrHost} onChange={(e) => setNewChannel({ ...newChannel, endpointOrHost: e.target.value })} />
            <Input type="password" placeholder="Signing Secret / SMTP Password (optional)" value={newChannel.secret} onChange={(e) => setNewChannel({ ...newChannel, secret: e.target.value })} />
            <Button
              size="sm"
              onClick={async () => {
                await api.createNotificationChannel(newChannel);
                notify('Notification channel added.');
                await loadAll();
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Add Channel
            </Button>
          </Card>
        </div>
      )}

      {/* Audit Log */}
      {tab === 'audit' && (
        <Card className="p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Security & Remediation Audit Trail</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400 uppercase">
                <tr>
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Actor</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Entity</th>
                  <th className="py-2">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {auditLogs.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2 pr-3 text-slate-400">{formatDateTime(a.createdAt)}</td>
                    <td className="py-2 pr-3 text-slate-200">{a.actorEmail}</td>
                    <td className="py-2 pr-3 font-semibold text-indigo-300">{a.action}</td>
                    <td className="py-2 pr-3 text-slate-400">{a.entityType}</td>
                    <td className="py-2 font-mono text-[11px] text-slate-500">{a.detailsJson}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
