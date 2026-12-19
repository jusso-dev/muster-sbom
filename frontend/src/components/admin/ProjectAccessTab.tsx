import { useState } from 'react';
import { FolderLock, ShieldCheck, Plus, Trash2, Users, User as UserIcon, Building2 } from 'lucide-react';
import { api } from '@/api/client';
import type { GroupRoleMapping, ProjectSummary, TeamRecord, UserRecord } from '@/api/types';
import { Badge, Button, Card, Input, Select } from '@/components/ui/primitives';

interface Props {
  projects: ProjectSummary[];
  users: UserRecord[];
  teams: TeamRecord[];
  groupMappings: GroupRoleMapping[];
  onChanged: (message: string) => Promise<void>;
}

export function ProjectAccessTab({ projects, users, teams, groupMappings, onChanged }: Props) {
  const [selectedProjectKey, setSelectedProjectKey] = useState<string>(
    projects[0] ? `${projects[0].orgId}::${projects[0].projectName}` : ''
  );
  const [principalType, setPrincipalType] = useState<'EntraGroup' | 'User' | 'Team'>('EntraGroup');
  const [principalId, setPrincipalId] = useState('');
  const [principalDisplayName, setPrincipalDisplayName] = useState('');
  const [accessLevel, setAccessLevel] = useState<'Lead' | 'Contributor' | 'ReadOnly'>('Contributor');
  const [busy, setBusy] = useState(false);

  const handleGrant = async () => {
    const target = projects.find((p) => `${p.orgId}::${p.projectName}` === selectedProjectKey) ?? projects[0];
    if (!target || !principalId.trim()) return;
    setBusy(true);
    try {
      await api.createProjectGrant({
        orgId: target.orgId,
        projectName: target.projectName,
        principalType,
        principalId: principalId.trim(),
        principalDisplayName: principalDisplayName.trim() || principalId.trim(),
        accessLevel,
      });
      setPrincipalId('');
      setPrincipalDisplayName('');
      await onChanged(`Assigned ${principalType} to project ${target.projectName} (${accessLevel}).`);
    } finally {
      setBusy(false);
    }
  };

  const handlePickPreset = (value: string) => {
    if (!value) return;
    if (principalType === 'User') {
      const u = users.find((x) => x.id === value);
      if (u) {
        setPrincipalId(u.id);
        setPrincipalDisplayName(`${u.displayName} (${u.email})`);
      }
    } else if (principalType === 'Team') {
      const t = teams.find((x) => x.id === value);
      if (t) {
        setPrincipalId(t.id);
        setPrincipalDisplayName(t.name);
      }
    } else {
      const g = groupMappings.find((x) => x.entraGroupId === value);
      if (g) {
        setPrincipalId(g.entraGroupId);
        setPrincipalDisplayName(g.groupDisplayName || g.entraGroupId);
      }
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      <div className="space-y-4 lg:col-span-7">
        <Card className="p-5 space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white flex items-center gap-2">
                <FolderLock className="h-4 w-4 text-indigo-400" />
                Project-Level Isolation (Azure DevOps Projects)
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Assign Users, Entra ID Security Groups, or Teams to specific projects. Once a project has grants, users outside those grants cannot see its repositories, SBOMs, findings, or reports.
              </p>
            </div>
          </div>

          {projects.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No Azure DevOps projects discovered yet. Poll an Azure DevOps organisation first.
            </p>
          ) : (
            <div className="space-y-3">
              {projects.map((p) => {
                const key = `${p.orgId}::${p.projectName}`;
                return (
                  <div
                    key={key}
                    className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-[11px] text-slate-400">{p.orgName}</div>
                        <div className="text-sm font-bold text-white">{p.projectName}</div>
                        <div className="text-xs text-slate-500">
                          {p.repositoryCount} repo(s) · {p.openFindingsCount} open finding(s)
                        </div>
                      </div>
                      <Badge
                        className={
                          p.grantCount > 0
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                        }
                      >
                        <ShieldCheck className="h-3 w-3" />
                        {p.grantCount > 0 ? `Isolated (${p.grantCount} grant${p.grantCount > 1 ? 's' : ''})` : 'Default Team Scope'}
                      </Badge>
                    </div>

                    {p.grants.length > 0 && (
                      <div className="space-y-1.5 border-t border-slate-800/80 pt-2.5">
                        {p.grants.map((g) => (
                          <div
                            key={g.id}
                            className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-1.5 text-xs"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              {g.principalType === 'User' ? (
                                <UserIcon className="h-3.5 w-3.5 text-slate-500 shrink-0" />
                              ) : g.principalType === 'EntraGroup' ? (
                                <Building2 className="h-3.5 w-3.5 text-indigo-400 shrink-0" />
                              ) : (
                                <Users className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                              )}
                              <div className="truncate">
                                <span className="font-medium text-slate-200">{g.principalDisplayName}</span>
                                <span className="ml-2 font-mono text-[10px] text-slate-500">
                                  [{g.principalType}] {g.principalId}
                                </span>
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <Badge className="text-[10px]">{g.accessLevel}</Badge>
                              <button
                                onClick={() =>
                                  void api.deleteProjectGrant(g.id).then(() => onChanged(`Removed grant from ${p.projectName}.`))
                                }
                                className="text-slate-500 hover:text-red-400 cursor-pointer"
                                title="Revoke project access"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>

      <div className="lg:col-span-5">
        <Card className="p-5 space-y-3.5 text-xs">
          <h2 className="text-sm font-semibold text-white">Assign User, Group or Team to Project</h2>
          <div>
            <label className="mb-1 block text-slate-400">Azure DevOps Project</label>
            <Select
              value={selectedProjectKey || (projects[0] ? `${projects[0].orgId}::${projects[0].projectName}` : '')}
              onChange={(e) => setSelectedProjectKey(e.target.value)}
            >
              {projects.map((p) => (
                <option key={`${p.orgId}::${p.projectName}`} value={`${p.orgId}::${p.projectName}`}>
                  {p.orgName} / {p.projectName}
                </option>
              ))}
            </Select>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="mb-1 block text-slate-400">Principal Type</label>
              <Select
                value={principalType}
                onChange={(e) => {
                  setPrincipalType(e.target.value as 'EntraGroup' | 'User' | 'Team');
                  setPrincipalId('');
                  setPrincipalDisplayName('');
                }}
              >
                <option value="EntraGroup">Entra ID Security Group</option>
                <option value="User">Specific User</option>
                <option value="Team">Application Team</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Project Access Level</label>
              <Select
                value={accessLevel}
                onChange={(e) => setAccessLevel(e.target.value as 'Lead' | 'Contributor' | 'ReadOnly')}
              >
                <option value="Lead">Lead (triage, scan, tickets)</option>
                <option value="Contributor">Contributor (update status & comment)</option>
                <option value="ReadOnly">ReadOnly (view & export only)</option>
              </Select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-slate-400">Quick Pick Existing {principalType}</label>
            <Select value="" onChange={(e) => handlePickPreset(e.target.value)}>
              <option value="">Choose from existing...</option>
              {principalType === 'User' &&
                users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.displayName} ({u.email})
                  </option>
                ))}
              {principalType === 'Team' &&
                teams.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              {principalType === 'EntraGroup' &&
                groupMappings.map((g) => (
                  <option key={g.id} value={g.entraGroupId}>
                    {g.groupDisplayName || g.entraGroupId} ({g.role})
                  </option>
                ))}
            </Select>
          </div>

          <div>
            <label className="mb-1 block text-slate-400">
              {principalType === 'EntraGroup'
                ? 'Entra Group Object ID (GUID)'
                : principalType === 'User'
                  ? 'User ID or Email'
                  : 'Team ID'}
            </label>
            <Input
              placeholder={principalType === 'EntraGroup' ? '00000000-0000-0000-0000-000000000000' : 'user@yumait.au or GUID'}
              value={principalId}
              onChange={(e) => setPrincipalId(e.target.value)}
            />
          </div>

          <div>
            <label className="mb-1 block text-slate-400">Display Label</label>
            <Input
              placeholder="e.g. SG-FinTech-Engineers"
              value={principalDisplayName}
              onChange={(e) => setPrincipalDisplayName(e.target.value)}
            />
          </div>

          <Button size="sm" disabled={busy || projects.length === 0 || !principalId.trim()} onClick={() => void handleGrant()}>
            <Plus className="h-3.5 w-3.5" />
            Grant Isolated Project Access
          </Button>
        </Card>
      </div>
    </div>
  );
}
