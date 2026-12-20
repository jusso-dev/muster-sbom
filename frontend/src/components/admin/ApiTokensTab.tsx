import { useEffect, useState } from 'react';
import { Check, Copy, KeyRound, Plus } from 'lucide-react';
import { api } from '@/api/client';
import type { ApiToken, ApiTokenRole, CreateApiTokenResult, TeamRecord } from '@/api/types';
import { Button, Card, Input, Select, Spinner } from '@/components/ui/primitives';
import { formatDate, formatDateTime } from '@/lib/utils';

const ROLES: { value: ApiTokenRole; label: string; teamScoped: boolean }[] = [
  { value: 'ReadOnly', label: 'Read only (all teams)', teamScoped: false },
  { value: 'SecurityAnalyst', label: 'Security analyst (all teams)', teamScoped: false },
  { value: 'TeamLead', label: 'Team lead', teamScoped: true },
  { value: 'TeamMember', label: 'Team member', teamScoped: true },
];

const EXPIRY_DAYS = [30, 90, 180, 365];

const STATE_CLASS: Record<ApiToken['state'], string> = {
  Active: 'border-emerald-500/40 text-emerald-300',
  Expired: 'border-amber-500/40 text-amber-300',
  Revoked: 'border-slate-700 text-slate-500',
};

export function ApiTokensTab({ teams, notify }: { teams: TeamRecord[]; notify: (m: string) => void }) {
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [name, setName] = useState('');
  const [role, setRole] = useState<ApiTokenRole>('ReadOnly');
  const [teamIds, setTeamIds] = useState<string[]>([]);
  const [expiresInDays, setExpiresInDays] = useState(90);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreateApiTokenResult | null>(null);
  const [copied, setCopied] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => setTokens(await api.listApiTokens());
  useEffect(() => {
    void load().catch(() => setTokens([]));
  }, []);

  const teamScoped = ROLES.find((r) => r.value === role)?.teamScoped ?? false;
  const teamName = (id: string) => teams.find((t) => t.id === id)?.name ?? id;
  const canCreate = name.trim().length > 0 && (!teamScoped || teamIds.length > 0);

  const create = async () => {
    setCreating(true);
    setError(null);
    try {
      const r = await api.createApiToken({ name: name.trim(), role, teamIds: teamScoped ? teamIds : [], expiresInDays });
      setCreated(r);
      setCopied(false);
      setName('');
      setTeamIds([]);
      notify(`API token '${r.token.name}' created.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not create the token');
    } finally {
      setCreating(false);
    }
  };

  const copy = async () => {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.secret);
      setCopied(true);
    } catch {
      notify('Copy failed. Select the token and copy it manually.');
    }
  };

  return (
    <div className="space-y-6">
      {created && (
        <Card className="space-y-3 border-amber-500/50 p-5 text-xs">
          <div className="flex items-start gap-2">
            <KeyRound className="mt-px h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-white">New token: {created.token.name}</h2>
              <p className="mt-0.5 font-medium text-amber-200">Copy it now — Muster stores only a hash.</p>
            </div>
          </div>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <code
              aria-label="New API token"
              className="min-w-0 flex-1 select-all break-all rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-[12px] text-slate-100"
            >
              {created.secret}
            </code>
            <Button size="sm" variant="secondary" onClick={() => void copy()}>
              {copied ? <Check className="h-3 w-3" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
              {copied ? 'Copied' : 'Copy'}
            </Button>
          </div>
          <p className="text-slate-400">
            Send it as <code className="font-mono text-slate-200">Authorization: Bearer &lt;token&gt;</code>. It expires {formatDate(created.token.expiresAt)}.
          </p>
          <div className="flex justify-end">
            <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
              I've copied it
            </Button>
          </div>
        </Card>
      )}

      <Card className="space-y-4 p-5 text-xs">
        <div>
          <h2 className="text-sm font-semibold text-white">Create API token</h2>
          <p className="mt-0.5 max-w-3xl leading-relaxed text-slate-500">
            For CI pipelines and scripts that read findings or SBOMs. Tokens can't be given SecurityAdmin: admin actions always need a person to sign in.
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <label className="block space-y-1">
            <span className="text-slate-400">Name</span>
            <Input aria-label="Token name" placeholder="e.g. release-gate pipeline" value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="block space-y-1">
            <span className="text-slate-400">Role</span>
            <Select aria-label="Token role" value={role} onChange={(e) => setRole(e.target.value as ApiTokenRole)}>
              {ROLES.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </Select>
          </label>
          <label className="block space-y-1">
            <span className="text-slate-400">Expires after</span>
            <Select aria-label="Token expiry" value={expiresInDays} onChange={(e) => setExpiresInDays(Number(e.target.value))}>
              {EXPIRY_DAYS.map((d) => (
                <option key={d} value={d}>
                  {d} days
                </option>
              ))}
            </Select>
          </label>
        </div>
        {teamScoped && (
          <fieldset className="space-y-1.5">
            <legend className="mb-1 text-slate-400">Teams (required for team roles)</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1.5">
              {teams.map((t) => (
                <label key={t.id} className="flex cursor-pointer items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={teamIds.includes(t.id)}
                    onChange={(e) => setTeamIds(e.target.checked ? [...teamIds, t.id] : teamIds.filter((x) => x !== t.id))}
                  />
                  {t.name}
                </label>
              ))}
            </div>
          </fieldset>
        )}
        {error && (
          <p role="alert" className="text-red-300">
            {error}
          </p>
        )}
        <div className="flex justify-end">
          <Button size="sm" disabled={!canCreate || creating} onClick={() => void create()}>
            <Plus className="h-3.5 w-3.5" aria-hidden="true" /> {creating ? 'Creating…' : 'Create token'}
          </Button>
        </div>
      </Card>

      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold text-white">Tokens</h2>
        {!tokens ? (
          <Spinner label="Loading tokens…" />
        ) : tokens.length === 0 ? (
          <p className="text-xs text-slate-500">No API tokens yet.</p>
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">
                <tr>
                  <th className="py-2 pr-3 font-medium">Name</th>
                  <th className="py-2 pr-3 font-medium">Prefix</th>
                  <th className="py-2 pr-3 font-medium">Role</th>
                  <th className="py-2 pr-3 font-medium">Teams</th>
                  <th className="py-2 pr-3 font-medium">Owner</th>
                  <th className="py-2 pr-3 font-medium">Created</th>
                  <th className="py-2 pr-3 font-medium">Expires</th>
                  <th className="py-2 pr-3 font-medium">Last used</th>
                  <th className="py-2 pr-3 font-medium">State</th>
                  <th className="py-2 font-medium"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td className="py-2 pr-3 font-medium text-slate-100">{t.name}</td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-slate-400">{t.tokenPrefix}…</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-300">{t.role}</td>
                    <td className="py-2 pr-3 text-slate-400">{t.teamIds.length ? t.teamIds.map(teamName).join(', ') : 'All'}</td>
                    <td className="py-2 pr-3 text-slate-400">{t.ownerEmail}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{formatDate(t.createdAt)}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{formatDate(t.expiresAt)}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{t.lastUsedAt ? formatDateTime(t.lastUsedAt) : 'Never'}</td>
                    <td className="py-2 pr-3">
                      <span className={`rounded border px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] ${STATE_CLASS[t.state] ?? ''}`}>{t.state}</span>
                    </td>
                    <td className="py-2 text-right">
                      {t.state === 'Active' && (
                        <Button
                          size="sm"
                          variant="outline"
                          aria-label={`Revoke token ${t.name}`}
                          disabled={busyId === t.id}
                          onClick={async () => {
                            if (!window.confirm(`Revoke '${t.name}'? Anything using it stops working immediately.`)) return;
                            setBusyId(t.id);
                            try {
                              notify((await api.revokeApiToken(t.id)).message);
                              await load();
                            } catch (e) {
                              notify(e instanceof Error ? e.message : 'Could not revoke the token');
                            } finally {
                              setBusyId(null);
                            }
                          }}
                        >
                          Revoke
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
