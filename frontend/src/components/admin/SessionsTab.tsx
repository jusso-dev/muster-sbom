import { useEffect, useState } from 'react';
import { LogOut, RefreshCw } from 'lucide-react';
import { api } from '@/api/client';
import type { ActiveSession, SessionPolicy } from '@/api/types';
import { Button, Card, Input, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

function shortAgent(ua?: string | null): string {
  if (!ua) return '—';
  return ua.length > 48 ? `${ua.slice(0, 48)}…` : ua;
}

export function SessionsTab({ notify }: { notify: (m: string) => void }) {
  const [sessions, setSessions] = useState<ActiveSession[] | null>(null);
  const [policy, setPolicy] = useState<SessionPolicy | null>(null);
  const [idle, setIdle] = useState('');
  const [maxSessions, setMaxSessions] = useState('');
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadSessions = async () => setSessions(await api.listSessions());
  useEffect(() => {
    void loadSessions().catch(() => setSessions([]));
    void api.getSessionPolicy().then((p) => {
      setPolicy(p);
      setIdle(String(p.idleTimeoutMinutes));
      setMaxSessions(String(p.maxConcurrentSessions));
    });
  }, []);

  const idleNum = Number(idle);
  const maxNum = Number(maxSessions);
  const idleValid = idle !== '' && Number.isInteger(idleNum) && (idleNum === 0 || (idleNum >= 5 && idleNum <= 1440));
  const maxValid = maxSessions !== '' && Number.isInteger(maxNum) && maxNum >= 0 && maxNum <= 20;

  const savePolicy = async () => {
    setSaving(true);
    try {
      const p = await api.updateSessionPolicy({ idleTimeoutMinutes: idleNum, maxConcurrentSessions: maxNum });
      setPolicy(p);
      setIdle(String(p.idleTimeoutMinutes));
      setMaxSessions(String(p.maxConcurrentSessions));
      notify('Session policy saved.');
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not save the session policy');
    } finally {
      setSaving(false);
    }
  };

  const act = async (id: string, fn: () => Promise<string>) => {
    setBusyId(id);
    try {
      notify(await fn());
      await loadSessions();
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Request failed');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="space-y-4 p-5 text-xs">
        <div>
          <h2 className="text-sm font-semibold text-white">Session policy</h2>
          <p className="mt-0.5 max-w-3xl leading-relaxed text-slate-500">
            Applies to every sign-in method. Changes take effect on each session's next request.
          </p>
        </div>
        {!policy ? (
          <Spinner label="Loading policy…" />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <label className="block space-y-1">
              <span className="text-slate-400">Idle timeout (minutes)</span>
              <Input aria-label="Idle timeout (minutes)" type="number" min={0} max={1440} value={idle} onChange={(e) => setIdle(e.target.value)} />
              <span className={`block text-[11px] ${idleValid ? 'text-slate-500' : 'text-red-300'}`}>5–1440 minutes, or 0 to turn it off.</span>
            </label>
            <label className="block space-y-1">
              <span className="text-slate-400">Max concurrent sessions per user</span>
              <Input aria-label="Max concurrent sessions per user" type="number" min={0} max={20} value={maxSessions} onChange={(e) => setMaxSessions(e.target.value)} />
              <span className={`block text-[11px] ${maxValid ? 'text-slate-500' : 'text-red-300'}`}>
                0–20 (0 = unlimited). When exceeded, the oldest sessions are signed out.
              </span>
            </label>
            <div className="space-y-1">
              <span className="block text-slate-400">Absolute lifetime</span>
              <div className="rounded-lg border border-slate-800 px-3 py-2 font-mono text-slate-200">{policy.absoluteLifetimeHours} hours</div>
              <span className="block text-[11px] text-slate-500">Set in server configuration; read-only here.</span>
            </div>
          </div>
        )}
        <div className="flex justify-end">
          <Button size="sm" disabled={!policy || saving || !idleValid || !maxValid} onClick={() => void savePolicy()}>
            {saving ? 'Saving…' : 'Save policy'}
          </Button>
        </div>
      </Card>

      <Card className="p-5">
        <div className="mb-3 flex items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">Active sessions</h2>
          <Button size="sm" variant="ghost" onClick={() => void loadSessions()}>
            <RefreshCw className="h-3 w-3" aria-hidden="true" /> Refresh
          </Button>
        </div>
        {!sessions ? (
          <Spinner label="Loading sessions…" />
        ) : sessions.length === 0 ? (
          <p className="text-xs text-slate-500">No active sessions.</p>
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">
                <tr>
                  <th className="py-2 pr-3 font-medium">User</th>
                  <th className="py-2 pr-3 font-medium">Method</th>
                  <th className="py-2 pr-3 font-medium">IP</th>
                  <th className="py-2 pr-3 font-medium">Device</th>
                  <th className="py-2 pr-3 font-medium">Signed in</th>
                  <th className="py-2 pr-3 font-medium">Last active</th>
                  <th className="py-2 pr-3 font-medium">Idle expiry</th>
                  <th className="py-2 font-medium"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-slate-100">{s.displayName}</span>
                        {s.isCurrent && (
                          <span className="rounded border border-indigo-500/40 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-indigo-300">
                            This session
                          </span>
                        )}
                      </div>
                      <div className="text-slate-500">{s.email}</div>
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-300">{s.authMethod}</td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-slate-400">{s.ipAddress ?? '—'}</td>
                    <td className="py-2 pr-3 text-slate-400" title={s.userAgent ?? undefined}>{shortAgent(s.userAgent)}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{formatDateTime(s.createdAt)}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{formatDateTime(s.lastSeenAt)}</td>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{s.idleExpiresAt ? formatDateTime(s.idleExpiresAt) : 'Off'}</td>
                    <td className="py-2">
                      <div className="flex justify-end gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          aria-label={`Revoke session for ${s.email}`}
                          title={s.isCurrent ? 'Use Sign out to end your own session' : undefined}
                          disabled={s.isCurrent || busyId === s.id}
                          onClick={() =>
                            void act(s.id, async () => {
                              await api.revokeSession(s.id);
                              return `Session for ${s.email} revoked.`;
                            })
                          }
                        >
                          Revoke
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Sign ${s.email} out everywhere`}
                          disabled={busyId === s.userId}
                          onClick={() => {
                            if (!window.confirm(`Sign ${s.email} out of every session${s.isCurrent ? ', including this one' : ''}?`)) return;
                            void act(s.userId, async () => (await api.revokeUserSessions(s.userId)).message);
                          }}
                        >
                          <LogOut className="h-3 w-3" aria-hidden="true" /> Sign out everywhere
                        </Button>
                      </div>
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
