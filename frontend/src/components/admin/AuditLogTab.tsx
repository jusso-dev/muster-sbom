import { useEffect, useState } from 'react';
import { Download, FileSignature, Filter, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '@/api/client';
import type { AuditIntegrity, AuditLog, AuditLogQuery } from '@/api/types';
import { Button, Card, Input, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

const PAGE_SIZE = 50;

type Filters = { actor: string; action: string; entityType: string; from: string; to: string };
const EMPTY: Filters = { actor: '', action: '', entityType: '', from: '', to: '' };

/** Date inputs give YYYY-MM-DD; send whole-day bounds as ISO timestamps. */
function toQuery(f: Filters): Pick<AuditLogQuery, 'actor' | 'action' | 'entityType' | 'from' | 'to'> {
  return {
    actor: f.actor.trim() || undefined,
    action: f.action.trim() || undefined,
    entityType: f.entityType.trim() || undefined,
    from: f.from ? new Date(`${f.from}T00:00:00`).toISOString() : undefined,
    to: f.to ? new Date(`${f.to}T23:59:59.999`).toISOString() : undefined,
  };
}

const linkClass =
  'inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700';

export function AuditLogTab({ canCheckpoint, notify }: { canCheckpoint: boolean; notify: (m: string) => void }) {
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [applied, setApplied] = useState<Filters>(EMPTY);
  const [items, setItems] = useState<AuditLog[] | null>(null);
  const [nextBeforeId, setNextBeforeId] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [integrity, setIntegrity] = useState<AuditIntegrity | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [signing, setSigning] = useState(false);
  // Bumped after actions that write audit entries (verify, checkpoint), so the list shows them straight away.
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setItems(null);
    setError(null);
    api
      .listAuditLogs({ ...toQuery(applied), limit: PAGE_SIZE })
      .then((page) => {
        if (cancelled) return;
        setItems(page.items);
        setNextBeforeId(page.nextBeforeId);
      })
      .catch((e) => {
        if (cancelled) return;
        setItems([]);
        setError(e instanceof Error ? e.message : 'Could not load the audit log');
      });
    return () => {
      cancelled = true;
    };
  }, [applied, reloadKey]);

  const loadOlder = async () => {
    if (nextBeforeId == null) return;
    setLoadingMore(true);
    try {
      const page = await api.listAuditLogs({ ...toQuery(applied), beforeId: nextBeforeId, limit: PAGE_SIZE });
      setItems((prev) => [...(prev ?? []), ...page.items]);
      setNextBeforeId(page.nextBeforeId);
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not load older entries');
    } finally {
      setLoadingMore(false);
    }
  };

  const verify = async () => {
    setVerifying(true);
    try {
      setIntegrity(await api.verifyAuditChain());
      setReloadKey((k) => k + 1);
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Verification failed');
    } finally {
      setVerifying(false);
    }
  };

  const signCheckpoint = async () => {
    setSigning(true);
    try {
      const r = await api.createAuditCheckpoint();
      notify('message' in r ? r.message : `Signed checkpoint #${r.id} covering ${r.entryCount} entries.`);
      if (integrity) await verify();
      else setReloadKey((k) => k + 1);
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Could not sign a checkpoint');
    } finally {
      setSigning(false);
    }
  };

  const exportParams = toQuery(applied);
  const latest = integrity?.latestCheckpoint ?? null;

  return (
    <div className="space-y-6">
      {/* Integrity */}
      <Card className="space-y-4 p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 space-y-1">
            <h2 className="text-sm font-semibold text-white">Integrity</h2>
            <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
              Every entry is SHA-256 chained to the previous one, and the database refuses edits and deletes. Hourly signed
              checkpoints anchor the chain, so a rewrite of history shows up here even if someone has direct database access.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Button size="sm" onClick={() => void verify()} disabled={verifying}>
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" /> {verifying ? 'Verifying…' : 'Verify chain'}
            </Button>
            {canCheckpoint && (
              <Button size="sm" variant="outline" onClick={() => void signCheckpoint()} disabled={signing}>
                <FileSignature className="h-3.5 w-3.5" aria-hidden="true" /> {signing ? 'Signing…' : 'Sign checkpoint now'}
              </Button>
            )}
          </div>
        </div>

        {integrity && (
          <div
            role="status"
            className={`rounded-lg border px-3 py-2.5 text-xs ${
              integrity.valid
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                : 'border-red-500/40 bg-red-500/10 text-red-200'
            }`}
          >
            <div className="flex items-start gap-2">
              {integrity.valid ? (
                <ShieldCheck className="mt-px h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              ) : (
                <ShieldAlert className="mt-px h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
              )}
              <div className="min-w-0 space-y-0.5">
                <div className="font-semibold">
                  {integrity.valid
                    ? `Chain intact — ${integrity.entriesChecked.toLocaleString()} entries verified, ${integrity.checkpointsChecked} signed checkpoint${integrity.checkpointsChecked === 1 ? '' : 's'}`
                    : `Tampering detected at entry ${integrity.brokenAtEntryId ?? '?'}: ${integrity.problem ?? 'hash mismatch'}`}
                </div>
                <div className="text-[11px] opacity-80">Checked {formatDateTime(integrity.verifiedAt)}</div>
              </div>
            </div>
          </div>
        )}

        <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
          <div className="min-w-0">
            <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Latest checkpoint</dt>
            <dd className="mt-0.5 text-slate-200">
              {latest ? `${formatDateTime(latest.createdAt)} · entry ${latest.lastEntryId}` : integrity ? 'None yet' : '—'}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Checkpoint head hash</dt>
            <dd className="mt-0.5 truncate font-mono text-slate-300" title={latest?.headHash}>
              {latest ? latest.headHash : '—'}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Signing key</dt>
            <dd className="mt-0.5 truncate font-mono text-slate-300">{latest ? latest.keyId : '—'}</dd>
          </div>
        </dl>
      </Card>

      {/* Filters + export */}
      <Card className="space-y-3 p-5">
        <form
          className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2 lg:grid-cols-6"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(draft);
          }}
        >
          <Input aria-label="Actor" placeholder="Actor email" value={draft.actor} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} />
          <Input aria-label="Action" placeholder="Action (e.g. finding.)" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })} />
          <Input aria-label="Entity type" placeholder="Entity type" value={draft.entityType} onChange={(e) => setDraft({ ...draft, entityType: e.target.value })} />
          <Input aria-label="From date" type="date" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
          <Input aria-label="To date" type="date" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
          <div className="flex gap-2">
            <Button type="submit" size="sm" variant="secondary" className="flex-1">
              <Filter className="h-3 w-3" aria-hidden="true" /> Apply
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => {
                setDraft(EMPTY);
                setApplied(EMPTY);
              }}
            >
              Clear
            </Button>
          </div>
        </form>
        <div className="flex flex-wrap items-center gap-2">
          <span className="mr-auto text-xs text-slate-500">Exports use the filters above and include each entry's hashes.</span>
          <a href={api.auditLogExportUrl('jsonl', exportParams)} className={linkClass}>
            <Download className="h-3 w-3" aria-hidden="true" /> Export JSONL
          </a>
          <a href={api.auditLogExportUrl('csv', exportParams)} className={linkClass}>
            <Download className="h-3 w-3" aria-hidden="true" /> Export CSV
          </a>
        </div>
      </Card>

      {/* Entries */}
      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold text-white">Security and remediation audit trail</h2>
        {items === null ? (
          <Spinner label="Loading audit log…" />
        ) : error ? (
          <p role="alert" className="text-xs text-red-300">{error}</p>
        ) : items.length === 0 ? (
          <p className="text-xs text-slate-500">No entries match these filters.</p>
        ) : (
          <div className="relative overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">
                <tr>
                  <th className="py-2 pr-3 font-medium">Time</th>
                  <th className="py-2 pr-3 font-medium">Actor</th>
                  <th className="py-2 pr-3 font-medium">Action</th>
                  <th className="py-2 pr-3 font-medium">Entity</th>
                  <th className="py-2 pr-3 font-medium">Details</th>
                  <th className="py-2 font-medium">Entry hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap py-2 pr-3 text-slate-400">{formatDateTime(a.createdAt)}</td>
                    <td className="py-2 pr-3 text-slate-200">{a.actorEmail}</td>
                    <td className="whitespace-nowrap py-2 pr-3 font-semibold text-indigo-300">{a.action}</td>
                    <td className="py-2 pr-3 text-slate-400">
                      {a.entityType}
                      {a.entityId && <span className="block max-w-[10rem] truncate font-mono text-[10px] text-slate-500" title={a.entityId}>{a.entityId}</span>}
                    </td>
                    <td className="max-w-[18rem] truncate py-2 pr-3 font-mono text-[11px] text-slate-500" title={a.detailsJson}>
                      {a.detailsJson}
                    </td>
                    <td className="whitespace-nowrap py-2 font-mono text-[11px] text-slate-400" title={a.entryHash ?? undefined}>
                      {a.entryHash ? a.entryHash.slice(0, 12) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {nextBeforeId != null && items && items.length > 0 && (
          <div className="mt-3 flex justify-center">
            <Button size="sm" variant="outline" onClick={() => void loadOlder()} disabled={loadingMore}>
              {loadingMore ? 'Loading…' : 'Load older'}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
