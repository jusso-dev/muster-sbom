import { useEffect, useState, type ReactNode } from 'react';
import { ChevronDown, Pencil, Plus, Send, Trash2, Zap } from 'lucide-react';
import { api } from '@/api/client';
import type { AzureCloud, SiemAuthMode, SiemDestination, SiemKind, SiemTestResult, UpsertSiemDestinationRequest } from '@/api/types';
import { Button, Card, Input, Select, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

const KIND_LABEL: Record<SiemKind, string> = {
  Sentinel: 'Microsoft Sentinel',
  Splunk: 'Splunk HEC',
  Webhook: 'Signed webhook',
};

const AUTH_LABEL: Record<SiemAuthMode, string> = {
  ManagedIdentity: 'Managed identity',
  ClientSecret: 'App registration (client secret)',
  HecToken: 'HEC token',
  HmacSecret: 'HMAC secret',
};

const SENTINEL_COLUMNS: [string, string][] = [
  ['TimeGenerated', 'datetime'],
  ['EventId', 'long'],
  ['Action', 'string'],
  ['ActorEmail', 'string'],
  ['ActorId', 'string'],
  ['EntityType', 'string'],
  ['EntityId', 'string'],
  ['Details', 'dynamic'],
  ['EntryHash', 'string'],
  ['PrevHash', 'string'],
  ['Product', 'string'],
];

type Form = {
  name: string;
  kind: SiemKind;
  endpointUrl: string;
  authMode: SiemAuthMode;
  azureCloud: AzureCloud;
  tenantId: string;
  clientId: string;
  dcrImmutableId: string;
  streamName: string;
  splunkIndex: string;
  splunkSourceType: string;
  secret: string;
  isEnabled: boolean;
  startFrom: 'Now' | 'Beginning';
};

function blankForm(kind: SiemKind = 'Sentinel'): Form {
  return {
    name: '',
    kind,
    endpointUrl: '',
    authMode: kind === 'Sentinel' ? 'ManagedIdentity' : kind === 'Splunk' ? 'HecToken' : 'HmacSecret',
    azureCloud: 'Public',
    tenantId: '',
    clientId: '',
    dcrImmutableId: '',
    streamName: 'Custom-MusterAudit',
    splunkIndex: '',
    splunkSourceType: 'muster:audit',
    secret: '',
    isEnabled: true,
    startFrom: 'Now',
  };
}

function formFrom(d: SiemDestination): Form {
  return {
    ...blankForm(d.kind),
    name: d.name,
    endpointUrl: d.endpointUrl,
    authMode: d.authMode,
    azureCloud: d.azureCloud ?? 'Public',
    tenantId: d.tenantId ?? '',
    clientId: d.clientId ?? '',
    dcrImmutableId: d.dcrImmutableId ?? '',
    streamName: d.streamName ?? 'Custom-MusterAudit',
    splunkIndex: d.splunkIndex ?? '',
    splunkSourceType: d.splunkSourceType ?? 'muster:audit',
    isEnabled: d.isEnabled,
  };
}

/** Only send the fields that belong to the chosen kind, so stale values from another kind never reach the server. */
function toRequest(f: Form, isNew: boolean): UpsertSiemDestinationRequest {
  const base: UpsertSiemDestinationRequest = {
    name: f.name.trim(),
    kind: f.kind,
    endpointUrl: f.endpointUrl.trim(),
    authMode: f.authMode,
    isEnabled: f.isEnabled,
    secret: f.secret ? f.secret : null,
  };
  if (isNew) base.startFrom = f.startFrom;
  if (f.kind === 'Sentinel') {
    Object.assign(base, {
      azureCloud: f.azureCloud,
      dcrImmutableId: f.dcrImmutableId.trim() || null,
      streamName: f.streamName.trim() || null,
      clientId: f.clientId.trim() || null,
      tenantId: f.authMode === 'ClientSecret' ? f.tenantId.trim() || null : null,
    });
    if (f.authMode === 'ManagedIdentity') base.secret = null;
  } else if (f.kind === 'Splunk') {
    Object.assign(base, { splunkIndex: f.splunkIndex.trim() || null, splunkSourceType: f.splunkSourceType.trim() || null });
  }
  return base;
}

function TestResultLine({ result }: { result: SiemTestResult }) {
  return (
    <div
      role="status"
      className={`rounded-md border px-3 py-2 text-xs ${
        result.success ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-red-500/40 bg-red-500/10 text-red-200'
      }`}
    >
      <span className="font-semibold">{result.success ? 'Test passed' : 'Test failed'}:</span> {result.message}
      {result.tokenSource && <span className="mt-0.5 block text-[11px] opacity-80">Token source: {result.tokenSource}</span>}
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-slate-400">{label}</span>
      {children}
      {hint && <span className="block text-[11px] text-slate-500">{hint}</span>}
    </label>
  );
}

function SentinelHelp() {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-slate-800">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex w-full cursor-pointer items-center justify-between gap-2 px-3 py-2 text-left text-xs font-medium text-slate-200"
      >
        Sentinel setup
        <ChevronDown className={`h-3.5 w-3.5 text-slate-500 transition-transform duration-150 ${open ? 'rotate-180' : ''}`} aria-hidden="true" />
      </button>
      {open && (
        <ol className="list-decimal space-y-2 border-t border-slate-800 px-3 py-3 pl-7 text-[11px] leading-relaxed text-slate-400">
          <li>
            In the Log Analytics workspace behind Sentinel, create a custom table <code className="font-mono text-slate-200">MusterAudit_CL</code> with
            these columns:
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-0.5 font-mono text-[10px] sm:grid-cols-2">
              {SENTINEL_COLUMNS.map(([c, t]) => (
                <span key={c}>
                  <span className="text-slate-200">{c}</span> <span className="text-slate-500">({t})</span>
                </span>
              ))}
            </div>
          </li>
          <li>
            Create a data collection rule (DCR) with an input stream <code className="font-mono text-slate-200">Custom-MusterAudit</code> using the same
            columns, an output to <code className="font-mono text-slate-200">MusterAudit_CL</code>, and transformKql{' '}
            <code className="font-mono text-slate-200">source</code>. Copy its immutable ID (<code className="font-mono">dcr-…</code>) and its logs ingestion
            endpoint (or a DCE's).
          </li>
          <li>
            Grant the VM's managed identity (or the app registration) the <span className="text-slate-200">Monitoring Metrics Publisher</span> role on the
            DCR. Role assignments can take a few minutes to apply.
          </li>
        </ol>
      )}
    </div>
  );
}

function DestinationForm({
  existing,
  onSaved,
  onCancel,
}: {
  existing: SiemDestination | null;
  onSaved: (msg: string) => Promise<void>;
  onCancel: () => void;
}) {
  const isNew = existing === null;
  const [form, setForm] = useState<Form>(existing ? formFrom(existing) : blankForm());
  const [test, setTest] = useState<SiemTestResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (patch: Partial<Form>) => {
    setForm((f) => ({ ...f, ...patch }));
    setTest(null);
  };

  const secretLabel = form.kind === 'Splunk' ? 'HEC token' : form.kind === 'Webhook' ? 'HMAC signing secret' : 'Client secret';
  const showSecret = form.kind !== 'Sentinel' || form.authMode === 'ClientSecret';
  const keepHint = !isNew && existing?.hasSecret ? 'Stored encrypted. Leave blank to keep it.' : undefined;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="space-y-4 p-5 text-xs">
      <h2 className="text-sm font-semibold text-white">{isNew ? 'Add SIEM destination' : `Edit ${existing.name}`}</h2>

      {isNew && (
        <div role="radiogroup" aria-label="Destination type" className="grid grid-cols-3 gap-1 rounded-lg border border-slate-800 p-1">
          {(['Sentinel', 'Splunk', 'Webhook'] as const).map((k) => (
            <button
              key={k}
              type="button"
              role="radio"
              aria-checked={form.kind === k}
              onClick={() => set({ ...blankForm(k), name: form.name, isEnabled: form.isEnabled, startFrom: form.startFrom })}
              className={`cursor-pointer rounded-md px-2 py-1.5 text-xs font-medium transition-colors duration-150 ${
                form.kind === k ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {KIND_LABEL[k]}
            </button>
          ))}
        </div>
      )}

      <Field label="Name">
        <Input aria-label="Destination name" placeholder="e.g. Sentinel (prod)" value={form.name} onChange={(e) => set({ name: e.target.value })} />
      </Field>

      {form.kind === 'Sentinel' && (
        <>
          <Field label="Logs ingestion endpoint URL" hint="HTTPS. The DCR's logs ingestion endpoint, or a data collection endpoint (DCE).">
            <Input
              aria-label="Logs ingestion endpoint URL"
              placeholder="https://my-dcr-abcd.australiaeast-1.ingest.monitor.azure.com"
              value={form.endpointUrl}
              onChange={(e) => set({ endpointUrl: e.target.value })}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="DCR immutable ID">
              <Input aria-label="DCR immutable ID" placeholder="dcr-0123456789abcdef0123456789abcdef" className="font-mono" value={form.dcrImmutableId} onChange={(e) => set({ dcrImmutableId: e.target.value })} />
            </Field>
            <Field label="Stream name">
              <Input aria-label="Stream name" className="font-mono" value={form.streamName} onChange={(e) => set({ streamName: e.target.value })} />
            </Field>
            <Field label="Azure cloud">
              <Select aria-label="Azure cloud" value={form.azureCloud} onChange={(e) => set({ azureCloud: e.target.value as AzureCloud })}>
                <option value="Public">Azure public</option>
                <option value="USGovernment">Azure US Government</option>
                <option value="China">Azure China (21Vianet)</option>
              </Select>
            </Field>
            <Field label="Authentication">
              <Select aria-label="Authentication" value={form.authMode} onChange={(e) => set({ authMode: e.target.value as SiemAuthMode, secret: '' })}>
                <option value="ManagedIdentity">Managed identity (Azure VM, App Service, Container Apps, AKS)</option>
                <option value="ClientSecret">App registration (client secret)</option>
              </Select>
            </Field>
          </div>
          {form.authMode === 'ManagedIdentity' ? (
            <Field label="User-assigned identity client ID (optional)" hint="Leave blank to use the system-assigned identity. No secret is stored.">
              <Input aria-label="User-assigned identity client ID" className="font-mono" value={form.clientId} onChange={(e) => set({ clientId: e.target.value })} />
            </Field>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="Tenant ID">
                <Input aria-label="Tenant ID" className="font-mono" value={form.tenantId} onChange={(e) => set({ tenantId: e.target.value })} />
              </Field>
              <Field label="Client ID">
                <Input aria-label="Client ID" className="font-mono" value={form.clientId} onChange={(e) => set({ clientId: e.target.value })} />
              </Field>
            </div>
          )}
          <SentinelHelp />
        </>
      )}

      {form.kind === 'Splunk' && (
        <>
          <Field label="HEC URL">
            <Input aria-label="HEC URL" placeholder="https://splunk.example.com:8088/services/collector/event" value={form.endpointUrl} onChange={(e) => set({ endpointUrl: e.target.value })} />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Index (optional)">
              <Input aria-label="Index" placeholder="Token default" value={form.splunkIndex} onChange={(e) => set({ splunkIndex: e.target.value })} />
            </Field>
            <Field label="Sourcetype">
              <Input aria-label="Sourcetype" className="font-mono" value={form.splunkSourceType} onChange={(e) => set({ splunkSourceType: e.target.value })} />
            </Field>
          </div>
        </>
      )}

      {form.kind === 'Webhook' && (
        <Field
          label="HTTPS URL"
          hint="Each request carries X-Muster-Signature: sha256=<hex HMAC of the body> and X-Muster-Timestamp. Check both before trusting the payload."
        >
          <Input aria-label="Webhook URL" placeholder="https://hooks.example.com/muster" value={form.endpointUrl} onChange={(e) => set({ endpointUrl: e.target.value })} />
        </Field>
      )}

      {showSecret && (
        <Field label={secretLabel} hint={keepHint ?? 'Encrypted at rest and never shown again.'}>
          <Input aria-label={secretLabel} type="password" autoComplete="new-password" value={form.secret} onChange={(e) => set({ secret: e.target.value })} />
        </Field>
      )}

      {isNew && (
        <fieldset className="space-y-1.5">
          <legend className="mb-1 text-slate-400">Start from</legend>
          <label className="flex cursor-pointer items-center gap-2 text-slate-300">
            <input type="radio" name="siem-start" checked={form.startFrom === 'Now'} onChange={() => set({ startFrom: 'Now' })} />
            New events only
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-slate-300">
            <input type="radio" name="siem-start" checked={form.startFrom === 'Beginning'} onChange={() => set({ startFrom: 'Beginning' })} />
            Replay the entire audit log
          </label>
        </fieldset>
      )}

      <label className="flex cursor-pointer items-center gap-2 text-slate-300">
        <input type="checkbox" checked={form.isEnabled} onChange={(e) => set({ isEnabled: e.target.checked })} />
        Enabled
      </label>

      {test && <TestResultLine result={test} />}
      {error && (
        <p role="alert" className="text-red-300">
          {error}
        </p>
      )}

      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => void run(async () => setTest(await api.testSiemSettings(toRequest(form, isNew))))}
        >
          <Zap className="h-3 w-3" aria-hidden="true" /> Test settings
        </Button>
        <Button
          type="button"
          size="sm"
          disabled={busy || !form.name.trim() || !form.endpointUrl.trim()}
          onClick={() =>
            void run(async () => {
              const body = toRequest(form, isNew);
              const saved = isNew ? await api.createSiemDestination(body) : await api.updateSiemDestination(existing.id, body);
              await onSaved(isNew ? `SIEM destination '${saved.name}' added.` : `SIEM destination '${saved.name}' saved.`);
            })
          }
        >
          {isNew ? 'Add destination' : 'Save changes'}
        </Button>
      </div>
    </Card>
  );
}

export function SiemTab({ notify }: { notify: (m: string) => void }) {
  const [items, setItems] = useState<SiemDestination[] | null>(null);
  const [editing, setEditing] = useState<SiemDestination | 'new' | null>(null);
  const [tests, setTests] = useState<Record<string, SiemTestResult>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => setItems(await api.listSiemDestinations());
  useEffect(() => {
    void load().catch(() => setItems([]));
  }, []);

  if (!items) return <Spinner label="Loading SIEM destinations…" />;

  const act = async (id: string, fn: () => Promise<void>) => {
    setBusyId(id);
    try {
      await fn();
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Request failed');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
          Muster forwards every audit entry, with its hash, to each enabled destination in order. Delivery resumes where it left off after an outage,
          so nothing is skipped. Secrets are encrypted at rest; with a managed identity nothing is stored at all.
        </p>
        {editing === null && (
          <Button size="sm" onClick={() => setEditing('new')}>
            <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add destination
          </Button>
        )}
      </div>

      {editing !== null && (
        <DestinationForm
          key={editing === 'new' ? 'new' : editing.id}
          existing={editing === 'new' ? null : editing}
          onCancel={() => setEditing(null)}
          onSaved={async (msg) => {
            notify(msg);
            setEditing(null);
            await load();
          }}
        />
      )}

      {items.length === 0 && editing === null && (
        <Card className="p-5 text-xs text-slate-500">No SIEM destinations yet. Add Microsoft Sentinel, Splunk or a signed webhook.</Card>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {items.map((d) => (
          <Card key={d.id} className="space-y-3 p-5 text-xs">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-white">{d.name}</span>
                  <span className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-400">{d.kind}</span>
                  <span
                    className={`rounded border px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] ${
                      d.isEnabled ? 'border-emerald-500/40 text-emerald-300' : 'border-slate-700 text-slate-500'
                    }`}
                  >
                    {d.isEnabled ? 'Enabled' : 'Paused'}
                  </span>
                </div>
                <div className="mt-1 truncate text-slate-400" title={d.endpointUrl}>
                  {d.endpointUrl}
                </div>
                <div className="text-[11px] text-slate-500">{AUTH_LABEL[d.authMode] ?? d.authMode}</div>
              </div>
            </div>
            <dl className="grid grid-cols-3 gap-2">
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Delivered</dt>
                <dd className="font-mono text-slate-200">{d.eventsDelivered.toLocaleString()}</dd>
              </div>
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Pending</dt>
                <dd className={`font-mono ${d.pendingEvents > 0 ? 'text-amber-300' : 'text-slate-200'}`}>{d.pendingEvents.toLocaleString()}</dd>
              </div>
              <div>
                <dt className="font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Last delivery</dt>
                <dd className="text-slate-200">{formatDateTime(d.lastDeliveryAt)}</dd>
              </div>
            </dl>
            {d.lastError && <p className="break-words text-red-300">Last error: {d.lastError}</p>}
            {tests[d.id] && <TestResultLine result={tests[d.id]} />}
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                aria-label={`Test ${d.name}`}
                disabled={busyId === d.id}
                onClick={() => void act(d.id, async () => {
                  const r = await api.testSiemDestination(d.id);
                  setTests((t) => ({ ...t, [d.id]: r }));
                })}
              >
                <Zap className="h-3 w-3" aria-hidden="true" /> Test
              </Button>
              <Button
                size="sm"
                variant="outline"
                aria-label={`Send now to ${d.name}`}
                disabled={busyId === d.id || !d.isEnabled}
                onClick={() => void act(d.id, async () => {
                  const r = await api.sendSiemNow(d.id);
                  notify(r.message);
                  await load();
                })}
              >
                <Send className="h-3 w-3" aria-hidden="true" /> Send now
              </Button>
              <Button size="sm" variant="outline" aria-label={`Edit ${d.name}`} onClick={() => setEditing(d)}>
                <Pencil className="h-3 w-3" aria-hidden="true" /> Edit
              </Button>
              <Button
                size="sm"
                variant="ghost"
                aria-label={`Delete ${d.name}`}
                className="hover:text-red-300"
                disabled={busyId === d.id}
                onClick={() => {
                  if (!window.confirm(`Delete SIEM destination '${d.name}'? Events stop forwarding to it.`)) return;
                  void act(d.id, async () => {
                    await api.deleteSiemDestination(d.id);
                    notify(`SIEM destination '${d.name}' deleted.`);
                    await load();
                  });
                }}
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" /> Delete
              </Button>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
