import { useEffect, useState } from 'react';
import { FlaskConical, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { api } from '@/api/client';
import type { CveSourceTestResult, MttrSettings, MttrStartMode, ScheduledJob, ThreatIntelFeed, VerificationPolicy } from '@/api/types';
import { Button, Card, Input, Select, Textarea } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';
import { describeCron, ScheduleEditor } from '@/components/admin/SchedulesTab';

const PRESETS: { value: string; label: string; hint: string; example: string }[] = [
  { value: 'Generic', label: 'Generic JSON list', hint: 'Map your own field paths below.', example: 'https://intel.example.com/cves.json' },
  { value: 'Nvd2', label: 'NVD CVE API 2.0', hint: 'API key is sent as the apiKey header.', example: 'https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=…' },
  { value: 'Cve5', label: 'CVE JSON 5 record', hint: 'One CVE Services / cvelistV5 record.', example: 'https://cveawg.mitre.org/api/cve/CVE-2024-3094' },
  { value: 'Kev', label: 'KEV-style list', hint: 'Every entry counts as known-exploited.', example: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' },
  { value: 'Osv', label: 'OSV vulnerability list', hint: 'An array of OSV records under "vulns".', example: 'https://intel.example.com/osv.json' },
];

const MAPPING_FIELDS: { key: string; label: string; placeholder: string }[] = [
  { key: 'itemsPath', label: 'List of items', placeholder: 'items' },
  { key: 'cveIdPath', label: 'CVE ID', placeholder: 'cve' },
  { key: 'titlePath', label: 'Title', placeholder: 'title' },
  { key: 'severityPath', label: 'Severity', placeholder: 'severity' },
  { key: 'cvssPath', label: 'CVSS score', placeholder: 'cvss' },
  { key: 'publishedPath', label: 'Disclosed / published date', placeholder: 'published' },
  { key: 'urlPath', label: 'Advisory URL', placeholder: 'url' },
  { key: 'knownExploitedPath', label: 'Known-exploited flag (optional)', placeholder: 'kev' },
  { key: 'activelyExploitedPath', label: 'Actively-exploited flag (optional)', placeholder: 'exploited' },
];

const emptySource = {
  providerKey: '',
  displayName: '',
  endpointUrl: '',
  apiKey: '',
  preset: 'Generic',
  mapping: {} as Record<string, string>,
};

export function CveSourcesTab({
  feeds,
  canEdit,
  notify,
  reload,
}: {
  feeds: ThreatIntelFeed[];
  canEdit: boolean;
  notify: (m: string) => void;
  reload: () => Promise<void>;
}) {
  const [schedules, setSchedules] = useState<ScheduledJob[]>([]);
  const [mttr, setMttr] = useState<MttrSettings | null>(null);
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState(emptySource);
  const [test, setTest] = useState<CveSourceTestResult | null>(null);
  const [testing, setTesting] = useState(false);

  const loadSchedules = async () => setSchedules(await api.listSchedules());
  useEffect(() => {
    void loadSchedules();
    void api.getMttrSettings().then(setMttr).catch(() => setMttr(null));
  }, [feeds]);

  const scheduleFor = (key: string) => schedules.find((s) => s.key === `feed:${key}`);
  const mappingJson = () =>
    JSON.stringify(
      Object.fromEntries([['preset', draft.preset], ...Object.entries(draft.mapping).filter(([, v]) => v.trim() !== '')]),
    );
  const payload = (cron = '0 */6 * * *', tz = 'UTC', enabled = true) => ({
    providerKey: draft.providerKey.trim(),
    displayName: draft.displayName.trim(),
    endpointUrl: draft.endpointUrl.trim(),
    apiKey: draft.apiKey.trim() || null,
    isEnabled: enabled,
    cronExpression: cron,
    timeZone: tz,
    mappingJson: mappingJson(),
  });

  return (
    <div className="space-y-6">
      {mttr && (
        <Card className="space-y-3 p-5">
          <div>
            <h2 className="text-sm font-semibold text-white">How MTTR is measured</h2>
            <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-400">
              MTTR (mean time to remediate) ends when the team marks a finding <strong className="font-medium text-slate-200">Resolved or
              Mitigated</strong>, but the fix only counts once it is <strong className="font-medium text-slate-200">proven</strong>: by a later
              scan that no longer finds the vulnerable package, or by the security team confirming it. Claims that a scan disproves are reopened
              and the clock keeps running. Time to first acknowledgement is reported separately. Choose when the clock starts:
            </p>
          </div>
          <div role="radiogroup" aria-label="MTTR start" className="grid grid-cols-1 gap-2 md:grid-cols-3">
            {mttr.options.map((o) => (
              <label
                key={o.value}
                className={`cursor-pointer rounded-lg border p-3 text-xs transition-colors duration-150 ${
                  mttr.startMode === o.value ? 'border-indigo-500 bg-slate-950' : 'border-slate-800 hover:border-slate-700'
                } ${canEdit ? '' : 'cursor-not-allowed opacity-70'}`}
              >
                <input
                  type="radio"
                  name="mttr-start"
                  className="sr-only"
                  checked={mttr.startMode === o.value}
                  disabled={!canEdit}
                  onChange={async () => {
                    try {
                      setMttr(await api.updateMttrSettings({ startMode: o.value as MttrStartMode }));
                      notify('MTTR definition updated.');
                    } catch (e) {
                      notify(e instanceof Error ? e.message : 'Could not update MTTR');
                    }
                  }}
                />
                <div className="font-medium text-white">{o.label}</div>
                <div className="mt-1 text-slate-400">{o.description}</div>
              </label>
            ))}
          </div>

          <div className="space-y-2 border-t border-slate-800 pt-4">
            <div className="text-xs font-medium text-white">How a fix is proven</div>
            <div role="radiogroup" aria-label="Fix verification" className="grid grid-cols-1 gap-2 md:grid-cols-3">
              {mttr.verificationOptions.map((o) => (
                <label
                  key={o.value}
                  className={`cursor-pointer rounded-lg border p-3 text-xs transition-colors duration-150 ${
                    mttr.verificationPolicy === o.value ? 'border-indigo-500 bg-slate-950' : 'border-slate-800 hover:border-slate-700'
                  } ${canEdit ? '' : 'cursor-not-allowed opacity-70'}`}
                >
                  <input
                    type="radio"
                    name="mttr-verification"
                    className="sr-only"
                    checked={mttr.verificationPolicy === o.value}
                    disabled={!canEdit}
                    onChange={async () => {
                      try {
                        setMttr(await api.updateMttrSettings({ verificationPolicy: o.value as VerificationPolicy }));
                        notify('Fix verification policy updated.');
                      } catch (e) {
                        notify(e instanceof Error ? e.message : 'Could not update policy');
                      }
                    }}
                  />
                  <div className="font-medium text-white">{o.label}</div>
                  <div className="mt-1 text-slate-400">{o.description}</div>
                </label>
              ))}
            </div>
            <label className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              Flag claimed fixes for review when unproven after
              <Input
                aria-label="Review window in hours"
                type="number"
                min={1}
                max={720}
                className="w-20"
                defaultValue={mttr.reviewWindowHours}
                disabled={!canEdit}
                onBlur={async (e) => {
                  const hours = Number(e.target.value);
                  if (!canEdit || !Number.isFinite(hours) || hours === mttr.reviewWindowHours) return;
                  try {
                    setMttr(await api.updateMttrSettings({ reviewWindowHours: hours }));
                    notify('Review window updated.');
                  } catch (err) {
                    notify(err instanceof Error ? err.message : 'Could not update review window');
                  }
                }}
              />
              hours
            </label>
          </div>
        </Card>
      )}

      <Card className="p-5">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">CVE sources</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Each source is fetched on its own schedule. Disclosure dates from these sources feed the MTTR start time.
            </p>
          </div>
          {canEdit && !adding && (
            <Button size="sm" onClick={() => { setAdding(true); setDraft(emptySource); setTest(null); }}>
              <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add source
            </Button>
          )}
        </div>

        <div className="divide-y divide-slate-800">
          {feeds.map((f) => {
            const s = scheduleFor(f.providerKey);
            const custom = f.feedType === 'ConfigurableJson';
            return (
              <div key={f.id} className="flex flex-col gap-2 py-3 text-xs sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-white">{f.displayName}</span>
                    <span className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-400">
                      {custom ? 'Custom' : 'Built-in'}
                    </span>
                    {!f.isEnabled && <span className="text-[11px] text-slate-500">Paused</span>}
                  </div>
                  <div className="truncate font-mono text-[11px] text-slate-500">{f.endpointUrl}</div>
                  <div className="text-[11px] text-slate-400">
                    {s ? describeCron(s.cronExpression) : 'Not scheduled'}
                    {s && s.timeZone !== 'UTC' ? ` (${s.timeZone})` : ''} · {f.lastRecordCount} records · last fetched {formatDateTime(f.lastSyncedAt)}
                    {f.lastError && <span className="ml-2 text-red-300">{f.lastError}</span>}
                  </div>
                </div>
                <div className="flex shrink-0 gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={async () => {
                      try {
                        const r = await api.syncThreatFeed(f.providerKey);
                        notify(r.message);
                        await reload();
                      } catch (e) {
                        notify(e instanceof Error ? e.message : 'Fetch failed');
                      }
                    }}
                  >
                    <RefreshCw className="h-3 w-3" aria-hidden="true" /> Fetch now
                  </Button>
                  {canEdit && custom && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Delete ${f.displayName}`}
                      onClick={async () => {
                        if (!window.confirm(`Delete the source "${f.displayName}"? Its schedule is removed too.`)) return;
                        await api.deleteCveSource(f.providerKey);
                        notify('Source deleted.');
                        await reload();
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
        <p className="mt-3 text-[11px] text-slate-500">Change how often a source is fetched under Settings → Schedules.</p>
      </Card>

      {adding && (
        <Card className="space-y-4 p-5 text-xs">
          <h2 className="text-sm font-semibold text-white">Add a CVE source</h2>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            <Input aria-label="Source name" placeholder="Name, e.g. ACSC advisories" value={draft.displayName}
              onChange={(e) => setDraft({ ...draft, displayName: e.target.value, providerKey: draft.providerKey || e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) })} />
            <Input aria-label="Source key" className="font-mono" placeholder="key, e.g. acsc" value={draft.providerKey}
              onChange={(e) => setDraft({ ...draft, providerKey: e.target.value.toLowerCase() })} />
            <Select aria-label="Format" value={draft.preset} onChange={(e) => setDraft({ ...draft, preset: e.target.value, mapping: {} })}>
              {PRESETS.map((p) => (
                <option key={p.value} value={p.value}>{p.label}</option>
              ))}
            </Select>
            <Input aria-label="API key" type="password" placeholder="API key (optional, encrypted at rest)" value={draft.apiKey}
              onChange={(e) => setDraft({ ...draft, apiKey: e.target.value })} />
          </div>
          <Input aria-label="Source URL" className="font-mono" placeholder={PRESETS.find((p) => p.value === draft.preset)?.example}
            value={draft.endpointUrl} onChange={(e) => setDraft({ ...draft, endpointUrl: e.target.value })} />
          <p className="text-[11px] text-slate-500">{PRESETS.find((p) => p.value === draft.preset)?.hint} HTTPS only. Redirects are not followed when an API key is set.</p>

          <details className="rounded-lg border border-slate-800 p-3" open={draft.preset === 'Generic'}>
            <summary className="cursor-pointer text-slate-300">Field mapping (dot paths, e.g. <span className="font-mono">cve.metrics.0.score</span>)</summary>
            <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-3">
              {MAPPING_FIELDS.map((m) => (
                <label key={m.key} className="space-y-1">
                  <span className="text-slate-400">{m.label}</span>
                  <Input aria-label={m.label} className="font-mono" placeholder={draft.preset === 'Generic' ? m.placeholder : 'preset default'}
                    value={draft.mapping[m.key] ?? ''} onChange={(e) => setDraft({ ...draft, mapping: { ...draft.mapping, [m.key]: e.target.value } })} />
                </label>
              ))}
            </div>
          </details>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              disabled={testing}
              onClick={async () => {
                setTesting(true);
                setTest(null);
                try {
                  setTest(await api.testCveSource(payload()));
                } catch (e) {
                  setTest({ ok: false, message: e instanceof Error ? e.message : 'Test failed', count: 0, sample: [] });
                } finally {
                  setTesting(false);
                }
              }}
            >
              <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" /> {testing ? 'Testing…' : 'Test source'}
            </Button>
            {test && (
              <span role="status" className={test.ok ? 'text-emerald-300' : 'text-red-300'}>{test.message}</span>
            )}
          </div>
          {test?.sample && test.sample.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-[11px]">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500">
                    <th className="px-3 py-2 font-medium">CVE</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">CVSS</th>
                    <th className="px-3 py-2 font-medium">Disclosed</th>
                    <th className="px-3 py-2 font-medium">Known exploited</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {test.sample.map((r) => (
                    <tr key={r.cveId}>
                      <td className="px-3 py-2 font-mono text-slate-200">{r.cveId}</td>
                      <td className="px-3 py-2 text-slate-300">{r.severity}</td>
                      <td className="px-3 py-2 font-mono text-slate-300">{r.cvss ?? '—'}</td>
                      <td className="px-3 py-2 text-slate-300">{r.publishedAt ? formatDateTime(r.publishedAt) : '—'}</td>
                      <td className="px-3 py-2 text-slate-300">{r.knownExploited ? 'Yes' : 'No'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="space-y-1">
            <div className="text-slate-400">Fetch schedule</div>
            <ScheduleEditor
              initialCron="0 */6 * * *"
              initialTimeZone="UTC"
              initialEnabled
              jobType="FeedSync"
              saveLabel="Save source"
              onCancel={() => setAdding(false)}
              onSave={async (v) => {
                try {
                  const r = await api.saveCveSource(payload(v.cronExpression, v.timeZone, v.isEnabled));
                  notify(r.message);
                  setAdding(false);
                  await reload();
                  await loadSchedules();
                } catch (e) {
                  notify(e instanceof Error ? e.message : 'Could not save source');
                }
              }}
            />
          </div>
          <Textarea aria-label="Mapping JSON" readOnly rows={2} className="font-mono text-[11px] text-slate-500" value={mappingJson()} />
        </Card>
      )}
    </div>
  );
}
