import { useEffect, useMemo, useState } from 'react';
import { Clock, History, Play, RefreshCw } from 'lucide-react';
import { api } from '@/api/client';
import type { JobRun, ScheduledJob } from '@/api/types';
import { Button, Card, Input, Select, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

/** Plain-language presets. "Custom" exposes the raw 5-field cron for anything else. */
export const SCHEDULE_PRESETS: { label: string; cron: string }[] = [
  { label: 'Every 15 minutes', cron: '*/15 * * * *' },
  { label: 'Every 30 minutes', cron: '*/30 * * * *' },
  { label: 'Every hour', cron: '0 * * * *' },
  { label: 'Every 2 hours', cron: '0 */2 * * *' },
  { label: 'Every 6 hours', cron: '0 */6 * * *' },
  { label: 'Every 12 hours', cron: '0 */12 * * *' },
  { label: 'Daily at 06:00', cron: '0 6 * * *' },
  { label: 'Weekdays at 09:00', cron: '0 9 * * 1-5' },
  { label: 'Mondays at 08:00', cron: '0 8 * * 1' },
];

export const TIME_ZONES = [
  'UTC',
  'Australia/Sydney',
  'Australia/Melbourne',
  'Australia/Brisbane',
  'Australia/Adelaide',
  'Australia/Perth',
  'Pacific/Auckland',
  'Asia/Singapore',
  'Europe/London',
  'America/New_York',
  'America/Los_Angeles',
];

const GROUPS: { title: string; types: ScheduledJob['jobType'][]; hint: string }[] = [
  { title: 'CVE and threat-intel sources', types: ['FeedSync'], hint: 'How often each source is fetched. New data re-scores existing findings without re-cloning repos.' },
  { title: 'Repository scanning', types: ['RepoPoll'], hint: 'Discovers repositories and scans any whose default branch has new commits.' },
  { title: 'Remediation and notifications', types: ['SlaCheck', 'Nag', 'WeeklyDigest', 'TicketSync'], hint: 'SLA checks, reminder and digest emails, and ServiceNow / Jira status sync.' },
  { title: 'Maintenance', types: ['SessionPurge'], hint: '' },
];

export function describeCron(cron: string): string {
  return SCHEDULE_PRESETS.find((p) => p.cron === cron.trim())?.label ?? `Custom: ${cron}`;
}

function StatusDot({ status }: { status?: string | null }) {
  const cls =
    status === 'Succeeded' ? 'bg-emerald-400' : status === 'Failed' ? 'bg-red-400' : status === 'Running' ? 'bg-indigo-400' : 'bg-slate-600';
  return <span aria-hidden="true" className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${cls}`} />;
}

export function ScheduleEditor({
  initialCron,
  initialTimeZone,
  initialEnabled,
  jobType,
  onSave,
  onCancel,
  saveLabel = 'Save schedule',
}: {
  initialCron: string;
  initialTimeZone: string;
  initialEnabled: boolean;
  jobType?: string;
  onSave: (v: { cronExpression: string; timeZone: string; isEnabled: boolean }) => Promise<void>;
  onCancel?: () => void;
  saveLabel?: string;
}) {
  const preset = SCHEDULE_PRESETS.find((p) => p.cron === initialCron);
  const [mode, setMode] = useState<string>(preset ? preset.cron : 'custom');
  const [cron, setCron] = useState(initialCron);
  const [tz, setTz] = useState(initialTimeZone || 'UTC');
  const [enabled, setEnabled] = useState(initialEnabled);
  const [preview, setPreview] = useState<{ valid: boolean; error?: string | null; upcomingRuns: string[] } | null>(null);
  const [saving, setSaving] = useState(false);
  const effective = mode === 'custom' ? cron : mode;

  useEffect(() => {
    const t = setTimeout(() => {
      api
        .previewSchedule({ cronExpression: effective, timeZone: tz, jobType })
        .then(setPreview)
        .catch(() => setPreview(null));
    }, 250);
    return () => clearTimeout(t);
  }, [effective, tz, jobType]);

  return (
    <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className="space-y-1">
          <span className="text-slate-400">Runs</span>
          <Select aria-label="Schedule" value={mode} onChange={(e) => setMode(e.target.value)}>
            {SCHEDULE_PRESETS.map((p) => (
              <option key={p.cron} value={p.cron}>
                {p.label}
              </option>
            ))}
            <option value="custom">Custom (cron)</option>
          </Select>
        </label>
        <label className="space-y-1">
          <span className="text-slate-400">Time zone</span>
          <Select aria-label="Time zone" value={tz} onChange={(e) => setTz(e.target.value)}>
            {(TIME_ZONES.includes(tz) ? TIME_ZONES : [tz, ...TIME_ZONES]).map((z) => (
              <option key={z} value={z}>
                {z}
              </option>
            ))}
          </Select>
        </label>
      </div>
      {mode === 'custom' && (
        <label className="block space-y-1">
          <span className="text-slate-400">
            Cron expression <span className="text-slate-500">(minute hour day-of-month month day-of-week)</span>
          </span>
          <Input aria-label="Cron expression" className="font-mono" value={cron} onChange={(e) => setCron(e.target.value)} placeholder="0 */4 * * *" />
        </label>
      )}
      <div className="min-h-[2.5rem] text-[11px]">
        {preview?.valid ? (
          <div className="text-slate-400">
            Next runs:{' '}
            <span className="font-mono text-slate-300">
              {preview.upcomingRuns.slice(0, 3).map((r) => formatDateTime(r)).join(' · ')}
            </span>
          </div>
        ) : preview ? (
          <div role="alert" className="text-red-300">
            {preview.error}
          </div>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="flex cursor-pointer items-center gap-2 text-slate-300">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enabled
        </label>
        <div className="flex gap-2">
          {onCancel && (
            <Button size="sm" variant="ghost" onClick={onCancel}>
              Cancel
            </Button>
          )}
          <Button
            size="sm"
            disabled={saving || preview?.valid === false}
            onClick={async () => {
              setSaving(true);
              try {
                await onSave({ cronExpression: effective.trim(), timeZone: tz, isEnabled: enabled });
              } finally {
                setSaving(false);
              }
            }}
          >
            {saving ? 'Saving…' : saveLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function SchedulesTab({ canEdit, notify }: { canEdit: boolean; notify: (m: string) => void }) {
  const [jobs, setJobs] = useState<ScheduledJob[] | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [historyKey, setHistoryKey] = useState<string | null>(null);
  const [runs, setRuns] = useState<JobRun[]>([]);

  const load = async () => setJobs(await api.listSchedules());
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 15000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (!historyKey) return;
    void api.listScheduleRuns(historyKey).then(setRuns);
  }, [historyKey, jobs]);

  const grouped = useMemo(
    () => GROUPS.map((g) => ({ ...g, jobs: (jobs ?? []).filter((j) => g.types.includes(j.jobType)) })).filter((g) => g.jobs.length > 0),
    [jobs],
  );

  if (!jobs) return <Spinner label="Loading schedules…" />;

  return (
    <div className="space-y-6">
      <p className="max-w-3xl text-xs leading-relaxed text-slate-400">
        Muster runs these jobs itself; no external cron is needed. Schedules are stored in the database, and when several
        Muster containers share one database each run happens exactly once. Times are shown in your browser's time zone.
      </p>
      {grouped.map((g) => (
        <Card key={g.title} className="p-5">
          <div className="mb-3 flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-white">{g.title}</h2>
              {g.hint && <p className="mt-0.5 text-xs text-slate-500">{g.hint}</p>}
            </div>
          </div>
          <div className="divide-y divide-slate-800">
            {g.jobs.map((j) => (
              <div key={j.key} className="py-3">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-white">{j.displayName.replace(/^Fetch CVE data: /, '')}</span>
                      {!j.isEnabled && (
                        <span className="rounded border border-slate-700 px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">
                          Paused
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" aria-hidden="true" />
                        {describeCron(j.cronExpression)}
                        {j.timeZone !== 'UTC' && <span className="text-slate-500">({j.timeZone})</span>}
                      </span>
                      <span>Next: {j.isEnabled && j.nextRunAt ? formatDateTime(j.nextRunAt) : '—'}</span>
                      <span className="inline-flex items-center gap-1.5">
                        <StatusDot status={j.runRequested ? 'Running' : j.lastStatus} />
                        Last: {j.runRequested ? 'starting…' : j.lastRunAt ? `${formatDateTime(j.lastRunAt)} · ${j.lastStatus}` : 'never'}
                      </span>
                    </div>
                    {j.lastMessage && (
                      <div className={`truncate text-[11px] ${j.lastStatus === 'Failed' ? 'text-red-300' : 'text-slate-500'}`} title={j.lastMessage}>
                        {j.lastMessage}
                      </div>
                    )}
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={j.runRequested}
                      aria-label={`Run ${j.displayName} now`}
                      onClick={async () => {
                        try {
                          const r = await api.runSchedule(j.key);
                          notify(r.message);
                          await load();
                        } catch (e) {
                          notify(e instanceof Error ? e.message : 'Could not start the job');
                        }
                      }}
                    >
                      <Play className="h-3 w-3" aria-hidden="true" /> Run now
                    </Button>
                    {canEdit && (
                      <Button size="sm" variant="outline" aria-label={`Edit schedule for ${j.displayName}`} onClick={() => setEditing(editing === j.key ? null : j.key)}>
                        Edit
                      </Button>
                    )}
                    <Button size="sm" variant="ghost" aria-label={`History for ${j.displayName}`} onClick={() => setHistoryKey(historyKey === j.key ? null : j.key)}>
                      <History className="h-3 w-3" aria-hidden="true" />
                    </Button>
                  </div>
                </div>
                {editing === j.key && (
                  <div className="mt-3">
                    <ScheduleEditor
                      initialCron={j.cronExpression}
                      initialTimeZone={j.timeZone}
                      initialEnabled={j.isEnabled}
                      jobType={j.jobType}
                      onCancel={() => setEditing(null)}
                      onSave={async (v) => {
                        try {
                          await api.updateSchedule(j.key, v);
                          notify(`Schedule updated: ${j.displayName}`);
                          setEditing(null);
                          await load();
                        } catch (e) {
                          notify(e instanceof Error ? e.message : 'Could not save schedule');
                        }
                      }}
                    />
                  </div>
                )}
                {historyKey === j.key && (
                  <div className="mt-3 overflow-x-auto rounded-lg border border-slate-800">
                    <table className="w-full text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-500">
                          <th className="px-3 py-2 font-medium">Started</th>
                          <th className="px-3 py-2 font-medium">Trigger</th>
                          <th className="px-3 py-2 font-medium">Status</th>
                          <th className="px-3 py-2 font-medium">Result</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800">
                        {runs.length === 0 && (
                          <tr>
                            <td colSpan={4} className="px-3 py-3 text-slate-500">
                              No runs yet.
                            </td>
                          </tr>
                        )}
                        {runs.map((r) => (
                          <tr key={r.id}>
                            <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">{formatDateTime(r.startedAt)}</td>
                            <td className="whitespace-nowrap px-3 py-2 text-slate-400">
                              {r.trigger === 'Manual' ? `Manual · ${r.triggeredBy}` : 'Schedule'}
                            </td>
                            <td className="whitespace-nowrap px-3 py-2">
                              <span className="inline-flex items-center gap-1.5 text-slate-300">
                                <StatusDot status={r.status} /> {r.status}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-slate-400">{r.message}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      ))}
      <div className="flex justify-end">
        <Button size="sm" variant="ghost" onClick={() => void load()}>
          <RefreshCw className="h-3 w-3" aria-hidden="true" /> Refresh
        </Button>
      </div>
    </div>
  );
}
