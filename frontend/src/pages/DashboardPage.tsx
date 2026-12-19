import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  GitBranch,
  Flame,
  ShieldAlert,
  Radio,
  Clock,
  Layers,
  CheckCircle2,
  AlertTriangle,
  Activity,
  Timer,
  BellRing,
  TrendingUp,
} from 'lucide-react';
import { api } from '@/api/client';
import type { DashboardSummary } from '@/api/types';
import { useAuth } from '@/auth/AuthContext';
import { Badge, Button, Card, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

function formatHours(hours?: number | null): string {
  if (hours === null || hours === undefined) return '—';
  if (hours < 48) return `${hours.toFixed(1)}h`;
  return `${(hours / 24).toFixed(1)}d`;
}

export function DashboardPage() {
  const { canAssignReports } = useAuth();
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nudgeBanner, setNudgeBanner] = useState<string | null>(null);
  const [nudgingTeamId, setNudgingTeamId] = useState<string | null>(null);

  useEffect(() => {
    api
      .getDashboard()
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, []);

  const handleNudgeTeam = async (teamId: string, teamName: string) => {
    setNudgingTeamId(teamId);
    setNudgeBanner(null);
    try {
      const log = await api.sendEmailNudge({ teamId, templateSlug: 'sla-nag-reminder' });
      setNudgeBanner(
        log.status === 'Sent'
          ? `Sent ACS reminder email to ${teamName} (${log.recipients}).`
          : `ACS email ${log.status}: ${log.errorMessage ?? 'Configure ACS in Admin Settings.'}`
      );
    } catch (e) {
      setNudgeBanner(e instanceof Error ? e.message : 'Failed to send team nudge');
    } finally {
      setNudgingTeamId(null);
    }
  };

  if (error) {
    return (
      <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
        {error}
      </div>
    );
  }
  if (!data) return <Spinner label="Loading security overview..." />;

  const kpis = [
    {
      label: 'Repositories Scanned',
      value: `${data.scannedRepositories} / ${data.totalRepositories}`,
      sub: `${data.totalComponents.toLocaleString()} SBOM components`,
      icon: GitBranch,
      accent: 'text-indigo-400',
    },
    {
      label: 'CISA KEV Findings',
      value: data.kevFindings,
      sub: `KEV MTTR: ${formatHours(data.kevMttrHours)}`,
      icon: Flame,
      accent: data.kevFindings > 0 ? 'text-red-400' : 'text-emerald-400',
    },
    {
      label: 'Outstanding Findings',
      value: data.openFindings,
      sub: `${data.criticalFindings} Crit · ${data.highFindings} High · Avg age ${formatHours(data.avgOpenAgeHours)}`,
      icon: ShieldAlert,
      accent: 'text-orange-400',
    },
    {
      label: 'Mean Time to Remediate',
      value: formatHours(data.overallMttrHours),
      sub: `Crit: ${formatHours(data.criticalMttrHours)} · High: ${formatHours(data.highMttrHours)}`,
      icon: Timer,
      accent: 'text-cyan-400',
    },
    {
      label: 'Overdue SLAs',
      value: data.overdueFindings,
      sub: `${data.remediatedLast30Days} fixed (30d) · ${data.remediationRatePercent}% rate`,
      icon: Clock,
      accent: data.overdueFindings > 0 ? 'text-amber-400' : 'text-emerald-400',
    },
  ];

  const maxEco = Math.max(1, ...data.ecosystemBreakdown.map((e) => e.componentCount));
  const maxAge = Math.max(1, ...(data.outstandingByAge ?? []).map((b) => b.count));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security, Remediation & MTTR Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time supply-chain posture, outstanding remediation aging, and Mean Time to Remediate (MTTR) across scoped projects and teams.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            to="/vulnerabilities?kev=1"
            className="rounded-lg border border-red-500/40 bg-red-500/15 px-3 py-1.5 text-xs font-semibold text-red-300 hover:bg-red-500/25"
          >
            View {data.kevFindings} KEV Findings
          </Link>
          <Link
            to="/reports"
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700"
          >
            Team Reports ({data.openReports})
          </Link>
        </div>
      </div>

      {nudgeBanner && (
        <div className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-200">
          {nudgeBanner}
        </div>
      )}

      {/* Primary KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {kpis.map((k) => {
          const Icon = k.icon;
          return (
            <Card key={k.label} className="p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{k.label}</span>
                <Icon className={`h-4 w-4 ${k.accent}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{k.value}</div>
              <div className="mt-1 text-xs text-slate-400">{k.sub}</div>
            </Card>
          );
        })}
      </div>

      {/* Outstanding Remediation Aging + Threat Intel Pulse + Ecosystem Breakdown */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-amber-400" />
              Outstanding Remediation Aging
            </h2>
            <span className="text-xs text-slate-400">Avg {formatHours(data.avgOpenAgeHours)}</span>
          </div>
          <div className="space-y-3">
            {(data.outstandingByAge ?? []).map((b) => (
              <div key={b.bucket} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-300">{b.bucket}</span>
                  <span className="font-mono text-slate-400">{b.count} open</span>
                </div>
                <div className="h-2.5 w-full rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full ${
                      b.bucket.includes('> 90')
                        ? 'bg-red-500'
                        : b.bucket.includes('30-90')
                          ? 'bg-orange-500'
                          : b.bucket.includes('7-30')
                            ? 'bg-amber-400'
                            : 'bg-cyan-500'
                    }`}
                    style={{ width: `${b.count === 0 ? 0 : Math.max(4, Math.round((b.count / maxAge) * 100))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Radio className="h-4 w-4 text-rose-400" />
            MTTR & Threat-Intel Breakdown
          </h2>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-slate-400">Overall MTTR</div>
              <div className="mt-1 text-lg font-bold text-white">{formatHours(data.overallMttrHours)}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-slate-400">KEV MTTR</div>
              <div className="mt-1 text-lg font-bold text-red-300">{formatHours(data.kevMttrHours)}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-slate-400">pwn.watch / cve.now</div>
              <div className="mt-1 text-lg font-bold text-rose-300">
                {data.pwnWatchHits} / {data.cveNowHits}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-slate-400">Remediated Total</div>
              <div className="mt-1 text-lg font-bold text-emerald-400">
                {data.remediatedCount} ({data.remediationRatePercent}%)
              </div>
            </div>
          </div>
        </Card>

        <Card className="p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Layers className="h-4 w-4 text-indigo-400" />
            Ecosystem Breakdown
          </h2>
          {data.ecosystemBreakdown.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No SBOM components scanned yet.</p>
          ) : (
            <div className="space-y-2.5 max-h-48 overflow-y-auto pr-1">
              {data.ecosystemBreakdown.map((eco) => (
                <div key={eco.ecosystem} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium uppercase text-slate-300">{eco.ecosystem}</span>
                    <span className="text-slate-400">{eco.componentCount}</span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-indigo-500"
                      style={{ width: `${Math.round((eco.componentCount / maxEco) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Per-Team Outstanding Remediation, MTTR & SLA Compliance Scorecard */}
      <Card className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            Team Outstanding Remediation, MTTR & SLA Compliance
          </h2>
          <span className="text-xs text-slate-400">Scoped to your accessible projects & teams</span>
        </div>

        {data.teamSlaCompliance.length === 0 ? (
          <p className="text-sm text-slate-500 py-6 text-center">No team remediation data yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 uppercase text-slate-400">
                  <th className="py-2 pr-3">Team</th>
                  <th className="py-2 pr-3">Outstanding</th>
                  <th className="py-2 pr-3">Crit / KEV</th>
                  <th className="py-2 pr-3">Overdue</th>
                  <th className="py-2 pr-3">Remediated</th>
                  <th className="py-2 pr-3">Team MTTR</th>
                  <th className="py-2 pr-3">Avg Open Age</th>
                  <th className="py-2 pr-3">SLA Compliance</th>
                  {canAssignReports && <th className="py-2 text-right">Escalate</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.teamSlaCompliance.map((t) => (
                  <tr key={t.teamId} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-3 font-semibold text-white">{t.teamName}</td>
                    <td className="py-3 pr-3 font-mono text-slate-200">{t.openFindings}</td>
                    <td className="py-3 pr-3">
                      <span className="text-orange-300 font-medium">{t.criticalOpen}</span>
                      {' / '}
                      <span className={t.kevOpen > 0 ? 'text-red-400 font-bold' : 'text-slate-400'}>
                        {t.kevOpen} KEV
                      </span>
                    </td>
                    <td className="py-3 pr-3">
                      {t.overdueFindings > 0 ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-red-400">
                          <AlertTriangle className="h-3 w-3" /> {t.overdueFindings}
                        </span>
                      ) : (
                        <span className="text-emerald-400">0</span>
                      )}
                    </td>
                    <td className="py-3 pr-3 font-mono text-emerald-300">{t.resolvedFindings}</td>
                    <td className="py-3 pr-3 font-mono font-semibold text-cyan-300">
                      {formatHours(t.mttrHours)}
                    </td>
                    <td className="py-3 pr-3 font-mono text-slate-300">
                      {formatHours(t.avgOpenAgeHours)}
                    </td>
                    <td className="py-3 pr-3 min-w-[140px]">
                      <div className="flex items-center gap-2">
                        <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              t.slaCompliancePercent >= 90
                                ? 'bg-emerald-500'
                                : t.slaCompliancePercent >= 70
                                  ? 'bg-amber-500'
                                  : 'bg-red-500'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(4, t.slaCompliancePercent))}%` }}
                          />
                        </div>
                        <span className="font-semibold text-white w-10 text-right">
                          {t.slaCompliancePercent}%
                        </span>
                      </div>
                    </td>
                    {canAssignReports && (
                      <td className="py-3 text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={nudgingTeamId === t.teamId || t.openFindings === 0}
                          onClick={() => void handleNudgeTeam(t.teamId, t.teamName)}
                        >
                          <BellRing className="h-3 w-3 text-amber-400" />
                          {nudgingTeamId === t.teamId ? 'Sending...' : 'Nudge'}
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Recent Scan Jobs */}
      <Card className="p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" />
            Recent Scan Activity
          </h2>
          <Link to="/repositories" className="text-xs text-indigo-400 hover:underline">
            Browse all repositories
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <th className="py-2 pr-4">Repository</th>
                <th className="py-2 pr-4">Trigger</th>
                <th className="py-2 pr-4">Commit</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Completed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {data.recentScans.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-xs text-slate-500">
                    No scan jobs recorded yet.
                  </td>
                </tr>
              ) : (
                data.recentScans.map((j) => (
                  <tr key={j.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-medium text-slate-200">{j.repositoryName}</td>
                    <td className="py-2.5 pr-4 text-xs text-slate-400">{j.triggerType}</td>
                    <td className="py-2.5 pr-4 font-mono text-xs text-slate-400">
                      {j.commitSha ? j.commitSha.slice(0, 10) : '—'}
                    </td>
                    <td className="py-2.5 pr-4">
                      <Badge
                        className={
                          j.status === 'Succeeded'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            : j.status === 'Failed'
                              ? 'bg-red-500/15 text-red-300 border-red-500/40'
                              : 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40'
                        }
                      >
                        {j.status}
                      </Badge>
                    </td>
                    <td className="py-2.5 text-xs text-slate-400">{formatDateTime(j.completedAt ?? j.createdAt)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
