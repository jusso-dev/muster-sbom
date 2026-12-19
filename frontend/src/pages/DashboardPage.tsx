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
} from 'lucide-react';
import { api } from '@/api/client';
import type { DashboardSummary } from '@/api/types';
import { Badge, Card, Spinner } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

export function DashboardPage() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getDashboard()
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, []);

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
      sub: 'Known exploited vulnerabilities',
      icon: Flame,
      accent: data.kevFindings > 0 ? 'text-red-400' : 'text-emerald-400',
    },
    {
      label: 'Critical / High Open',
      value: `${data.criticalFindings} / ${data.highFindings}`,
      sub: `${data.openFindings} total open findings`,
      icon: ShieldAlert,
      accent: 'text-orange-400',
    },
    {
      label: 'pwn.watch / cve.now',
      value: `${data.pwnWatchHits} / ${data.cveNowHits}`,
      sub: 'Active exploitation & trending CVEs',
      icon: Radio,
      accent: 'text-rose-400',
    },
    {
      label: 'Overdue SLAs',
      value: data.overdueFindings,
      sub: `${data.openReports} active team report(s)`,
      icon: Clock,
      accent: data.overdueFindings > 0 ? 'text-amber-400' : 'text-emerald-400',
    },
  ];

  const maxEco = Math.max(1, ...data.ecosystemBreakdown.map((e) => e.componentCount));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security & SBOM Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time supply-chain visibility across Azure DevOps repositories, threat feeds, and team remediation SLAs.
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

      {/* KPI Cards */}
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
              <div className="mt-1 text-xs text-slate-500">{k.sub}</div>
            </Card>
          );
        })}
      </div>

      {/* Team SLA Compliance + Ecosystem Breakdown */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              SLA Compliance by Team
            </h2>
            <span className="text-xs text-slate-400">Open vs Overdue Remediation</span>
          </div>

          {data.teamSlaCompliance.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No team remediation data yet.</p>
          ) : (
            <div className="space-y-4">
              {data.teamSlaCompliance.map((t) => (
                <div key={t.teamId} className="space-y-1.5">
                  <div className="flex items-center justify-between text-sm">
                    <span className="font-medium text-slate-200">{t.teamName}</span>
                    <div className="flex items-center gap-3 text-xs">
                      <span className="text-slate-400">{t.openFindings} open</span>
                      {t.overdueFindings > 0 && (
                        <span className="text-red-400 font-medium flex items-center gap-1">
                          <AlertTriangle className="h-3 w-3" /> {t.overdueFindings} overdue
                        </span>
                      )}
                      <span className="font-semibold text-white">{t.slaCompliancePercent}%</span>
                    </div>
                  </div>
                  <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full transition-all ${
                        t.slaCompliancePercent >= 90
                          ? 'bg-emerald-500'
                          : t.slaCompliancePercent >= 70
                            ? 'bg-amber-500'
                            : 'bg-red-500'
                      }`}
                      style={{ width: `${Math.min(100, Math.max(4, t.slaCompliancePercent))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card className="p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Layers className="h-4 w-4 text-indigo-400" />
            Ecosystem Breakdown
          </h2>
          {data.ecosystemBreakdown.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No SBOM components scanned yet.</p>
          ) : (
            <div className="space-y-3">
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
