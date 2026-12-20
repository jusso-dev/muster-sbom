import { useEffect, useState } from 'react';
import {
  Search,
  RefreshCw,
  Download,
  GitBranch,
  Package,
  GitCompare,
  Send,
  Flame,
  Printer,
} from 'lucide-react';
import { api } from '@/api/client';
import type { RepositoryDetail, RepositoryListItem, SbomComponent, SbomDiff } from '@/api/types';
import { useAuth } from '@/auth/AuthContext';
import { Badge, Button, Card, Input, Select, Spinner, PageHeader } from '@/components/ui/primitives';
import { ReportAssignmentDrawer } from '@/components/ReportAssignmentDrawer';
import { formatDateTime } from '@/lib/utils';

export function RepositoriesPage() {
  const { canAssignReports, canManageTeam } = useAuth();
  const [repos, setRepos] = useState<RepositoryListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [selectedRepoId, setSelectedRepoId] = useState<string | null>(null);
  const [detail, setDetail] = useState<RepositoryDetail | null>(null);
  const [components, setComponents] = useState<SbomComponent[]>([]);
  const [diffs, setDiffs] = useState<SbomDiff[]>([]);
  const [compSearch, setCompSearch] = useState('');
  const [directOnly, setDirectOnly] = useState(false);
  const [activeTab, setActiveTab] = useState<'components' | 'diffs'>('components');
  const [assignRepo, setAssignRepo] = useState<RepositoryListItem | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const loadRepos = async () => {
    setLoading(true);
    try {
      const data = await api.listRepositories({ search: search || undefined, ecosystem: ecosystem || undefined });
      setRepos(data);
      if (!selectedRepoId && data.length > 0) setSelectedRepoId(data[0].id);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadRepos();
  }, [ecosystem]);

  useEffect(() => {
    if (!selectedRepoId) return;
    api.getRepository(selectedRepoId).then(async (d) => {
      setDetail(d);
      if (d.latestSnapshot) {
        const [comps, df] = await Promise.all([
          api.listSnapshotComponents(d.latestSnapshot.id),
          api.listSnapshotDiffs(d.latestSnapshot.id),
        ]);
        setComponents(comps);
        setDiffs(df);
      } else {
        setComponents([]);
        setDiffs([]);
      }
    });
  }, [selectedRepoId]);

  const handleRescan = async (repoId: string) => {
    const res = await api.triggerRepoScan(repoId, true);
    setToast(res.message);
    setTimeout(() => setToast(null), 4000);
  };

  const filteredComponents = components.filter(
    (c) =>
      (!directOnly || c.isDirect) &&
      (!compSearch ||
        c.name.toLowerCase().includes(compSearch.toLowerCase()) ||
        c.purl.toLowerCase().includes(compSearch.toLowerCase()))
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Repositories"
        description="Azure DevOps repositories, their CycloneDX and SPDX components, scan-to-scan dependency diffs and SBOM exports."
        actions={
          toast && (
            <span role="status" className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs text-emerald-300">
              {toast}
            </span>
          )
        }
      />

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <Input
            className="pl-9"
            placeholder="Search repositories or projects..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void loadRepos()}
          />
        </div>
        <Select className="w-44" value={ecosystem} onChange={(e) => setEcosystem(e.target.value)}>
          <option value="">All Ecosystems</option>
          <option value="nuget">.NET / NuGet</option>
          <option value="npm">Node.js / npm</option>
          <option value="pypi">Python / PyPI</option>
          <option value="golang">Go</option>
          <option value="cargo">Rust / Cargo</option>
          <option value="maven">Java / Maven</option>
          <option value="composer">PHP / Composer</option>
          <option value="rubygems">Ruby / Gems</option>
          <option value="docker">Docker / OCI</option>
        </Select>
        <Button variant="secondary" onClick={() => void loadRepos()}>
          Search
        </Button>
      </div>

      {loading ? (
        <Spinner label="Loading repositories..." />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Repo list */}
          <div className="space-y-3 lg:col-span-5">
            {repos.length === 0 ? (
              <Card className="p-6 text-center text-sm text-slate-400">
                No Azure DevOps repositories found. Connect an organisation in Admin Settings.
              </Card>
            ) : (
              repos.map((r) => (
                <Card
                  key={r.id}
                  className={`p-4 cursor-pointer transition ${
                    selectedRepoId === r.id
                      ? 'border-indigo-500/70 bg-indigo-950/20'
                      : 'hover:border-slate-700'
                  }`}
                >
                  <div onClick={() => setSelectedRepoId(r.id)} className="space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-xs text-slate-400">{r.projectName}</div>
                        <div className="text-sm font-semibold text-white flex items-center gap-1.5">
                          <GitBranch className="h-3.5 w-3.5 text-indigo-400" />
                          {r.name}
                        </div>
                      </div>
                      <Badge
                        className={
                          r.lastScanStatus === 'Succeeded'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            : 'bg-slate-800 text-slate-300'
                        }
                      >
                        {r.lastScanStatus}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap gap-1.5">
                      {r.ecosystems.map((e) => (
                        <Badge key={e} className="text-[10px] uppercase">
                          {e}
                        </Badge>
                      ))}
                      {r.defaultTeamName && (
                        <Badge className="text-[10px] bg-indigo-500/10 text-indigo-300 border-indigo-500/30">
                          {r.defaultTeamName}
                        </Badge>
                      )}
                    </div>

                    <div className="flex items-center justify-between text-xs text-slate-400 pt-1 border-t border-slate-800/80">
                      <span>{r.componentCount} components</span>
                      <div className="flex items-center gap-2">
                        {r.kevCount > 0 && (
                          <span className="text-red-400 font-semibold flex items-center gap-0.5">
                            <Flame className="h-3 w-3" /> {r.kevCount} KEV
                          </span>
                        )}
                        <span>{r.openFindingsCount} open findings</span>
                      </div>
                    </div>
                  </div>
                </Card>
              ))
            )}
          </div>

          {/* Selected Repo SBOM Explorer */}
          <div className="lg:col-span-7">
            {detail ? (
              <Card className="p-5 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                  <div>
                    <div className="text-xs text-slate-400">
                      {detail.summary.orgName} / {detail.summary.projectName}
                    </div>
                    <h2 className="text-lg font-bold text-white">{detail.summary.name}</h2>
                    <div className="mt-1 text-xs text-slate-400">
                      Branch <code className="text-slate-200">{detail.summary.defaultBranch}</code> · Commit{' '}
                      <code className="text-slate-200">
                        {detail.summary.lastScannedCommitSha?.slice(0, 10) ?? '—'}
                      </code>{' '}
                      · Last scanned {formatDateTime(detail.summary.lastScannedAt)}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {canManageTeam && (
                      <Button size="sm" variant="secondary" onClick={() => void handleRescan(detail.summary.id)}>
                        <RefreshCw className="h-3.5 w-3.5" />
                        Rescan
                      </Button>
                    )}
                    {canAssignReports && (
                      <Button size="sm" onClick={() => setAssignRepo(detail.summary)}>
                        <Send className="h-3.5 w-3.5" />
                        Assign Report
                      </Button>
                    )}
                  </div>
                </div>

                {/* One-click SBOM export bar */}
                {detail.latestSnapshot && (
                  <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <span className="text-xs font-medium text-slate-400 mr-auto">
                      Export SBOM ({detail.latestSnapshot.scannerName}):
                    </span>
                    <a
                      href={api.snapshotExportUrl(detail.latestSnapshot.id, 'cyclonedx')}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> CycloneDX JSON
                    </a>
                    <a
                      href={api.snapshotExportUrl(detail.latestSnapshot.id, 'spdx')}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> SPDX JSON
                    </a>
                    <a
                      href={api.snapshotExportUrl(detail.latestSnapshot.id, 'csv')}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> CSV
                    </a>
                    <a
                      href={api.repositoryVexUrl(detail.summary.id, 'openvex')}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> OpenVEX
                    </a>
                    <a
                      href={api.repositoryVexUrl(detail.summary.id, 'cyclonedx')}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> CycloneDX VEX
                    </a>
                    <a
                      href={api.snapshotExportUrl(detail.latestSnapshot.id, 'html')}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/25"
                    >
                      <Printer className="h-3 w-3" /> Printable HTML/PDF
                    </a>
                  </div>
                )}

                {/* Tabs: Component Browser vs Dependency Diff */}
                <div className="flex items-center gap-2 border-b border-slate-800">
                  <button
                    onClick={() => setActiveTab('components')}
                    className={`flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-semibold cursor-pointer ${
                      activeTab === 'components'
                        ? 'border-indigo-500 text-indigo-300'
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Package className="h-3.5 w-3.5" />
                    Components ({components.length})
                  </button>
                  <button
                    onClick={() => setActiveTab('diffs')}
                    className={`flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-semibold cursor-pointer ${
                      activeTab === 'diffs'
                        ? 'border-indigo-500 text-indigo-300'
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <GitCompare className="h-3.5 w-3.5" />
                    Dependency Diff ({diffs.length})
                  </button>
                </div>

                {activeTab === 'components' ? (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-3">
                      <Input
                        className="flex-1"
                        placeholder="Filter components by name or PURL..."
                        value={compSearch}
                        onChange={(e) => setCompSearch(e.target.value)}
                      />
                      <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={directOnly}
                          onChange={(e) => setDirectOnly(e.target.checked)}
                        />
                        Direct only
                      </label>
                    </div>

                    <div className="max-h-96 overflow-y-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="sticky top-0 bg-slate-900 text-slate-400 uppercase">
                          <tr className="border-b border-slate-800">
                            <th className="py-2 pr-3">Package</th>
                            <th className="py-2 pr-3">Version</th>
                            <th className="py-2 pr-3">Ecosystem</th>
                            <th className="py-2 pr-3">Scope</th>
                            <th className="py-2">License</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {filteredComponents.map((c) => (
                            <tr key={c.id} className="hover:bg-slate-800/30">
                              <td className="py-2 pr-3">
                                <div className="font-medium text-slate-200">{c.name}</div>
                                <div className="text-[10px] font-mono text-slate-500 truncate max-w-xs">{c.purl}</div>
                              </td>
                              <td className="py-2 pr-3 font-mono text-slate-300">{c.version}</td>
                              <td className="py-2 pr-3 uppercase text-slate-400">{c.ecosystem}</td>
                              <td className="py-2 pr-3">
                                <Badge className={c.isDirect ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30 text-[10px]' : 'text-[10px]'}>
                                  {c.isDirect ? 'Direct' : 'Transitive'}
                                </Badge>
                              </td>
                              <td className="py-2 text-slate-400">{c.license || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {diffs.length === 0 ? (
                      <p className="py-8 text-center text-xs text-slate-500">
                        No package changes recorded against the previous scan.
                      </p>
                    ) : (
                      diffs.map((d) => (
                        <div
                          key={d.id}
                          className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
                        >
                          <div className="flex items-center gap-2">
                            <Badge
                              className={
                                d.changeType === 'Added'
                                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                                  : d.changeType === 'Removed'
                                    ? 'bg-red-500/15 text-red-300 border-red-500/40'
                                    : 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40'
                              }
                            >
                              {d.changeType}
                            </Badge>
                            <span className="font-semibold text-slate-200">{d.name}</span>
                            <span className="uppercase text-[10px] text-slate-500">{d.ecosystem}</span>
                          </div>
                          <div className="font-mono text-slate-300">
                            {d.previousVersion ?? '—'} → {d.newVersion ?? '—'}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </Card>
            ) : (
              <Card className="p-10 text-center text-sm text-slate-500">
                Select a repository to explore its SBOM components, diffs, and exports.
              </Card>
            )}
          </div>
        </div>
      )}

      <ReportAssignmentDrawer
        open={assignRepo !== null}
        onClose={() => setAssignRepo(null)}
        repository={assignRepo}
        onAssigned={() => {
          setToast('SBOM report assigned to team.');
          setTimeout(() => setToast(null), 4000);
        }}
      />
    </div>
  );
}
