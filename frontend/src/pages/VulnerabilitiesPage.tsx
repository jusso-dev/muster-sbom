import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Search,
  Flame,
  Radio,
  ExternalLink,
  MessageSquare,
  Ticket,
  AlertTriangle,
  ShieldCheck,
  CheckSquare,
  FileCheck2,
} from 'lucide-react';
import { api } from '@/api/client';
import type {
  FindingDetail,
  FindingListItem,
  TeamRecord,
  TicketingConnector,
} from '@/api/types';
import { useAuth } from '@/auth/AuthContext';
import {
  Badge,
  Button,
  Card,
  Drawer,
  Input,
  Select,
  Spinner,
  Textarea,
  PageHeader,
} from '@/components/ui/primitives';
import {
  formatDate,
  formatDateTime,
  priorityColorClass,
  severityBadgeClass,
  statusBadgeClass,
  safeHref,
} from '@/lib/utils';

const VEX_JUSTIFICATIONS: { value: string; label: string }[] = [
  { value: 'component_not_present', label: 'Component not present' },
  { value: 'vulnerable_code_not_present', label: 'Vulnerable code not present' },
  { value: 'vulnerable_code_not_in_execute_path', label: 'Vulnerable code not in execute path' },
  { value: 'vulnerable_code_cannot_be_controlled_by_adversary', label: 'Vulnerable code cannot be controlled by adversary' },
  { value: 'inline_mitigations_already_exist', label: 'Inline mitigations already exist' },
];

const STATUSES = ['New', 'Assigned', 'InProgress', 'Mitigated', 'AcceptedRisk', 'FalsePositive', 'Resolved'];

function formatHoursShort(h: number): string {
  return h < 48 ? `${h.toFixed(1)}h` : `${(h / 24).toFixed(1)}d`;
}

export function VulnerabilitiesPage() {
  const [searchParams] = useSearchParams();
  const { canAssignReports, canManageTeam, canContribute } = useAuth();

  const [findings, setFindings] = useState<FindingListItem[]>([]);
  const [teams, setTeams] = useState<TeamRecord[]>([]);
  const [connectors, setConnectors] = useState<TicketingConnector[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [status, setStatus] = useState('');
  const [teamId, setTeamId] = useState('');
  const [kevOnly, setKevOnly] = useState(searchParams.get('kev') === '1');
  const [pwnWatchOnly, setPwnWatchOnly] = useState(false);
  const [cveNowOnly, setCveNowOnly] = useState(false);
  const [minEpss, setMinEpss] = useState('');
  const [hasTicket, setHasTicket] = useState('');
  const [verification, setVerification] = useState<'' | 'Pending' | 'Verified' | 'Rejected'>(
    (searchParams.get('verification') as 'Pending' | 'Verified' | 'Rejected' | null) ?? '',
  );
  const [verifyNote, setVerifyNote] = useState('');

  // Selection & bulk triage
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkStatus, setBulkStatus] = useState('InProgress');

  // Detail drawer
  const [activeId, setActiveId] = useState<string | null>(null);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [triageStatus, setTriageStatus] = useState('');
  const [riskReason, setRiskReason] = useState('');
  const [riskExpires, setRiskExpires] = useState('');
  const [commentBody, setCommentBody] = useState('');
  const [vexJustification, setVexJustification] = useState('none');
  const [vexImpact, setVexImpact] = useState('');
  const [vexMessage, setVexMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [vexSaving, setVexSaving] = useState(false);
  const [ticketConnectorId, setTicketConnectorId] = useState('');
  const [message, setMessage] = useState<string | null>(null);

  const loadFindings = async () => {
    setLoading(true);
    try {
      const list = await api.listFindings({
        search: search || undefined,
        severity: severity || undefined,
        ecosystem: ecosystem || undefined,
        status: status || undefined,
        teamId: teamId || undefined,
        kevOnly: kevOnly || undefined,
        pwnWatchOnly: pwnWatchOnly || undefined,
        cveNowOnly: cveNowOnly || undefined,
        minEpss: minEpss ? Number(minEpss) / 100 : undefined,
        hasTicket: hasTicket === '' ? undefined : hasTicket === 'true',
        verification: verification || undefined,
      });
      setFindings(list);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    api.listTeams().then(setTeams).catch(() => {});
    if (canManageTeam) {
      api
        .listActiveTicketingConnectors()
        .then((c) => {
          setConnectors(c);
          if (c.length > 0) setTicketConnectorId(c[0].id);
        })
        .catch(() => {});
    }
  }, [canManageTeam]);

  useEffect(() => {
    void loadFindings();
  }, [severity, ecosystem, status, teamId, kevOnly, pwnWatchOnly, cveNowOnly, hasTicket, verification]);

  const openDetail = async (id: string, keepMessage = false) => {
    setActiveId(id);
    if (!keepMessage) setMessage(null);
    const d = await api.getFinding(id);
    setDetail(d);
    setTriageStatus(d.finding.status);
    setVexJustification(d.vex?.justification || 'none');
    setVexImpact(d.vex?.impactStatement ?? '');
    setVexMessage(null);
    setRiskReason(d.finding.riskAcceptanceReason ?? '');
    setRiskExpires(
      d.finding.riskExpiresAt
        ? d.finding.riskExpiresAt.slice(0, 10)
        : new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10)
    );
  };

  const handleSaveTriage = async () => {
    if (!detail) return;
    setMessage(null);
    try {
      await api.updateFinding(detail.finding.id, {
        status: triageStatus,
        riskAcceptanceReason: triageStatus === 'AcceptedRisk' ? riskReason : undefined,
        riskExpiresAt:
          triageStatus === 'AcceptedRisk' && riskExpires
            ? new Date(`${riskExpires}T23:59:59Z`).toISOString()
            : undefined,
      });
      setMessage('Finding triage status saved.');
      await openDetail(detail.finding.id);
      await loadFindings();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Update failed');
    }
  };

  const handleSaveVex = async () => {
    if (!detail) return;
    setVexSaving(true);
    setVexMessage(null);
    try {
      const v = await api.updateFindingVex(detail.finding.id, {
        justification: vexJustification === 'none' ? null : vexJustification,
        impactStatement: vexImpact.trim() || null,
      });
      setDetail({ ...detail, vex: v });
      setVexMessage({ ok: true, text: 'VEX statement saved.' });
    } catch (e) {
      setVexMessage({ ok: false, text: e instanceof Error ? e.message : 'Could not save the VEX statement' });
    } finally {
      setVexSaving(false);
    }
  };

  const handleAddComment = async () => {
    if (!detail || !commentBody.trim()) return;
    await api.addFindingComment(detail.finding.id, commentBody.trim());
    setCommentBody('');
    await openDetail(detail.finding.id);
  };

  const handleCreateTicket = async () => {
    if (!detail || !ticketConnectorId) return;
    try {
      const t = await api.createTicket({ connectorId: ticketConnectorId, findingId: detail.finding.id });
      setMessage(`Created ticket ${t.externalKey} in ${t.provider}.`);
      await openDetail(detail.finding.id);
      await loadFindings();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Ticket creation failed');
    }
  };

  const handleBulkTriage = async () => {
    if (selectedIds.size === 0) return;
    await api.bulkTriage({ findingIds: Array.from(selectedIds), status: bulkStatus });
    setSelectedIds(new Set());
    await loadFindings();
  };

  const toggleSelect = (id: string) => {
    const next = new Set(selectedIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelectedIds(next);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Findings"
        description="Ranked by CISA KEV, active exploitation (pwn.watch, cve.now), EPSS and direct-dependency reachability."
        actions={<span className="font-mono text-xs text-slate-400">{findings.length} matching</span>}
      />

      {/* Filter bar */}
      <Card className="p-4 space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <Input
              className="pl-9"
              placeholder="Search CVE, package, or title..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && void loadFindings()}
            />
          </div>
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </Select>
          <Select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All Statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </Select>
          <Select value={ecosystem} onChange={(e) => setEcosystem(e.target.value)}>
            <option value="">All Ecosystems</option>
            <option value="nuget">.NET / NuGet</option>
            <option value="npm">npm</option>
            <option value="pypi">PyPI</option>
            <option value="golang">Go</option>
            <option value="maven">Maven</option>
            <option value="cargo">Cargo</option>
          </Select>
          <Select value={teamId} onChange={(e) => setTeamId(e.target.value)}>
            <option value="">All Teams</option>
            {teams.map((t) => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </Select>
        </div>

        <div className="flex flex-wrap items-center gap-4 pt-1 text-xs">
          <label className="flex items-center gap-1.5 text-red-300 font-medium cursor-pointer">
            <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
            <Flame className="h-3.5 w-3.5" /> CISA KEV Only
          </label>
          <label className="flex items-center gap-1.5 text-rose-300 font-medium cursor-pointer">
            <input type="checkbox" checked={pwnWatchOnly} onChange={(e) => setPwnWatchOnly(e.target.checked)} />
            <Radio className="h-3.5 w-3.5" /> pwn.watch Active
          </label>
          <label className="flex items-center gap-1.5 text-amber-300 font-medium cursor-pointer">
            <input type="checkbox" checked={cveNowOnly} onChange={(e) => setCveNowOnly(e.target.checked)} />
            cve.now Trending
          </label>
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Min EPSS %:</span>
            <Input
              type="number"
              min={0}
              max={100}
              className="w-20 py-1 text-xs"
              placeholder="0"
              value={minEpss}
              onChange={(e) => setMinEpss(e.target.value)}
            />
          </div>
          <Select
            aria-label="Fix verification"
            className="w-48 py-1 text-xs"
            value={verification}
            onChange={(e) => setVerification(e.target.value as '' | 'Pending' | 'Verified' | 'Rejected')}
          >
            <option value="">Fix proof: Any</option>
            <option value="Pending">Fixes awaiting verification</option>
            <option value="Verified">Verified fixes</option>
            <option value="Rejected">Rejected fixes (reopened)</option>
          </Select>
          <Select className="w-36 py-1 text-xs" value={hasTicket} onChange={(e) => setHasTicket(e.target.value)}>
            <option value="">Ticket: Any</option>
            <option value="true">Has Ticket</option>
            <option value="false">No Ticket</option>
          </Select>
          <Button size="sm" variant="secondary" onClick={() => void loadFindings()}>
            Apply Filters
          </Button>
        </div>
      </Card>

      {/* Bulk triage toolbar */}
      {canContribute && selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-indigo-500/40 bg-indigo-950/30 px-4 py-2.5 text-xs">
          <CheckSquare className="h-4 w-4 text-indigo-400" />
          <span className="font-semibold text-indigo-200">{selectedIds.size} selected</span>
          <Select className="w-40 py-1 text-xs" value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value)}>
            {STATUSES.filter((s) => s !== 'AcceptedRisk').map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </Select>
          <Button size="sm" onClick={() => void handleBulkTriage()}>
            Update Status
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
            Clear
          </Button>
        </div>
      )}

      {/* Findings Table */}
      <Card className="overflow-hidden">
        {loading ? (
          <Spinner label="Loading findings..." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 uppercase border-b border-slate-800">
                <tr>
                  {canContribute && <th className="p-3 w-8"></th>}
                  <th className="p-3">Priority</th>
                  <th className="p-3">CVE & Threat Intel</th>
                  <th className="p-3">Package & Repo</th>
                  <th className="p-3">EPSS / CVSS</th>
                  <th className="p-3">Team & SLA</th>
                  <th className="p-3">Status & Tickets</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {findings.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="p-8 text-center text-slate-500">
                      No vulnerability findings match the current filters.
                    </td>
                  </tr>
                ) : (
                  findings.map((f) => (
                    <tr
                      key={f.id}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                      onClick={() => void openDetail(f.id)}
                    >
                      {canContribute && (
                        <td className="p-3" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={selectedIds.has(f.id)}
                            onChange={() => toggleSelect(f.id)}
                          />
                        </td>
                      )}
                      <td className="p-3">
                        <Badge className={`font-bold ${priorityColorClass(f.priorityScore)}`}>
                          {f.priorityScore}
                        </Badge>
                      </td>
                      <td className="p-3 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono font-semibold text-white">{f.cveId}</span>
                          <Badge className={severityBadgeClass(f.severity)}>{f.severity}</Badge>
                          {f.isKev && (
                            <Badge className="bg-red-600/30 text-red-200 border-red-500/60">
                              <Flame className="h-3 w-3" /> KEV
                            </Badge>
                          )}
                          {f.pwnWatchActive && (
                            <Badge className="bg-rose-600/25 text-rose-200 border-rose-500/50">
                              pwn.watch
                            </Badge>
                          )}
                          {f.cveNowActive && (
                            <Badge className="bg-amber-600/25 text-amber-200 border-amber-500/50">
                              cve.now
                            </Badge>
                          )}
                        </div>
                        <div className="text-slate-400 line-clamp-1 max-w-md">{f.title}</div>
                      </td>
                      <td className="p-3">
                        <div className="font-medium text-slate-200">
                          {f.packageName}@{f.packageVersion}
                          {f.isDirect && (
                            <span className="ml-1.5 rounded bg-indigo-500/20 px-1 py-0.5 text-[10px] text-indigo-300">
                              Direct
                            </span>
                          )}
                        </div>
                        <div className="text-slate-400">
                          {f.repositoryName} · <span className="uppercase">{f.ecosystem}</span>
                          {f.fixedVersion && (
                            <span className="text-emerald-400 ml-1">→ Fix: {f.fixedVersion}</span>
                          )}
                        </div>
                      </td>
                      <td className="p-3 font-mono text-slate-300">
                        <div>EPSS {(f.epssScore * 100).toFixed(1)}%</div>
                        <div className="text-slate-400">CVSS {f.cvssScore.toFixed(1)}</div>
                      </td>
                      <td className="p-3">
                        <div className="text-slate-200">{f.assignedTeamName ?? 'Unassigned'}</div>
                        <div className={f.isOverdue ? 'text-red-400 font-semibold flex items-center gap-1' : 'text-slate-400'}>
                          {f.isOverdue && <AlertTriangle className="h-3 w-3" />}
                          {f.slaDueAt ? `Due ${formatDate(f.slaDueAt)}` : 'No SLA'}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          First: {formatDate(f.firstSeenAt)} · Last: {formatDate(f.lastSeenAt)}
                        </div>
                      </td>
                      <td className="p-3 space-y-1">
                        <Badge className={statusBadgeClass(f.status)}>{f.status}</Badge>
                        {f.verificationState === 'Pending' && (
                          <span className="mt-1 block font-mono text-[10px] uppercase tracking-[0.06em] text-amber-300">Awaiting proof</span>
                        )}
                        {f.verificationState === 'Verified' && (
                          <span className="mt-1 block font-mono text-[10px] uppercase tracking-[0.06em] text-emerald-300">
                            Verified{f.verificationMethod === 'Rescan' ? ' by scan' : ''}
                          </span>
                        )}
                        {f.verificationState === 'Rejected' && (
                          <span className="mt-1 block font-mono text-[10px] uppercase tracking-[0.06em] text-red-300">Fix rejected</span>
                        )}
                        {f.tickets.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {f.tickets.map((t) => (
                              <a
                                key={t.id}
                                href={safeHref(t.externalUrl)}
                                target="_blank"
                                rel="noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="inline-flex items-center gap-1 text-[10px] text-indigo-300 hover:underline"
                              >
                                <Ticket className="h-3 w-3" /> {t.externalKey}
                              </a>
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Finding Detail Drawer */}
      <Drawer
        open={activeId !== null}
        onClose={() => {
          setActiveId(null);
          setDetail(null);
        }}
        title={detail ? `${detail.finding.cveId} — ${detail.finding.packageName}` : 'Loading finding...'}
        subtitle={detail ? `${detail.finding.projectName} / ${detail.finding.repositoryName}` : undefined}
      >
        {!detail ? (
          <Spinner />
        ) : (
          <div className="space-y-6 text-sm">
            {message && (
              <div className="rounded-lg border border-indigo-500/40 bg-indigo-500/10 p-3 text-xs text-indigo-200">
                {message}
              </div>
            )}

            {/* Response timeline: what MTTR is measured on for this finding */}
            <div className="rounded-lg border border-slate-800 p-3 text-xs">
              <div className="mb-2 font-mono text-[10px] uppercase tracking-[0.06em] text-slate-500">Remediation timeline</div>
              <ol className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <li>
                  <div className="text-slate-500">Disclosed</div>
                  <div className="text-slate-200">{detail.finding.disclosedAt ? formatDateTime(detail.finding.disclosedAt) : 'Unknown'}</div>
                </li>
                <li>
                  <div className="text-slate-500">Found by scan</div>
                  <div className="text-slate-200">{formatDateTime(detail.finding.firstSeenAt)}</div>
                </li>
                <li>
                  <div className="text-slate-500">Acknowledged</div>
                  <div className="text-slate-200">
                    {detail.finding.acknowledgedAt ? (
                      <>
                        {formatDateTime(detail.finding.acknowledgedAt)}
                        {detail.finding.acknowledgedBy && <span className="block text-slate-500">by {detail.finding.acknowledgedBy}</span>}
                      </>
                    ) : (
                      <span className="text-amber-300">Awaiting acknowledgement</span>
                    )}
                  </div>
                </li>
              </ol>
              <ol className="mt-3 grid grid-cols-1 gap-2 border-t border-slate-800 pt-3 sm:grid-cols-3">
                <li>
                  <div className="text-slate-500">Fix claimed</div>
                  <div className="text-slate-200">
                    {detail.finding.resolutionClaimedAt ? (
                      <>
                        {formatDateTime(detail.finding.resolutionClaimedAt)}
                        {detail.finding.resolutionClaimedBy && <span className="block text-slate-500">by {detail.finding.resolutionClaimedBy}</span>}
                      </>
                    ) : (
                      <span className="text-slate-500">Not yet</span>
                    )}
                  </div>
                </li>
                <li className="sm:col-span-2">
                  <div className="text-slate-500">Proof</div>
                  <div className="text-slate-200">
                    {detail.finding.verificationState === 'Verified' && (
                      <span className="text-emerald-300">
                        Verified {detail.finding.verificationMethod === 'Rescan' ? 'by scan' : `by ${detail.finding.verifiedBy}`}
                        {detail.finding.verifiedAt && <> · {formatDateTime(detail.finding.verifiedAt)}</>}
                      </span>
                    )}
                    {detail.finding.verificationState === 'Pending' && <span className="text-amber-300">Awaiting verification</span>}
                    {detail.finding.verificationState === 'Rejected' && (
                      <span className="text-red-300">Rejected by {detail.finding.verifiedBy?.startsWith('scan:') ? 'scan' : detail.finding.verifiedBy}; reopened</span>
                    )}
                    {!detail.finding.verificationState && <span className="text-slate-500">No fix claimed</span>}
                    {detail.finding.verificationNote && <span className="mt-0.5 block text-slate-400">{detail.finding.verificationNote}</span>}
                  </div>
                </li>
              </ol>
              <div className="mt-2 text-slate-400">
                {detail.finding.hoursToRemediate != null ? (
                  <>
                    Time to remediate: <span className="font-mono text-slate-200">{formatHoursShort(detail.finding.hoursToRemediate)}</span> (verified; counts towards MTTR)
                  </>
                ) : detail.finding.verificationState === 'Pending' ? (
                  detail.finding.status === 'Mitigated'
                    ? 'A scan cannot prove a mitigation. It counts towards MTTR once the security team confirms it.'
                    : 'The fix will count towards MTTR once the next scan no longer finds this package, or the security team confirms it.'
                ) : (
                  'Marking this Resolved or Mitigated claims the fix. It counts towards MTTR once a scan or the security team proves it.'
                )}
                {detail.finding.hoursToAcknowledge != null && (
                  <span className="block text-slate-500">Time to first response: {formatHoursShort(detail.finding.hoursToAcknowledge)}</span>
                )}
              </div>

              {detail.finding.verificationState === 'Pending' && canAssignReports && (
                <div className="mt-3 space-y-2 border-t border-slate-800 pt-3">
                  <div className="font-medium text-white">Verify this fix</div>
                  <Textarea
                    aria-label="Verification note"
                    rows={2}
                    placeholder="Evidence or reason (required to reject), e.g. confirmed package 4.19.2 is deployed"
                    value={verifyNote}
                    onChange={(e) => setVerifyNote(e.target.value)}
                  />
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      onClick={async () => {
                        try {
                          const r = await api.verifyResolution(detail.finding.id, true, verifyNote || undefined);
                          setMessage(r.message);
                          setVerifyNote('');
                          await openDetail(detail.finding.id, true);
                          await loadFindings();
                        } catch (e) {
                          setMessage(e instanceof Error ? e.message : 'Could not verify');
                        }
                      }}
                    >
                      Confirm fix
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        try {
                          const r = await api.verifyResolution(detail.finding.id, false, verifyNote || undefined);
                          setMessage(r.message);
                          setVerifyNote('');
                          await openDetail(detail.finding.id, true);
                          await loadFindings();
                        } catch (e) {
                          setMessage(e instanceof Error ? e.message : 'Could not reject');
                        }
                      }}
                    >
                      Reject and reopen
                    </Button>
                  </div>
                </div>
              )}
            </div>

            {/* Threat Intel Banner */}
            <div className="flex flex-wrap items-center gap-2">
              <Badge className={`text-sm font-bold ${priorityColorClass(detail.finding.priorityScore)}`}>
                Priority {detail.finding.priorityScore}/100
              </Badge>
              <Badge className={severityBadgeClass(detail.finding.severity)}>{detail.finding.severity}</Badge>
              {detail.finding.isKev && (
                <Badge className="bg-red-600/30 text-red-200 border-red-500/60">
                  CISA KEV {detail.finding.kevDueDate ? `(Due ${detail.finding.kevDueDate})` : ''}
                </Badge>
              )}
              {detail.finding.pwnWatchActive && (
                <a
                  href={safeHref(detail.finding.pwnWatchUrl)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 rounded-md border border-rose-500/50 bg-rose-600/20 px-2 py-0.5 text-xs text-rose-200"
                >
                  pwn.watch Active <ExternalLink className="h-3 w-3" />
                </a>
              )}
              {detail.finding.cveNowActive && (
                <a
                  href={safeHref(detail.finding.cveNowUrl)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 rounded-md border border-amber-500/50 bg-amber-600/20 px-2 py-0.5 text-xs text-amber-200"
                >
                  cve.now Live <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>

            <div className="space-y-1">
              <div className="font-semibold text-white">{detail.finding.title}</div>
              <p className="text-xs text-slate-400">{detail.finding.description}</p>
              <div className="pt-2 text-xs font-mono text-slate-400">
                PURL: {detail.finding.packagePurl}
                {detail.finding.fixedVersion && (
                  <span className="ml-2 text-emerald-400">Fixed in: {detail.finding.fixedVersion}</span>
                )}
              </div>
            </div>

            {/* Priority Score Breakdown */}
            <Card className="p-4 space-y-2">
              <div className="text-xs font-semibold uppercase text-slate-400">Priority Score Breakdown</div>
              <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                <div>Severity/CVSS: <strong className="text-white">+{detail.priorityBreakdown.severityPoints}</strong></div>
                <div>CISA KEV: <strong className="text-red-300">+{detail.priorityBreakdown.kevPoints + detail.priorityBreakdown.ransomwarePoints}</strong></div>
                <div>pwn.watch: <strong className="text-rose-300">+{detail.priorityBreakdown.pwnWatchPoints}</strong></div>
                <div>cve.now: <strong className="text-amber-300">+{detail.priorityBreakdown.cveNowPoints}</strong></div>
                <div>EPSS: <strong className="text-white">+{detail.priorityBreakdown.epssPoints}</strong></div>
                <div>Direct Dep: <strong className="text-indigo-300">+{detail.priorityBreakdown.directDependencyPoints}</strong></div>
              </div>
            </Card>

            {/* Triage & Risk Acceptance Controls */}
            {canContribute && (
              <Card className="p-4 space-y-3">
                <div className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                  <ShieldCheck className="h-4 w-4 text-indigo-400" /> Remediation & Triage
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    className="flex-1"
                    value={triageStatus}
                    onChange={(e) => setTriageStatus(e.target.value)}
                  >
                    {STATUSES.filter((s) => s !== 'AcceptedRisk' || canAssignReports).map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </Select>
                  <Button size="sm" onClick={() => void handleSaveTriage()}>
                    Save Triage
                  </Button>
                </div>

                {triageStatus === 'AcceptedRisk' && (
                  <div className="space-y-2 rounded-lg border border-slate-700 bg-slate-950 p-3">
                    <div className="text-xs font-semibold text-slate-200">
                      Risk Acceptance Justification & Mandatory Expiry
                    </div>
                    <Textarea
                      rows={2}
                      placeholder="Mandatory justification & compensating controls..."
                      value={riskReason}
                      onChange={(e) => setRiskReason(e.target.value)}
                    />
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-400">Expires on:</span>
                      <Input
                        type="date"
                        className="w-44"
                        value={riskExpires}
                        onChange={(e) => setRiskExpires(e.target.value)}
                      />
                    </div>
                  </div>
                )}

                {detail.finding.riskApprovedBy && (
                  <div className="text-xs text-slate-300">
                    Approved by {detail.finding.riskApprovedBy} until {formatDate(detail.finding.riskExpiresAt)} — {detail.finding.riskAcceptanceReason}
                  </div>
                )}
              </Card>
            )}

            {/* VEX statement */}
            <Card className="p-4 space-y-3">
              <div className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                <FileCheck2 className="h-4 w-4 text-slate-500" aria-hidden="true" /> VEX statement
              </div>
              <p className="text-[11px] leading-relaxed text-slate-500">
                A justification is required to publish a False Positive or Accepted Risk finding as <span className="font-mono text-slate-300">not_affected</span> in VEX exports.
              </p>
              {canManageTeam ? (
                <>
                  <label className="block space-y-1 text-xs">
                    <span className="text-slate-400">Justification</span>
                    <Select aria-label="VEX justification" value={vexJustification} onChange={(e) => setVexJustification(e.target.value)}>
                      <option value="none">None</option>
                      {VEX_JUSTIFICATIONS.map((j) => (
                        <option key={j.value} value={j.value}>{j.label}</option>
                      ))}
                    </Select>
                  </label>
                  <label className="block space-y-1 text-xs">
                    <span className="text-slate-400">Impact statement</span>
                    <Textarea
                      aria-label="VEX impact statement"
                      rows={2}
                      placeholder="e.g. The vulnerable parser is never called; we only use the JSON serialiser."
                      value={vexImpact}
                      onChange={(e) => setVexImpact(e.target.value)}
                    />
                  </label>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] text-slate-500">
                      {detail.vex ? `Last updated by ${detail.vex.updatedBy} · ${formatDateTime(detail.vex.updatedAt)}` : 'No VEX statement yet.'}
                    </span>
                    <Button size="sm" disabled={vexSaving} onClick={() => void handleSaveVex()}>
                      {vexSaving ? 'Saving…' : 'Save VEX'}
                    </Button>
                  </div>
                  {vexMessage && (
                    <p role="status" className={`text-xs ${vexMessage.ok ? 'text-emerald-300' : 'text-red-300'}`}>{vexMessage.text}</p>
                  )}
                </>
              ) : detail.vex?.justification ? (
                <div className="text-xs text-slate-300">
                  <div className="font-medium">{VEX_JUSTIFICATIONS.find((j) => j.value === detail.vex?.justification)?.label ?? detail.vex.justification}</div>
                  {detail.vex.impactStatement && <p className="mt-1 text-slate-400">{detail.vex.impactStatement}</p>}
                  <div className="mt-1 text-[11px] text-slate-500">By {detail.vex.updatedBy} · {formatDateTime(detail.vex.updatedAt)}</div>
                </div>
              ) : (
                <p className="text-xs text-slate-500">No VEX statement yet.</p>
              )}
            </Card>

            {/* Ticketing Actions */}
            {canManageTeam && (
              <Card className="p-4 space-y-3">
                <div className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                  <Ticket className="h-4 w-4 text-slate-500" aria-hidden="true" /> ServiceNow / Jira Tickets
                </div>
                {detail.finding.tickets.map((t) => (
                  <div key={t.id} className="flex items-center justify-between text-xs rounded border border-slate-800 px-3 py-2">
                    <div>
                      <span className="font-semibold text-white">{t.externalKey}</span>{' '}
                      <span className="text-slate-400">({t.provider} · {t.externalStatus})</span>
                    </div>
                    <a href={safeHref(t.externalUrl)} target="_blank" rel="noreferrer" className="text-indigo-400 hover:underline flex items-center gap-1">
                      Open <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                ))}
                {connectors.length > 0 ? (
                  <div className="flex items-center gap-2">
                    <Select className="flex-1" value={ticketConnectorId} onChange={(e) => setTicketConnectorId(e.target.value)}>
                      {connectors.map((c) => (
                        <option key={c.id} value={c.id}>[{c.provider}] {c.name}</option>
                      ))}
                    </Select>
                    <Button size="sm" variant="secondary" onClick={() => void handleCreateTicket()}>
                      Create Ticket
                    </Button>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">Configure a ServiceNow or Jira connector in Admin Settings to raise tickets.</p>
                )}
              </Card>
            )}

            {/* Comments */}
            <div className="space-y-3">
              <div className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                <MessageSquare className="h-4 w-4" /> Comments ({detail.comments.length})
              </div>
              {detail.comments.map((c) => (
                <div key={c.id} className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs space-y-1">
                  <div className="flex justify-between text-slate-400">
                    <span className="font-semibold text-slate-200">{c.authorName}</span>
                    <span>{formatDateTime(c.createdAt)}</span>
                  </div>
                  <p className="text-slate-300 whitespace-pre-wrap">{c.body}</p>
                </div>
              ))}
              {canContribute && (
                <div className="flex gap-2">
                  <Input
                    placeholder="Add remediation update or comment..."
                    value={commentBody}
                    onChange={(e) => setCommentBody(e.target.value)}
                  />
                  <Button size="sm" onClick={() => void handleAddComment()}>
                    Post
                  </Button>
                </div>
              )}
            </div>

            {/* Audit Trail */}
            <div className="space-y-2">
              <div className="text-xs font-semibold uppercase text-slate-400">Audit Trail</div>
              {detail.auditTrail.map((a) => (
                <div key={a.id} className="flex items-center justify-between text-xs text-slate-400 border-b border-slate-800/60 py-1.5">
                  <span>
                    <strong className="text-slate-200">{a.action}</strong> by {a.actorEmail}
                  </span>
                  <span>{formatDateTime(a.createdAt)}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
