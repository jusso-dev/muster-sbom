import { useEffect, useState } from 'react';
import {
  ClipboardCheck,
  Download,
  Printer,
  Flame,
  AlertTriangle,
  Ticket,
  ExternalLink,
  MessageSquare,
  BellRing,
} from 'lucide-react';
import { api } from '@/api/client';
import type { SbomReportDetail, SbomReportListItem, TicketingConnector } from '@/api/types';
import { useAuth } from '@/auth/AuthContext';
import { Badge, Button, Card, Input, Select, Spinner } from '@/components/ui/primitives';
import {
  formatDate,
  formatDateTime,
  priorityColorClass,
  severityBadgeClass,
  statusBadgeClass,
} from '@/lib/utils';

export function AssignedReportsPage() {
  const { canManageTeam, canContribute } = useAuth();
  const [reports, setReports] = useState<SbomReportListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SbomReportDetail | null>(null);
  const [connectors, setConnectors] = useState<TicketingConnector[]>([]);
  const [connectorId, setConnectorId] = useState('');
  const [selectedFindingIds, setSelectedFindingIds] = useState<Set<string>>(new Set());
  const [bulkStatus, setBulkStatus] = useState('InProgress');
  const [comment, setComment] = useState('');
  const [toast, setToast] = useState<string | null>(null);

  const loadReports = async () => {
    setLoading(true);
    try {
      const data = await api.listReports();
      setReports(data);
      if (!selectedId && data.length > 0) setSelectedId(data[0].id);
    } finally {
      setLoading(false);
    }
  };

  const loadDetail = async (id: string) => {
    const d = await api.getReport(id);
    setDetail(d);
    setSelectedFindingIds(new Set());
  };

  useEffect(() => {
    void loadReports();
    if (canManageTeam) {
      api
        .listActiveTicketingConnectors()
        .then((c) => {
          setConnectors(c);
          if (c.length > 0) setConnectorId(c[0].id);
        })
        .catch(() => {});
    }
  }, [canManageTeam]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
  }, [selectedId]);

  const handleBulkTriage = async () => {
    if (!detail || selectedFindingIds.size === 0) return;
    await api.bulkTriage({ findingIds: Array.from(selectedFindingIds), status: bulkStatus });
    setToast(`Updated ${selectedFindingIds.size} finding(s) to ${bulkStatus}.`);
    await loadDetail(detail.summary.id);
    await loadReports();
  };

  const handleReportStatus = async (status: string) => {
    if (!detail) return;
    await api.updateReport(detail.summary.id, { status });
    setToast(`Report marked ${status}.`);
    await loadDetail(detail.summary.id);
    await loadReports();
  };

  const handleCreateTicket = async () => {
    if (!detail || !connectorId) return;
    const t = await api.createTicket({ connectorId, reportId: detail.summary.id });
    setToast(`Linked ticket ${t.externalKey}.`);
    await loadDetail(detail.summary.id);
    await loadReports();
  };

  const handleAddComment = async () => {
    if (!detail || !comment.trim()) return;
    await api.addReportComment(detail.summary.id, comment.trim());
    setComment('');
    await loadDetail(detail.summary.id);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Assigned SBOM Reports</h1>
          <p className="text-sm text-slate-400">
            Team remediation inbox with SLA deadlines, bulk triage actions, linked ServiceNow/Jira tickets, and full SBOM exports.
          </p>
        </div>
        {toast && (
          <Badge className="bg-emerald-500/15 text-emerald-300 border-emerald-500/40 px-3 py-1">
            {toast}
          </Badge>
        )}
      </div>

      {loading ? (
        <Spinner label="Loading assigned team reports..." />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="space-y-3 lg:col-span-5">
            {reports.length === 0 ? (
              <Card className="p-8 text-center text-sm text-slate-500">
                No SBOM reports assigned to your team(s).
              </Card>
            ) : (
              reports.map((r) => (
                <Card
                  key={r.id}
                  className={`p-4 cursor-pointer transition ${
                    selectedId === r.id ? 'border-indigo-500/70 bg-indigo-950/20' : 'hover:border-slate-700'
                  }`}
                >
                  <div onClick={() => setSelectedId(r.id)} className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-xs text-slate-400">
                          {r.assignedTeamName} · {r.repositoryName}
                        </div>
                        <div className="text-sm font-semibold text-white">{r.title}</div>
                      </div>
                      <Badge className={statusBadgeClass(r.status)}>{r.status}</Badge>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                      <span>{r.openFindings}/{r.totalFindings} open</span>
                      {r.kevFindings > 0 && (
                        <span className="text-red-400 font-semibold flex items-center gap-0.5">
                          <Flame className="h-3 w-3" /> {r.kevFindings} KEV
                        </span>
                      )}
                      <span className={r.isOverdue ? 'text-red-400 font-semibold flex items-center gap-1' : ''}>
                        {r.isOverdue && <AlertTriangle className="h-3 w-3" />}
                        SLA {formatDate(r.slaDueAt)}
                      </span>
                    </div>

                    {r.tickets.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {r.tickets.map((t) => (
                          <Badge key={t.id} className="text-[10px] bg-cyan-500/10 text-cyan-300 border-cyan-500/30">
                            <Ticket className="h-2.5 w-2.5" /> {t.externalKey} ({t.externalStatus})
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                </Card>
              ))
            )}
          </div>

          <div className="lg:col-span-7">
            {detail ? (
              <Card className="p-5 space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                  <div>
                    <div className="text-xs text-slate-400">
                      Assigned to <strong className="text-indigo-300">{detail.summary.assignedTeamName}</strong> by{' '}
                      {detail.summary.assignedBy}
                    </div>
                    <h2 className="text-lg font-bold text-white">{detail.summary.title}</h2>
                    {detail.summary.notes && (
                      <p className="mt-1.5 text-xs text-slate-300 bg-slate-950/60 border border-slate-800 rounded-lg p-2.5">
                        {detail.summary.notes}
                      </p>
                    )}
                  </div>

                  {canManageTeam && (
                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={async () => {
                          const log = await api.sendEmailNudge({
                            reportId: detail.summary.id,
                            templateSlug: 'sla-nag-reminder',
                          });
                          setToast(
                            log.status === 'Sent'
                              ? `Reminder sent via ACS to ${log.recipients}`
                              : `ACS Email ${log.status}: ${log.errorMessage ?? 'Not configured'}`
                          );
                        }}
                      >
                        <BellRing className="h-3.5 w-3.5 text-amber-400" />
                        Nudge via Email
                      </Button>
                      <Select
                        className="w-36 text-xs"
                        value={detail.summary.status}
                        onChange={(e) => void handleReportStatus(e.target.value)}
                      >
                        <option value="Assigned">Assigned</option>
                        <option value="InProgress">InProgress</option>
                        <option value="Mitigated">Mitigated</option>
                        <option value="Resolved">Resolved</option>
                      </Select>
                    </div>
                  )}
                </div>

                {/* Export bar */}
                <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                  <span className="text-xs font-medium text-slate-400 mr-auto">Download Report:</span>
                  <a
                    href={api.reportExportUrl(detail.summary.id, 'cyclonedx')}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
                  >
                    <Download className="h-3 w-3" /> CycloneDX
                  </a>
                  <a
                    href={api.reportExportUrl(detail.summary.id, 'spdx')}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
                  >
                    <Download className="h-3 w-3" /> SPDX
                  </a>
                  <a
                    href={api.reportExportUrl(detail.summary.id, 'csv')}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-700"
                  >
                    <Download className="h-3 w-3" /> CSV
                  </a>
                  <a
                    href={api.reportExportUrl(detail.summary.id, 'html')}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-xs text-indigo-300 hover:bg-indigo-500/25"
                  >
                    <Printer className="h-3 w-3" /> HTML / PDF
                  </a>
                </div>

                {/* Linked Tickets */}
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase text-slate-400">Linked Tickets</span>
                    {canManageTeam && connectors.length > 0 && (
                      <div className="flex items-center gap-2">
                        <Select className="w-48 py-1 text-xs" value={connectorId} onChange={(e) => setConnectorId(e.target.value)}>
                          {connectors.map((c) => (
                            <option key={c.id} value={c.id}>[{c.provider}] {c.name}</option>
                          ))}
                        </Select>
                        <Button size="sm" variant="secondary" onClick={() => void handleCreateTicket()}>
                          <Ticket className="h-3.5 w-3.5" /> Raise Ticket
                        </Button>
                      </div>
                    )}
                  </div>
                  {detail.summary.tickets.map((t) => (
                    <div key={t.id} className="flex items-center justify-between rounded border border-slate-800 px-3 py-2 text-xs">
                      <span>
                        <strong className="text-white">{t.externalKey}</strong> ({t.provider} · {t.externalStatus})
                      </span>
                      <a href={t.externalUrl} target="_blank" rel="noreferrer" className="text-indigo-400 hover:underline flex items-center gap-1">
                        Open <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  ))}
                </div>

                {/* Bulk triage on report findings */}
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                      <ClipboardCheck className="h-4 w-4 text-indigo-400" />
                      Bundled Findings ({detail.findings.length})
                    </h3>
                    {canContribute && selectedFindingIds.size > 0 && (
                      <div className="flex items-center gap-2">
                        <Select className="w-36 py-1 text-xs" value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value)}>
                          <option value="InProgress">InProgress</option>
                          <option value="Mitigated">Mitigated</option>
                          <option value="Resolved">Resolved</option>
                        </Select>
                        <Button size="sm" onClick={() => void handleBulkTriage()}>
                          Apply to {selectedFindingIds.size}
                        </Button>
                      </div>
                    )}
                  </div>

                  <div className="divide-y divide-slate-800 rounded-lg border border-slate-800">
                    {detail.findings.map((f) => (
                      <div key={f.id} className="flex items-center gap-3 p-3 text-xs">
                        {canContribute && (
                          <input
                            type="checkbox"
                            checked={selectedFindingIds.has(f.id)}
                            onChange={() => {
                              const next = new Set(selectedFindingIds);
                              if (next.has(f.id)) next.delete(f.id);
                              else next.add(f.id);
                              setSelectedFindingIds(next);
                            }}
                          />
                        )}
                        <Badge className={priorityColorClass(f.priorityScore)}>{f.priorityScore}</Badge>
                        <div className="flex-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-white">{f.cveId}</span>
                            <Badge className={severityBadgeClass(f.severity)}>{f.severity}</Badge>
                            {f.isKev && <Badge className="bg-red-600/30 text-red-200 border-red-500/60">KEV</Badge>}
                          </div>
                          <div className="text-slate-400 truncate">
                            {f.packageName}@{f.packageVersion}
                            {f.fixedVersion && <span className="text-emerald-400 ml-1">→ {f.fixedVersion}</span>}
                          </div>
                        </div>
                        <Badge className={statusBadgeClass(f.status)}>{f.status}</Badge>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Team comments */}
                <div className="space-y-2.5 border-t border-slate-800 pt-4">
                  <div className="text-xs font-semibold uppercase text-slate-400 flex items-center gap-1.5">
                    <MessageSquare className="h-4 w-4" /> Team Activity & Comments ({detail.comments.length})
                  </div>
                  {detail.comments.map((c) => (
                    <div key={c.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5 text-xs">
                      <div className="flex justify-between text-slate-400 mb-1">
                        <span className="font-semibold text-slate-200">{c.authorName}</span>
                        <span>{formatDateTime(c.createdAt)}</span>
                      </div>
                      <p className="text-slate-300">{c.body}</p>
                    </div>
                  ))}
                  {canContribute && (
                    <div className="flex gap-2">
                      <Input
                        placeholder="Add team remediation comment..."
                        value={comment}
                        onChange={(e) => setComment(e.target.value)}
                      />
                      <Button size="sm" onClick={() => void handleAddComment()}>
                        Comment
                      </Button>
                    </div>
                  )}
                </div>
              </Card>
            ) : (
              <Card className="p-10 text-center text-sm text-slate-500">
                Select an assigned SBOM report to review findings, exports, and tickets.
              </Card>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
