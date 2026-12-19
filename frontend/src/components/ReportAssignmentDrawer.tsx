import React, { useEffect, useState } from 'react';
import { Send, Ticket } from 'lucide-react';
import { api } from '@/api/client';
import type { RepositoryListItem, TeamRecord, TicketingConnector, UserRecord } from '@/api/types';
import { Button, Drawer, Input, Select, Textarea } from '@/components/ui/primitives';

interface Props {
  open: boolean;
  onClose: () => void;
  repository?: RepositoryListItem | null;
  selectedFindingIds?: string[];
  onAssigned?: () => void;
}

export function ReportAssignmentDrawer({
  open,
  onClose,
  repository,
  selectedFindingIds,
  onAssigned,
}: Props) {
  const [teams, setTeams] = useState<TeamRecord[]>([]);
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [connectors, setConnectors] = useState<TicketingConnector[]>([]);
  const [title, setTitle] = useState('');
  const [assignedTeamId, setAssignedTeamId] = useState('');
  const [assignedOwnerId, setAssignedOwnerId] = useState('');
  const [slaDate, setSlaDate] = useState('');
  const [minSeverity, setMinSeverity] = useState('');
  const [onlyKev, setOnlyKev] = useState(false);
  const [notes, setNotes] = useState('');
  const [createTicket, setCreateTicket] = useState(false);
  const [connectorId, setConnectorId] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setTitle(
      repository
        ? `${repository.name} — SBOM Remediation (${new Date().toISOString().slice(0, 10)})`
        : ''
    );
    setAssignedTeamId(repository?.defaultTeamId ?? '');
    const defaultSla = new Date(Date.now() + 14 * 86400_000).toISOString().slice(0, 10);
    setSlaDate(defaultSla);
    setNotes('');
    setCreateTicket(false);

    Promise.all([
      api.listTeams(),
      api.listUsers(),
      api.listActiveTicketingConnectors().catch(() => [] as TicketingConnector[]),
    ])
      .then(([t, u, c]) => {
        setTeams(t);
        setUsers(u);
        setConnectors(c);
        if (!repository?.defaultTeamId && t.length > 0) setAssignedTeamId(t[0].id);
        if (c.length > 0) setConnectorId(c[0].id);
      })
      .catch((e: Error) => setError(e.message));
  }, [open, repository]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repository || !assignedTeamId) return;
    setSubmitting(true);
    setError(null);
    try {
      await api.createReport({
        title: title.trim(),
        repositoryId: repository.id,
        assignedTeamId,
        assignedOwnerId: assignedOwnerId || null,
        slaDueAt: slaDate ? new Date(`${slaDate}T23:59:59Z`).toISOString() : null,
        notes,
        findingIds: selectedFindingIds && selectedFindingIds.length > 0 ? selectedFindingIds : undefined,
        minSeverity: minSeverity || undefined,
        onlyKev,
        createTicket: createTicket && Boolean(connectorId),
        ticketConnectorId: createTicket && connectorId ? connectorId : null,
      });
      onAssigned?.();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to assign report');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="Assign SBOM Remediation Report"
      subtitle={repository ? `${repository.projectName} / ${repository.name}` : undefined}
    >
      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-5">
        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
            {error}
          </div>
        )}

        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">Report Title</label>
          <Input value={title} onChange={(e) => setTitle(e.target.value)} required />
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Target Team</label>
            <Select value={assignedTeamId} onChange={(e) => setAssignedTeamId(e.target.value)} required>
              <option value="">Select a team...</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </Select>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Owner (optional)</label>
            <Select value={assignedOwnerId} onChange={(e) => setAssignedOwnerId(e.target.value)}>
              <option value="">Unassigned (team queue)</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.displayName} ({u.email})
                </option>
              ))}
            </Select>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">SLA Target Date</label>
            <Input type="date" value={slaDate} onChange={(e) => setSlaDate(e.target.value)} required />
          </div>

          {(!selectedFindingIds || selectedFindingIds.length === 0) && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Minimum Severity</label>
              <Select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
                <option value="">All Open Findings</option>
                <option value="Critical">Critical only</option>
                <option value="High">High & Critical</option>
                <option value="Medium">Medium & above</option>
              </Select>
            </div>
          )}
        </div>

        {selectedFindingIds && selectedFindingIds.length > 0 ? (
          <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 p-3 text-xs text-indigo-200">
            Bundling <strong>{selectedFindingIds.length}</strong> explicitly selected finding(s) into this team report.
          </div>
        ) : (
          <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={onlyKev}
              onChange={(e) => setOnlyKev(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900"
            />
            Include only CISA KEV (Known Exploited Vulnerabilities) findings
          </label>
        )}

        <div>
          <label className="mb-1.5 block text-xs font-medium text-slate-300">Remediation Notes & Guidance</label>
          <Textarea
            rows={4}
            placeholder="Highlight priority upgrades, mitigating controls, or release deadlines..."
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
          <label className="flex items-center gap-2 text-sm font-medium text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={createTicket}
              onChange={(e) => setCreateTicket(e.target.checked)}
              disabled={connectors.length === 0}
              className="rounded border-slate-600 bg-slate-900"
            />
            <Ticket className="h-4 w-4 text-indigo-400" />
            Also raise a ServiceNow / Jira ticket in one step
          </label>
          {connectors.length === 0 ? (
            <p className="text-xs text-slate-500">
              No active ServiceNow or Jira connectors configured yet. Add one under Admin Settings.
            </p>
          ) : (
            createTicket && (
              <Select value={connectorId} onChange={(e) => setConnectorId(e.target.value)}>
                {connectors.map((c) => (
                  <option key={c.id} value={c.id}>
                    [{c.provider}] {c.name}
                  </option>
                ))}
              </Select>
            )
          )}
        </div>

        <div className="flex items-center justify-end gap-3 border-t border-slate-800 pt-4">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={submitting || !assignedTeamId}>
            <Send className="h-4 w-4" />
            {submitting ? 'Assigning...' : 'Assign Report'}
          </Button>
        </div>
      </form>
    </Drawer>
  );
}
