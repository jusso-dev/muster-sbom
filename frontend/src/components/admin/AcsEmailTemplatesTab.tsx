import React, { useEffect, useState } from 'react';
import { Mail, Palette, Eye, Send, Plus, Trash2, BellRing } from 'lucide-react';
import { api } from '@/api/client';
import type { AcsEmailSettings, EmailDispatchLog, EmailTemplate } from '@/api/types';
import { Badge, Button, Card, Input, Select, Textarea } from '@/components/ui/primitives';
import { formatDateTime } from '@/lib/utils';

interface Props {
  acs: AcsEmailSettings;
  templates: EmailTemplate[];
  logs: EmailDispatchLog[];
  onChanged: (message: string) => Promise<void>;
}

const TEMPLATE_VARS = [
  '{{team_name}}',
  '{{project_name}}',
  '{{repo_name}}',
  '{{report_title}}',
  '{{open_count}}',
  '{{kev_count}}',
  '{{overdue_count}}',
  '{{sla_due}}',
  '{{first_reported}}',
  '{{last_reported}}',
  '{{last_notified}}',
  '{{mttr_display}}',
  '{{nag_count}}',
  '{{portal_url}}',
  '{{findings_table}}',
];

export function AcsEmailTemplatesTab({ acs: initialAcs, templates, logs, onChanged }: Props) {
  const [acs, setAcs] = useState<AcsEmailSettings>(initialAcs);
  const [connStr, setConnStr] = useState('');
  const [accessKey, setAccessKey] = useState('');
  const [testRecipient, setTestRecipient] = useState('');

  const [editing, setEditing] = useState<EmailTemplate>(
    templates[0] ?? {
      id: '',
      slug: 'custom-reminder',
      name: 'Custom Reminder',
      eventType: 'SlaNag',
      subjectTemplate: '[Muster #{{nag_count}}] {{team_name}}: {{open_count}} outstanding vulnerabilities',
      headerTitle: 'Muster Security Reminder',
      bodyHtmlTemplate: '<p>Hi {{team_name}}, please remediate your {{open_count}} open findings.</p>{{findings_table}}',
      footerText: 'Sent by Muster via Azure Communication Services',
      primaryColor: '#4F46E5',
      accentColor: '#22D3EE',
      backgroundColor: '#0F172A',
      logoUrl: '',
      tone: 'Firm',
      isDefault: false,
      updatedAt: '',
    }
  );
  const [preview, setPreview] = useState<{ renderedSubject: string; renderedHtml: string } | null>(null);

  useEffect(() => {
    setAcs(initialAcs);
  }, [initialAcs]);

  const loadPreview = async (tpl: EmailTemplate) => {
    try {
      const res = await api.previewEmailTemplate({
        subjectTemplate: tpl.subjectTemplate,
        headerTitle: tpl.headerTitle,
        bodyHtmlTemplate: tpl.bodyHtmlTemplate,
        footerText: tpl.footerText,
        primaryColor: tpl.primaryColor,
        accentColor: tpl.accentColor,
        backgroundColor: tpl.backgroundColor,
        logoUrl: tpl.logoUrl,
        tone: tpl.tone,
      });
      setPreview(res);
    } catch {
      // ignore transient preview error
    }
  };

  useEffect(() => {
    const t = setTimeout(() => void loadPreview(editing), 250);
    return () => clearTimeout(t);
  }, [editing]);

  const handleSaveAcs = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.saveAcsEmailSettings({
      connectionString: connStr || undefined,
      endpointUrl: acs.endpointUrl,
      accessKey: accessKey || undefined,
      senderAddress: acs.senderAddress,
      senderDisplayName: acs.senderDisplayName,
      isEnabled: acs.isEnabled,
      nagEnabled: acs.nagEnabled,
      nagIntervalHours: acs.nagIntervalHours,
      nagOverdueOnly: acs.nagOverdueOnly,
      nagKevIntervalHours: acs.nagKevIntervalHours,
      defaultEscalationEmails: acs.defaultEscalationEmails,
    });
    setConnStr('');
    setAccessKey('');
    await onChanged('Azure Communication Services Email & nagging settings saved (access key encrypted at rest).');
  };

  const handleSaveTemplate = async () => {
    await api.saveEmailTemplate({
      id: editing.id || undefined,
      slug: editing.slug,
      name: editing.name,
      eventType: editing.eventType,
      subjectTemplate: editing.subjectTemplate,
      headerTitle: editing.headerTitle,
      bodyHtmlTemplate: editing.bodyHtmlTemplate,
      footerText: editing.footerText,
      primaryColor: editing.primaryColor,
      accentColor: editing.accentColor,
      backgroundColor: editing.backgroundColor,
      logoUrl: editing.logoUrl,
      tone: editing.tone,
      isDefault: editing.isDefault,
    });
    await onChanged(`Saved custom themed email template "${editing.name}".`);
  };

  const handleTestSend = async () => {
    const log = await api.sendEmailNudge({
      templateSlug: editing.slug,
      overrideRecipients: testRecipient || undefined,
    });
    await onChanged(
      log.status === 'Sent'
        ? `ACS email sent to ${log.recipients} (ID: ${log.externalMessageId ?? 'queued'}).`
        : `ACS dispatch ${log.status}: ${log.errorMessage ?? 'Check ACS configuration'}`
    );
  };

  return (
    <div className="space-y-6">
      {/* ACS Config + Escalation / Nagging Schedule */}
      <Card className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Mail className="h-4 w-4 text-slate-500" aria-hidden="true" />
              Azure Communication Services (ACS) Email & Automated Nagging
            </h2>
            <p className="text-xs text-slate-400">
              Uses native HMAC-SHA256 ACS REST signing to send assignment notices, urgent KEV alerts, weekly MTTR digests, and persistent SLA reminders.
            </p>
          </div>
          <Badge className={acs.isEnabled && acs.hasAccessKey ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40' : 'bg-amber-500/15 text-amber-300 border-amber-500/40'}>
            {acs.isEnabled && acs.hasAccessKey ? 'ACS Active' : 'Not Configured'}
          </Badge>
        </div>

        <form onSubmit={(e) => void handleSaveAcs(e)} className="grid grid-cols-1 gap-4 text-xs lg:grid-cols-2">
          <div className="space-y-3">
            <div>
              <label className="mb-1 block text-slate-400">ACS Connection String (quick paste — auto-parses endpoint & key)</label>
              <Input
                type="password"
                placeholder="endpoint=https://<name>.australia.communication.azure.com/;accesskey=..."
                value={connStr}
                onChange={(e) => setConnStr(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">ACS Endpoint URL</label>
                <Input
                  placeholder="https://my-acs.australia.communication.azure.com"
                  value={acs.endpointUrl}
                  onChange={(e) => setAcs({ ...acs, endpointUrl: e.target.value })}
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">
                  Access Key {acs.hasAccessKey ? '(stored encrypted)' : ''}
                </label>
                <Input
                  type="password"
                  placeholder="Leave blank to keep stored key"
                  value={accessKey}
                  onChange={(e) => setAccessKey(e.target.value)}
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Verified ACS Sender Address</label>
                <Input
                  placeholder="DoNotReply@<domain>.azurecomm.net"
                  value={acs.senderAddress}
                  onChange={(e) => setAcs({ ...acs, senderAddress: e.target.value })}
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Default Escalation Recipients (comma-separated)</label>
                <Input
                  placeholder="secops@yumait.au, leads@yumait.au"
                  value={acs.defaultEscalationEmails}
                  onChange={(e) => setAcs({ ...acs, defaultEscalationEmails: e.target.value })}
                />
              </div>
            </div>
          </div>

          <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <BellRing className="h-3.5 w-3.5 text-amber-400" /> Escalation & Nagging Cadence
            </div>
            <div className="flex flex-wrap gap-4">
              <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                <input type="checkbox" checked={acs.isEnabled} onChange={(e) => setAcs({ ...acs, isEnabled: e.target.checked })} />
                Enable ACS Email Sending
              </label>
              <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                <input type="checkbox" checked={acs.nagEnabled} onChange={(e) => setAcs({ ...acs, nagEnabled: e.target.checked })} />
                Auto-Nag Teams on Outstanding Findings
              </label>
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input type="checkbox" checked={acs.nagOverdueOnly} onChange={(e) => setAcs({ ...acs, nagOverdueOnly: e.target.checked })} />
                Only nag when overdue or KEV
              </label>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-slate-400">Standard Nag Interval (hours)</label>
                <Input
                  type="number"
                  min={1}
                  value={acs.nagIntervalHours}
                  onChange={(e) => setAcs({ ...acs, nagIntervalHours: Number(e.target.value) })}
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Urgent KEV Nag Interval (hours)</label>
                <Input
                  type="number"
                  min={1}
                  value={acs.nagKevIntervalHours}
                  onChange={(e) => setAcs({ ...acs, nagKevIntervalHours: Number(e.target.value) })}
                />
              </div>
            </div>
            <div className="flex items-center justify-between pt-2">
              <Button type="submit" size="sm">Save ACS Email Settings</Button>
            </div>
          </div>
        </form>
      </Card>

      {/* Custom Themed Email Template Studio */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Card className="p-5 space-y-4 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Palette className="h-4 w-4 text-indigo-400" />
              Custom Themed Email Template Studio
            </h2>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                setEditing({
                  id: '',
                  slug: `custom-${Date.now().toString().slice(-4)}`,
                  name: 'New Custom Theme',
                  eventType: 'Custom',
                  subjectTemplate: '[Muster] {{team_name}}: {{open_count}} findings need attention',
                  headerTitle: 'Action Required',
                  bodyHtmlTemplate: '<p>Hi <strong>{{team_name}}</strong>,</p><p>You have {{open_count}} outstanding vulnerabilities (MTTR: {{mttr_display}}).</p>{{findings_table}}',
                  footerText: 'Sent by Muster via Azure Communication Services',
                  primaryColor: '#6366F1',
                  accentColor: '#22D3EE',
                  backgroundColor: '#0F172A',
                  logoUrl: '',
                  tone: 'Firm',
                  isDefault: false,
                  updatedAt: '',
                })
              }
            >
              <Plus className="h-3.5 w-3.5" /> New Template
            </Button>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {templates.map((t) => (
              <button
                key={t.id}
                onClick={() => setEditing(t)}
                className={`rounded-lg border px-2.5 py-1 text-xs cursor-pointer transition ${
                  editing.slug === t.slug
                    ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200 font-semibold'
                    : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="inline-block h-2 w-2 rounded-full mr-1.5" style={{ background: t.primaryColor }} />
                {t.name}
              </button>
            ))}
          </div>

          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Template Name</label>
                <Input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Slug</label>
                <Input value={editing.slug} onChange={(e) => setEditing({ ...editing, slug: e.target.value })} />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Event Type</label>
                <Select value={editing.eventType} onChange={(e) => setEditing({ ...editing, eventType: e.target.value })}>
                  <option value="SlaNag">SLA Nudge / Reminder</option>
                  <option value="KevAlert">Urgent KEV Alert</option>
                  <option value="ReportAssigned">Report Assigned</option>
                  <option value="WeeklyDigest">Weekly MTTR Digest</option>
                  <option value="Custom">Custom</option>
                </Select>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Tone Badge</label>
                <Select value={editing.tone} onChange={(e) => setEditing({ ...editing, tone: e.target.value })}>
                  <option value="Friendly">Friendly</option>
                  <option value="Firm">Firm</option>
                  <option value="Urgent">Urgent</option>
                  <option value="Executive">Executive</option>
                </Select>
              </div>
            </div>

            {/* Theme Color Pickers */}
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Primary Color</label>
                <div className="flex items-center gap-1.5">
                  <input type="color" value={editing.primaryColor} onChange={(e) => setEditing({ ...editing, primaryColor: e.target.value })} className="h-8 w-8 rounded border border-slate-700 bg-transparent cursor-pointer" />
                  <Input value={editing.primaryColor} onChange={(e) => setEditing({ ...editing, primaryColor: e.target.value })} />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Accent Color</label>
                <div className="flex items-center gap-1.5">
                  <input type="color" value={editing.accentColor} onChange={(e) => setEditing({ ...editing, accentColor: e.target.value })} className="h-8 w-8 rounded border border-slate-700 bg-transparent cursor-pointer" />
                  <Input value={editing.accentColor} onChange={(e) => setEditing({ ...editing, accentColor: e.target.value })} />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Canvas Background</label>
                <div className="flex items-center gap-1.5">
                  <input type="color" value={editing.backgroundColor} onChange={(e) => setEditing({ ...editing, backgroundColor: e.target.value })} className="h-8 w-8 rounded border border-slate-700 bg-transparent cursor-pointer" />
                  <Input value={editing.backgroundColor} onChange={(e) => setEditing({ ...editing, backgroundColor: e.target.value })} />
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-slate-400">Subject Template</label>
              <Input value={editing.subjectTemplate} onChange={(e) => setEditing({ ...editing, subjectTemplate: e.target.value })} />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-slate-400">Header Title</label>
                <Input value={editing.headerTitle} onChange={(e) => setEditing({ ...editing, headerTitle: e.target.value })} />
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Brand Logo URL (optional)</label>
                <Input placeholder="https://.../logo.png" value={editing.logoUrl} onChange={(e) => setEditing({ ...editing, logoUrl: e.target.value })} />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-slate-400">Body HTML Template (click a variable chip to insert)</label>
              <div className="mb-1.5 flex flex-wrap gap-1">
                {TEMPLATE_VARS.map((v) => (
                  <button
                    key={v}
                    type="button"
                    onClick={() => setEditing({ ...editing, bodyHtmlTemplate: editing.bodyHtmlTemplate + ' ' + v })}
                    className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300 hover:bg-slate-800 cursor-pointer"
                  >
                    {v}
                  </button>
                ))}
              </div>
              <Textarea rows={5} value={editing.bodyHtmlTemplate} onChange={(e) => setEditing({ ...editing, bodyHtmlTemplate: e.target.value })} />
            </div>

            <div>
              <label className="mb-1 block text-slate-400">Footer Text</label>
              <Input value={editing.footerText} onChange={(e) => setEditing({ ...editing, footerText: e.target.value })} />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
              <div className="flex items-center gap-2">
                <Button size="sm" onClick={() => void handleSaveTemplate()}>Save Template</Button>
                {editing.id && (
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => void api.deleteEmailTemplate(editing.id).then(() => onChanged('Template deleted.'))}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <Input
                  className="w-48"
                  placeholder="test@yumait.au"
                  value={testRecipient}
                  onChange={(e) => setTestRecipient(e.target.value)}
                />
                <Button size="sm" variant="secondary" onClick={() => void handleTestSend()}>
                  <Send className="h-3.5 w-3.5" /> Send Test
                </Button>
              </div>
            </div>
          </div>
        </Card>

        {/* Live Rendered Email Preview */}
        <Card className="p-5 flex flex-col space-y-3 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Eye className="h-4 w-4 text-emerald-400" />
              Live Themed Email Preview
            </h2>
            <Badge>{editing.tone}</Badge>
          </div>
          {preview && (
            <div className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs">
              <span className="text-slate-400">Subject: </span>
              <span className="font-semibold text-white">{preview.renderedSubject}</span>
            </div>
          )}
          <iframe
            title="Email template live preview"
            sandbox=""
            srcDoc={preview?.renderedHtml ?? ''}
            className="min-h-[460px] w-full flex-1 rounded-xl border border-slate-800 bg-slate-950"
          />
        </Card>
      </div>

      {/* ACS Email Dispatch History */}
      <Card className="p-5 space-y-3">
        <h2 className="text-sm font-semibold text-white">Recent ACS Email & Nudge Dispatch History</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-3">Sent</th>
                <th className="py-2 pr-3">Template</th>
                <th className="py-2 pr-3">Recipients</th>
                <th className="py-2 pr-3">Subject</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    No ACS emails dispatched yet.
                  </td>
                </tr>
              ) : (
                logs.map((l) => (
                  <tr key={l.id}>
                    <td className="py-2 pr-3 text-slate-400">{formatDateTime(l.sentAt)}</td>
                    <td className="py-2 pr-3 font-mono text-indigo-300">{l.templateSlug}</td>
                    <td className="py-2 pr-3 text-slate-300">{l.recipients || '—'}</td>
                    <td className="py-2 pr-3 text-slate-200 max-w-sm truncate">{l.subject}</td>
                    <td className="py-2">
                      <Badge
                        className={
                          l.status === 'Sent'
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            : l.status === 'Skipped'
                              ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                              : 'bg-red-500/15 text-red-300 border-red-500/40'
                        }
                      >
                        {l.status}
                      </Badge>
                      {l.errorMessage && <span className="ml-2 text-[11px] text-red-400">{l.errorMessage}</span>}
                    </td>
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
