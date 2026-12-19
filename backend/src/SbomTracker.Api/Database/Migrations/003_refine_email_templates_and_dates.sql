-- 003_refine_email_templates_and_dates.sql
-- Refine default email template wording to be clear, constructive, and include
-- First Reported, Last Reported, Last Notified, and SLA Due timestamps.

UPDATE email_templates
SET
    name = 'Outstanding Remediation Reminder',
    subject_template = '[Muster Reminder #{{nag_count}}] {{team_name}}: {{open_count}} open findings ({{overdue_count}} past SLA) in {{project_name}}',
    body_html_template = '<p>Hi <strong>{{team_name}}</strong>,</p><p>Here is a remediation status update for <strong>{{project_name}} / {{repo_name}}</strong>. There are currently <strong>{{open_count}}</strong> open vulnerability findings (<strong>{{kev_count}} CISA KEV</strong>, <strong>{{overdue_count}} past SLA</strong>).</p><ul><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>Last Notification:</strong> {{last_notified}}</li><li><strong>Next SLA Due:</strong> {{sla_due}}</li><li><strong>Team MTTR:</strong> {{mttr_display}}</li></ul><p>Please review and update remediation progress in Muster:</p>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Open Remediation Inbox</a></p>',
    footer_text = 'Scheduled remediation reminder from Muster via Azure Communication Services.',
    updated_at = NOW()
WHERE slug = 'sla-nag-reminder'
  AND body_html_template LIKE '%Friendly (yet persistent)%';

UPDATE email_templates
SET
    body_html_template = '<p><strong>Priority attention requested from {{team_name}}.</strong></p><p>Muster identified <strong>{{kev_count}} CISA KEV</strong> (Known Exploited Vulnerability) finding(s) in <strong>{{project_name}} / {{repo_name}}</strong>.</p><ul><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>SLA Due Date:</strong> {{sla_due}}</li><li><strong>Last Notification:</strong> {{last_notified}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">Review KEV Findings</a></p>',
    updated_at = NOW()
WHERE slug = 'kev-urgent-alert'
  AND body_html_template NOT LIKE '%{{first_reported}}%';

UPDATE email_templates
SET
    body_html_template = '<p>Hi <strong>{{team_name}}</strong>,</p><p>An SBOM remediation report (<strong>{{report_title}}</strong>) for <strong>{{project_name}} / {{repo_name}}</strong> has been assigned to your team.</p><ul><li><strong>Open Findings:</strong> {{open_count}} ({{kev_count}} CISA KEV)</li><li><strong>First Reported:</strong> {{first_reported}}</li><li><strong>Last Reported:</strong> {{last_reported}}</li><li><strong>SLA Due:</strong> {{sla_due}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">View Assigned Report</a></p>',
    updated_at = NOW()
WHERE slug = 'report-assigned'
  AND body_html_template NOT LIKE '%{{first_reported}}%';

UPDATE email_templates
SET
    body_html_template = '<p>Hello <strong>{{team_name}}</strong>,</p><p>Here is your weekly supply-chain security summary across assigned projects:</p><ul><li><strong>Outstanding Findings:</strong> {{open_count}} ({{overdue_count}} past SLA, {{kev_count}} KEV)</li><li><strong>Oldest Finding (First Reported):</strong> {{first_reported}}</li><li><strong>Most Recent Scan (Last Reported):</strong> {{last_reported}}</li><li><strong>Team MTTR:</strong> {{mttr_display}}</li></ul>{{findings_table}}<p style="margin-top:18px;"><a href="{{portal_url}}" style="display:inline-block;background:{{primary_color}};color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;">View Team Dashboard</a></p>',
    updated_at = NOW()
WHERE slug = 'weekly-team-digest'
  AND body_html_template NOT LIKE '%{{first_reported}}%';
