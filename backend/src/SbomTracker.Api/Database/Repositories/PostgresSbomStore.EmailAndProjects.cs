using Npgsql;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore
{
    public async Task<IReadOnlyList<ProjectAccessGrantRecord>> ListProjectAccessGrantsAsync(CancellationToken ct = default)
    {
        var list = new List<ProjectAccessGrantRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, org_id, project_name, principal_type, principal_id, principal_display_name,
                   access_level, created_by, created_at
            FROM project_access_grants ORDER BY project_name, principal_type, principal_display_name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadProjectGrant(r));
        return list;
    }

    public async Task<ProjectAccessGrantRecord> CreateProjectAccessGrantAsync(ProjectAccessGrantRecord g, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = g.Id == Guid.Empty ? Guid.NewGuid() : g.Id;
        cmd.CommandText = """
            INSERT INTO project_access_grants (id, org_id, project_name, principal_type, principal_id, principal_display_name, access_level, created_by)
            VALUES (@id, @orgId, @proj, @pType, @pId, @pName, @level, @by)
            ON CONFLICT (org_id, project_name, principal_type, principal_id) DO UPDATE SET
                principal_display_name = EXCLUDED.principal_display_name,
                access_level = EXCLUDED.access_level
            RETURNING id, org_id, project_name, principal_type, principal_id, principal_display_name, access_level, created_by, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("orgId", g.OrgId);
        cmd.Parameters.AddWithValue("proj", g.ProjectName);
        cmd.Parameters.AddWithValue("pType", g.PrincipalType);
        cmd.Parameters.AddWithValue("pId", g.PrincipalId);
        cmd.Parameters.AddWithValue("pName", g.PrincipalDisplayName);
        cmd.Parameters.AddWithValue("level", g.AccessLevel);
        cmd.Parameters.AddWithValue("by", g.CreatedBy);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadProjectGrant(r);
    }

    public async Task DeleteProjectAccessGrantAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM project_access_grants WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<AcsEmailSettingsRecord> GetAcsEmailSettingsAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT endpoint_url, access_key_encrypted, sender_address, sender_display_name,
                   is_enabled, nag_enabled, nag_interval_hours, nag_overdue_only, nag_kev_interval_hours,
                   default_escalation_emails, updated_at
            FROM acs_email_settings WHERE id = 1
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return new AcsEmailSettingsRecord("", "", "", "Muster Security", false, true, 24, false, 12, "", DateTimeOffset.UtcNow);
        }
        return new AcsEmailSettingsRecord(
            r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
            r.GetBoolean(4), r.GetBoolean(5), r.GetInt32(6), r.GetBoolean(7),
            r.GetInt32(8), r.GetString(9), r.GetFieldValue<DateTimeOffset>(10));
    }

    public async Task<AcsEmailSettingsRecord> SaveAcsEmailSettingsAsync(AcsEmailSettingsRecord s, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO acs_email_settings (id, endpoint_url, access_key_encrypted, sender_address, sender_display_name,
                is_enabled, nag_enabled, nag_interval_hours, nag_overdue_only, nag_kev_interval_hours, default_escalation_emails, updated_at)
            VALUES (1, @ep, @key, @sender, @displayName, @enabled, @nag, @nagHrs, @overdueOnly, @kevHrs, @esc, NOW())
            ON CONFLICT (id) DO UPDATE SET
                endpoint_url = EXCLUDED.endpoint_url,
                access_key_encrypted = EXCLUDED.access_key_encrypted,
                sender_address = EXCLUDED.sender_address,
                sender_display_name = EXCLUDED.sender_display_name,
                is_enabled = EXCLUDED.is_enabled,
                nag_enabled = EXCLUDED.nag_enabled,
                nag_interval_hours = EXCLUDED.nag_interval_hours,
                nag_overdue_only = EXCLUDED.nag_overdue_only,
                nag_kev_interval_hours = EXCLUDED.nag_kev_interval_hours,
                default_escalation_emails = EXCLUDED.default_escalation_emails,
                updated_at = NOW()
            """;
        cmd.Parameters.AddWithValue("ep", s.EndpointUrl);
        cmd.Parameters.AddWithValue("key", s.AccessKeyEncrypted);
        cmd.Parameters.AddWithValue("sender", s.SenderAddress);
        cmd.Parameters.AddWithValue("displayName", s.SenderDisplayName);
        cmd.Parameters.AddWithValue("enabled", s.IsEnabled);
        cmd.Parameters.AddWithValue("nag", s.NagEnabled);
        cmd.Parameters.AddWithValue("nagHrs", s.NagIntervalHours);
        cmd.Parameters.AddWithValue("overdueOnly", s.NagOverdueOnly);
        cmd.Parameters.AddWithValue("kevHrs", s.NagKevIntervalHours);
        cmd.Parameters.AddWithValue("esc", s.DefaultEscalationEmails);
        await cmd.ExecuteNonQueryAsync(ct);
        return await GetAcsEmailSettingsAsync(ct);
    }

    public async Task<IReadOnlyList<EmailTemplateRecord>> ListEmailTemplatesAsync(CancellationToken ct = default)
    {
        var list = new List<EmailTemplateRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, slug, name, event_type, subject_template, header_title, body_html_template, footer_text,
                   primary_color, accent_color, background_color, logo_url, tone, is_default, updated_at
            FROM email_templates ORDER BY is_default DESC, name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadTemplate(r));
        return list;
    }

    public async Task<EmailTemplateRecord?> GetEmailTemplateBySlugAsync(string slug, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, slug, name, event_type, subject_template, header_title, body_html_template, footer_text,
                   primary_color, accent_color, background_color, logo_url, tone, is_default, updated_at
            FROM email_templates WHERE slug = @slug
            """;
        cmd.Parameters.AddWithValue("slug", slug);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadTemplate(r) : null;
    }

    public async Task<EmailTemplateRecord> UpsertEmailTemplateAsync(EmailTemplateRecord t, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = t.Id == Guid.Empty ? Guid.NewGuid() : t.Id;
        cmd.CommandText = """
            INSERT INTO email_templates (id, slug, name, event_type, subject_template, header_title, body_html_template,
                footer_text, primary_color, accent_color, background_color, logo_url, tone, is_default, updated_at)
            VALUES (@id, @slug, @name, @evt, @subj, @hdr, @body, @footer, @pColor, @aColor, @bgColor, @logo, @tone, @isDef, NOW())
            ON CONFLICT (slug) DO UPDATE SET
                name = EXCLUDED.name,
                event_type = EXCLUDED.event_type,
                subject_template = EXCLUDED.subject_template,
                header_title = EXCLUDED.header_title,
                body_html_template = EXCLUDED.body_html_template,
                footer_text = EXCLUDED.footer_text,
                primary_color = EXCLUDED.primary_color,
                accent_color = EXCLUDED.accent_color,
                background_color = EXCLUDED.background_color,
                logo_url = EXCLUDED.logo_url,
                tone = EXCLUDED.tone,
                is_default = EXCLUDED.is_default,
                updated_at = NOW()
            RETURNING id, slug, name, event_type, subject_template, header_title, body_html_template, footer_text,
                      primary_color, accent_color, background_color, logo_url, tone, is_default, updated_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("slug", t.Slug);
        cmd.Parameters.AddWithValue("name", t.Name);
        cmd.Parameters.AddWithValue("evt", t.EventType);
        cmd.Parameters.AddWithValue("subj", t.SubjectTemplate);
        cmd.Parameters.AddWithValue("hdr", t.HeaderTitle);
        cmd.Parameters.AddWithValue("body", t.BodyHtmlTemplate);
        cmd.Parameters.AddWithValue("footer", t.FooterText);
        cmd.Parameters.AddWithValue("pColor", t.PrimaryColor);
        cmd.Parameters.AddWithValue("aColor", t.AccentColor);
        cmd.Parameters.AddWithValue("bgColor", t.BackgroundColor);
        cmd.Parameters.AddWithValue("logo", t.LogoUrl);
        cmd.Parameters.AddWithValue("tone", t.Tone);
        cmd.Parameters.AddWithValue("isDef", t.IsDefault);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadTemplate(r);
    }

    public async Task DeleteEmailTemplateAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM email_templates WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<EmailDispatchLogRecord> AddEmailDispatchLogAsync(EmailDispatchLogRecord log, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO email_dispatch_logs (template_slug, event_type, entity_type, entity_id, recipients, subject, provider, external_message_id, status, error_message)
            VALUES (@slug, @evt, @etype, @eid, @rec, @subj, @prov, @mid, @status, @err)
            RETURNING id, template_slug, event_type, entity_type, entity_id, recipients, subject, provider, external_message_id, status, error_message, sent_at
            """;
        cmd.Parameters.AddWithValue("slug", log.TemplateSlug);
        cmd.Parameters.AddWithValue("evt", log.EventType);
        cmd.Parameters.AddWithValue("etype", log.EntityType);
        cmd.Parameters.AddWithValue("eid", log.EntityId);
        cmd.Parameters.AddWithValue("rec", log.Recipients);
        cmd.Parameters.AddWithValue("subj", log.Subject);
        cmd.Parameters.AddWithValue("prov", log.Provider);
        cmd.Parameters.AddWithValue("mid", (object?)log.ExternalMessageId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("status", log.Status);
        cmd.Parameters.AddWithValue("err", (object?)log.ErrorMessage ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadDispatchLog(r);
    }

    public async Task<IReadOnlyList<EmailDispatchLogRecord>> ListEmailDispatchLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default)
    {
        var list = new List<EmailDispatchLogRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        if (!string.IsNullOrEmpty(entityType) && !string.IsNullOrEmpty(entityId))
        {
            cmd.CommandText = """
                SELECT id, template_slug, event_type, entity_type, entity_id, recipients, subject, provider, external_message_id, status, error_message, sent_at
                FROM email_dispatch_logs WHERE entity_type = @etype AND entity_id = @eid ORDER BY sent_at DESC LIMIT @limit
                """;
            cmd.Parameters.AddWithValue("etype", entityType);
            cmd.Parameters.AddWithValue("eid", entityId);
        }
        else
        {
            cmd.CommandText = """
                SELECT id, template_slug, event_type, entity_type, entity_id, recipients, subject, provider, external_message_id, status, error_message, sent_at
                FROM email_dispatch_logs ORDER BY sent_at DESC LIMIT @limit
                """;
        }
        cmd.Parameters.AddWithValue("limit", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadDispatchLog(r));
        return list;
    }

    private static ProjectAccessGrantRecord ReadProjectGrant(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetString(5), r.GetString(6), r.GetString(7), r.GetFieldValue<DateTimeOffset>(8));

    private static EmailTemplateRecord ReadTemplate(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetString(5), r.GetString(6), r.GetString(7), r.GetString(8), r.GetString(9),
        r.GetString(10), r.GetString(11), r.GetString(12), r.GetBoolean(13), r.GetFieldValue<DateTimeOffset>(14));

    private static EmailDispatchLogRecord ReadDispatchLog(NpgsqlDataReader r) => new(
        r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetString(5), r.GetString(6), r.GetString(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.GetString(9),
        r.IsDBNull(10) ? null : r.GetString(10), r.GetFieldValue<DateTimeOffset>(11));
}
