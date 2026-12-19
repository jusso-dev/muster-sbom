using Npgsql;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore
{
    public async Task<IReadOnlyList<TicketingConnectorRecord>> ListTicketingConnectorsAsync(CancellationToken ct = default)
    {
        var list = new List<TicketingConnectorRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, provider, name, base_url, auth_type, username, secret_encrypted, config_json::text,
                   webhook_secret_encrypted, is_enabled, last_synced_at, created_at, updated_at
            FROM ticketing_connectors ORDER BY name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadConnector(r));
        return list;
    }

    public async Task<TicketingConnectorRecord?> GetTicketingConnectorAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, provider, name, base_url, auth_type, username, secret_encrypted, config_json::text,
                   webhook_secret_encrypted, is_enabled, last_synced_at, created_at, updated_at
            FROM ticketing_connectors WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadConnector(r) : null;
    }

    public async Task<TicketingConnectorRecord> UpsertTicketingConnectorAsync(TicketingConnectorRecord c, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = c.Id == Guid.Empty ? Guid.NewGuid() : c.Id;
        cmd.CommandText = """
            INSERT INTO ticketing_connectors (id, provider, name, base_url, auth_type, username, secret_encrypted,
                config_json, webhook_secret_encrypted, is_enabled, updated_at)
            VALUES (@id, @provider, @name, @url, @authType, @user, @secret, @cfg, @whSecret, @enabled, NOW())
            ON CONFLICT (id) DO UPDATE SET
                provider = EXCLUDED.provider,
                name = EXCLUDED.name,
                base_url = EXCLUDED.base_url,
                auth_type = EXCLUDED.auth_type,
                username = EXCLUDED.username,
                secret_encrypted = EXCLUDED.secret_encrypted,
                config_json = EXCLUDED.config_json,
                webhook_secret_encrypted = EXCLUDED.webhook_secret_encrypted,
                is_enabled = EXCLUDED.is_enabled,
                updated_at = NOW()
            RETURNING id, provider, name, base_url, auth_type, username, secret_encrypted, config_json::text,
                      webhook_secret_encrypted, is_enabled, last_synced_at, created_at, updated_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("provider", c.Provider);
        cmd.Parameters.AddWithValue("name", c.Name);
        cmd.Parameters.AddWithValue("url", c.BaseUrl);
        cmd.Parameters.AddWithValue("authType", c.AuthType);
        cmd.Parameters.AddWithValue("user", c.Username);
        cmd.Parameters.AddWithValue("secret", c.SecretEncrypted);
        AddJsonb(cmd, "cfg", c.ConfigJson);
        cmd.Parameters.AddWithValue("whSecret", c.WebhookSecretEncrypted);
        cmd.Parameters.AddWithValue("enabled", c.IsEnabled);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadConnector(r);
    }

    public async Task DeleteTicketingConnectorAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM ticketing_connectors WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<LinkedTicketRecord>> ListLinkedTicketsAsync(Guid? findingId = null, Guid? reportId = null, CancellationToken ct = default)
    {
        var list = new List<LinkedTicketRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        if (findingId.HasValue)
        {
            cmd.CommandText = "SELECT id, connector_id, provider, external_id, external_key, external_url, external_status, finding_id, report_id, created_by, last_synced_at, created_at FROM linked_tickets WHERE finding_id = @id ORDER BY created_at DESC";
            cmd.Parameters.AddWithValue("id", findingId.Value);
        }
        else if (reportId.HasValue)
        {
            cmd.CommandText = "SELECT id, connector_id, provider, external_id, external_key, external_url, external_status, finding_id, report_id, created_by, last_synced_at, created_at FROM linked_tickets WHERE report_id = @id ORDER BY created_at DESC";
            cmd.Parameters.AddWithValue("id", reportId.Value);
        }
        else
        {
            cmd.CommandText = "SELECT id, connector_id, provider, external_id, external_key, external_url, external_status, finding_id, report_id, created_by, last_synced_at, created_at FROM linked_tickets ORDER BY created_at DESC";
        }
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadTicket(r));
        return list;
    }

    public async Task<LinkedTicketRecord?> FindLinkedTicketByExternalIdAsync(Guid connectorId, string externalId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, connector_id, provider, external_id, external_key, external_url, external_status, finding_id, report_id, created_by, last_synced_at, created_at FROM linked_tickets WHERE connector_id = @cid AND (external_id = @eid OR external_key = @eid) LIMIT 1";
        cmd.Parameters.AddWithValue("cid", connectorId);
        cmd.Parameters.AddWithValue("eid", externalId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadTicket(r) : null;
    }

    public async Task<LinkedTicketRecord> CreateLinkedTicketAsync(LinkedTicketRecord t, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = t.Id == Guid.Empty ? Guid.NewGuid() : t.Id;
        cmd.CommandText = """
            INSERT INTO linked_tickets (id, connector_id, provider, external_id, external_key, external_url,
                external_status, finding_id, report_id, created_by, last_synced_at)
            VALUES (@id, @cid, @provider, @eid, @ekey, @eurl, @status, @fid, @rid, @by, @synced)
            RETURNING id, connector_id, provider, external_id, external_key, external_url, external_status,
                      finding_id, report_id, created_by, last_synced_at, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("cid", t.ConnectorId);
        cmd.Parameters.AddWithValue("provider", t.Provider);
        cmd.Parameters.AddWithValue("eid", t.ExternalId);
        cmd.Parameters.AddWithValue("ekey", t.ExternalKey);
        cmd.Parameters.AddWithValue("eurl", t.ExternalUrl);
        cmd.Parameters.AddWithValue("status", t.ExternalStatus);
        cmd.Parameters.AddWithValue("fid", (object?)t.FindingId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("rid", (object?)t.ReportId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("by", t.CreatedBy);
        cmd.Parameters.AddWithValue("synced", (object?)t.LastSyncedAt ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadTicket(r);
    }

    public async Task UpdateLinkedTicketStatusAsync(Guid ticketId, string externalStatus, DateTimeOffset syncedAt, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE linked_tickets SET external_status = @status, last_synced_at = @at WHERE id = @id";
        cmd.Parameters.AddWithValue("id", ticketId);
        cmd.Parameters.AddWithValue("status", externalStatus);
        cmd.Parameters.AddWithValue("at", syncedAt);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<AutoTicketRuleRecord>> ListAutoTicketRulesAsync(CancellationToken ct = default)
    {
        var list = new List<AutoTicketRuleRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, connector_id, trigger_on_kev, trigger_on_pwn_watch, min_severity, team_id, is_enabled, created_at FROM auto_ticket_rules ORDER BY created_at DESC";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new AutoTicketRuleRecord(
                r.GetGuid(0), r.GetString(1), r.GetGuid(2), r.GetBoolean(3), r.GetBoolean(4),
                r.GetString(5), r.IsDBNull(6) ? null : r.GetGuid(6), r.GetBoolean(7), r.GetFieldValue<DateTimeOffset>(8)));
        }
        return list;
    }

    public async Task<AutoTicketRuleRecord> CreateAutoTicketRuleAsync(AutoTicketRuleRecord rule, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = rule.Id == Guid.Empty ? Guid.NewGuid() : rule.Id;
        cmd.CommandText = """
            INSERT INTO auto_ticket_rules (id, name, connector_id, trigger_on_kev, trigger_on_pwn_watch, min_severity, team_id, is_enabled)
            VALUES (@id, @name, @cid, @kev, @pwn, @sev, @tid, @enabled)
            RETURNING id, name, connector_id, trigger_on_kev, trigger_on_pwn_watch, min_severity, team_id, is_enabled, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("name", rule.Name);
        cmd.Parameters.AddWithValue("cid", rule.ConnectorId);
        cmd.Parameters.AddWithValue("kev", rule.TriggerOnKev);
        cmd.Parameters.AddWithValue("pwn", rule.TriggerOnPwnWatch);
        cmd.Parameters.AddWithValue("sev", rule.MinSeverity);
        cmd.Parameters.AddWithValue("tid", (object?)rule.TeamId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("enabled", rule.IsEnabled);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return new AutoTicketRuleRecord(
            r.GetGuid(0), r.GetString(1), r.GetGuid(2), r.GetBoolean(3), r.GetBoolean(4),
            r.GetString(5), r.IsDBNull(6) ? null : r.GetGuid(6), r.GetBoolean(7), r.GetFieldValue<DateTimeOffset>(8));
    }

    public async Task DeleteAutoTicketRuleAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM auto_ticket_rules WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<NotificationChannelRecord>> ListNotificationChannelsAsync(CancellationToken ct = default)
    {
        var list = new List<NotificationChannelRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, channel_type, name, endpoint_or_host, secret_encrypted, config_json::text,
                   notify_on_assignment, notify_on_kev, notify_on_sla_breach, is_enabled, created_at
            FROM notification_channels ORDER BY name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadChannel(r));
        return list;
    }

    public async Task<NotificationChannelRecord> UpsertNotificationChannelAsync(NotificationChannelRecord ch, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = ch.Id == Guid.Empty ? Guid.NewGuid() : ch.Id;
        cmd.CommandText = """
            INSERT INTO notification_channels (id, channel_type, name, endpoint_or_host, secret_encrypted,
                config_json, notify_on_assignment, notify_on_kev, notify_on_sla_breach, is_enabled)
            VALUES (@id, @type, @name, @endpoint, @secret, @cfg, @nAssign, @nKev, @nSla, @enabled)
            ON CONFLICT (id) DO UPDATE SET
                channel_type = EXCLUDED.channel_type,
                name = EXCLUDED.name,
                endpoint_or_host = EXCLUDED.endpoint_or_host,
                secret_encrypted = EXCLUDED.secret_encrypted,
                config_json = EXCLUDED.config_json,
                notify_on_assignment = EXCLUDED.notify_on_assignment,
                notify_on_kev = EXCLUDED.notify_on_kev,
                notify_on_sla_breach = EXCLUDED.notify_on_sla_breach,
                is_enabled = EXCLUDED.is_enabled
            RETURNING id, channel_type, name, endpoint_or_host, secret_encrypted, config_json::text,
                      notify_on_assignment, notify_on_kev, notify_on_sla_breach, is_enabled, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("type", ch.ChannelType);
        cmd.Parameters.AddWithValue("name", ch.Name);
        cmd.Parameters.AddWithValue("endpoint", ch.EndpointOrHost);
        cmd.Parameters.AddWithValue("secret", ch.SecretEncrypted);
        AddJsonb(cmd, "cfg", ch.ConfigJson);
        cmd.Parameters.AddWithValue("nAssign", ch.NotifyOnAssignment);
        cmd.Parameters.AddWithValue("nKev", ch.NotifyOnKev);
        cmd.Parameters.AddWithValue("nSla", ch.NotifyOnSlaBreach);
        cmd.Parameters.AddWithValue("enabled", ch.IsEnabled);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadChannel(r);
    }

    public async Task DeleteNotificationChannelAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM notification_channels WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static TicketingConnectorRecord ReadConnector(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetString(6), r.GetString(7), r.GetString(8), r.GetBoolean(9),
        r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10),
        r.GetFieldValue<DateTimeOffset>(11), r.GetFieldValue<DateTimeOffset>(12));

    private static LinkedTicketRecord ReadTicket(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetString(6), r.IsDBNull(7) ? null : r.GetGuid(7), r.IsDBNull(8) ? null : r.GetGuid(8),
        r.GetString(9), r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10),
        r.GetFieldValue<DateTimeOffset>(11));

    private static NotificationChannelRecord ReadChannel(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetBoolean(6), r.GetBoolean(7), r.GetBoolean(8), r.GetBoolean(9), r.GetFieldValue<DateTimeOffset>(10));
}
