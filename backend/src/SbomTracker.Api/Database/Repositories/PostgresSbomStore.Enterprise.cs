using Npgsql;
using NpgsqlTypes;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

/// <summary>Audit checkpoints, SIEM destinations, API tokens and VEX statements (migration 008).</summary>
public sealed partial class PostgresSbomStore
{
    // ---------------- Audit chain ----------------
    public async Task<(long LastId, string Hash, long Count)?> GetAuditHeadAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT h.id, h.entry_hash, (SELECT COUNT(*) FROM audit_logs)
            FROM (SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1) h
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct) || r.IsDBNull(1)) return null;
        return (r.GetInt64(0), r.GetString(1), r.GetInt64(2));
    }

    public async Task<AuditCheckpointRecord> AddAuditCheckpointAsync(AuditCheckpointRecord c, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_checkpoints (last_entry_id, head_hash, entry_count, key_id, signature, created_at)
            VALUES (@last, @head, @count, @kid, @sig, @at)
            RETURNING id, last_entry_id, head_hash, entry_count, key_id, signature, created_at
            """;
        cmd.Parameters.AddWithValue("last", c.LastEntryId);
        cmd.Parameters.AddWithValue("head", c.HeadHash);
        cmd.Parameters.AddWithValue("count", c.EntryCount);
        cmd.Parameters.AddWithValue("kid", c.KeyId);
        cmd.Parameters.AddWithValue("sig", c.Signature);
        cmd.Parameters.AddWithValue("at", c.CreatedAt);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadCheckpoint(r);
    }

    public async Task<IReadOnlyList<AuditCheckpointRecord>> ListAuditCheckpointsAsync(int limit, CancellationToken ct = default)
    {
        var list = new List<AuditCheckpointRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, last_entry_id, head_hash, entry_count, key_id, signature, created_at FROM audit_checkpoints ORDER BY id DESC LIMIT @limit";
        cmd.Parameters.AddWithValue("limit", (long)Math.Max(1, limit));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadCheckpoint(r));
        return list;
    }

    private static AuditCheckpointRecord ReadCheckpoint(NpgsqlDataReader r) => new(
        r.GetInt64(0), r.GetInt64(1), r.GetString(2), r.GetInt64(3), r.GetString(4), r.GetString(5), r.GetFieldValue<DateTimeOffset>(6));

    // ---------------- SIEM destinations ----------------
    private const string SiemColumns = """
        id, name, kind, endpoint_url, auth_mode, azure_cloud, tenant_id, client_id, dcr_immutable_id, stream_name,
        splunk_index, splunk_source_type, secret_encrypted, is_enabled, cursor_audit_id, events_delivered,
        last_delivery_at, last_error, created_by, created_at, updated_at
        """;

    private static SiemDestinationRecord ReadSiem(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.IsDBNull(6) ? null : r.GetString(6), r.IsDBNull(7) ? null : r.GetString(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.IsDBNull(9) ? null : r.GetString(9),
        r.IsDBNull(10) ? null : r.GetString(10), r.IsDBNull(11) ? null : r.GetString(11),
        r.GetString(12), r.GetBoolean(13), r.GetInt64(14), r.GetInt64(15),
        r.IsDBNull(16) ? null : r.GetFieldValue<DateTimeOffset>(16), r.IsDBNull(17) ? null : r.GetString(17),
        r.GetString(18), r.GetFieldValue<DateTimeOffset>(19), r.GetFieldValue<DateTimeOffset>(20));

    public async Task<IReadOnlyList<SiemDestinationRecord>> ListSiemDestinationsAsync(CancellationToken ct = default)
    {
        var list = new List<SiemDestinationRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {SiemColumns} FROM siem_destinations ORDER BY name";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadSiem(r));
        return list;
    }

    public async Task<SiemDestinationRecord?> GetSiemDestinationAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {SiemColumns} FROM siem_destinations WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadSiem(r) : null;
    }

    public async Task<SiemDestinationRecord> UpsertSiemDestinationAsync(SiemDestinationRecord d, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        // The delivery cursor is set on create only; edits never rewind or skip delivery.
        cmd.CommandText = $"""
            INSERT INTO siem_destinations (id, name, kind, endpoint_url, auth_mode, azure_cloud, tenant_id, client_id,
                dcr_immutable_id, stream_name, splunk_index, splunk_source_type, secret_encrypted, is_enabled,
                cursor_audit_id, created_by)
            VALUES (@id, @name, @kind, @url, @auth, @cloud, @tenant, @client, @dcr, @stream, @index, @stype, @secret,
                @enabled, @cursor, @by)
            ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind, endpoint_url = EXCLUDED.endpoint_url,
                auth_mode = EXCLUDED.auth_mode, azure_cloud = EXCLUDED.azure_cloud, tenant_id = EXCLUDED.tenant_id,
                client_id = EXCLUDED.client_id, dcr_immutable_id = EXCLUDED.dcr_immutable_id, stream_name = EXCLUDED.stream_name,
                splunk_index = EXCLUDED.splunk_index, splunk_source_type = EXCLUDED.splunk_source_type,
                secret_encrypted = EXCLUDED.secret_encrypted, is_enabled = EXCLUDED.is_enabled, updated_at = NOW()
            RETURNING {SiemColumns}
            """;
        cmd.Parameters.AddWithValue("id", d.Id == Guid.Empty ? Guid.NewGuid() : d.Id);
        cmd.Parameters.AddWithValue("name", d.Name);
        cmd.Parameters.AddWithValue("kind", d.Kind);
        cmd.Parameters.AddWithValue("url", d.EndpointUrl);
        cmd.Parameters.AddWithValue("auth", d.AuthMode);
        cmd.Parameters.AddWithValue("cloud", d.AzureCloud);
        cmd.Parameters.Add(new NpgsqlParameter("tenant", NpgsqlDbType.Text) { Value = (object?)d.TenantId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("client", NpgsqlDbType.Text) { Value = (object?)d.ClientId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("dcr", NpgsqlDbType.Text) { Value = (object?)d.DcrImmutableId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("stream", NpgsqlDbType.Text) { Value = (object?)d.StreamName ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("index", NpgsqlDbType.Text) { Value = (object?)d.SplunkIndex ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("stype", NpgsqlDbType.Text) { Value = (object?)d.SplunkSourceType ?? DBNull.Value });
        cmd.Parameters.AddWithValue("secret", d.SecretEncrypted);
        cmd.Parameters.AddWithValue("enabled", d.IsEnabled);
        cmd.Parameters.AddWithValue("cursor", d.CursorAuditId);
        cmd.Parameters.AddWithValue("by", d.CreatedBy);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadSiem(r);
    }

    public async Task DeleteSiemDestinationAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM siem_destinations WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RecordSiemDeliveryAsync(Guid id, long cursorAuditId, int delivered, string? error, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE siem_destinations
            SET cursor_audit_id = GREATEST(cursor_audit_id, @cursor),
                events_delivered = events_delivered + @n,
                last_delivery_at = CASE WHEN @n > 0 THEN NOW() ELSE last_delivery_at END,
                last_error = @err
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("cursor", cursorAuditId);
        cmd.Parameters.AddWithValue("n", (long)delivered);
        cmd.Parameters.Add(new NpgsqlParameter("err", NpgsqlDbType.Text) { Value = (object?)error ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---------------- API tokens ----------------
    private const string TokenColumns = """
        t.id, t.name, t.token_prefix, t.token_hash, t.user_id, t.role, t.team_ids_json::text, t.created_by, t.created_at,
        t.expires_at, t.last_used_at, t.revoked_at, t.revoked_by
        """;

    private static ApiTokenRecord ReadToken(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetGuid(4), r.GetString(5),
        DeserializeGuidList(r.GetString(6)), r.GetString(7), r.GetFieldValue<DateTimeOffset>(8),
        r.GetFieldValue<DateTimeOffset>(9), r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10),
        r.IsDBNull(11) ? null : r.GetFieldValue<DateTimeOffset>(11), r.IsDBNull(12) ? null : r.GetString(12));

    public async Task<ApiTokenRecord> CreateApiTokenAsync(ApiTokenRecord t, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            INSERT INTO api_tokens AS t (id, name, token_prefix, token_hash, user_id, role, team_ids_json, created_by, expires_at)
            VALUES (@id, @name, @prefix, @hash, @uid, @role, @teams, @by, @exp)
            RETURNING {TokenColumns}
            """;
        cmd.Parameters.AddWithValue("id", t.Id == Guid.Empty ? Guid.NewGuid() : t.Id);
        cmd.Parameters.AddWithValue("name", t.Name);
        cmd.Parameters.AddWithValue("prefix", t.TokenPrefix);
        cmd.Parameters.AddWithValue("hash", t.TokenHash);
        cmd.Parameters.AddWithValue("uid", t.UserId);
        cmd.Parameters.AddWithValue("role", t.Role);
        AddJsonb(cmd, "teams", SerializeGuidList(t.TeamIds));
        cmd.Parameters.AddWithValue("by", t.CreatedBy);
        cmd.Parameters.AddWithValue("exp", t.ExpiresAt);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadToken(r);
    }

    public async Task<IReadOnlyList<ApiTokenRecord>> ListApiTokensAsync(CancellationToken ct = default)
    {
        var list = new List<ApiTokenRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {TokenColumns} FROM api_tokens t ORDER BY t.created_at DESC";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadToken(r));
        return list;
    }

    public async Task<(ApiTokenRecord Token, UserRecord User)?> GetApiTokenByHashAsync(string tokenHash, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT {TokenColumns}, u.id, u.entra_oid, u.email, u.display_name, u.created_at, u.last_login_at
            FROM api_tokens t JOIN users u ON u.id = t.user_id
            WHERE t.token_hash = @hash AND t.revoked_at IS NULL AND t.expires_at > NOW()
            """;
        cmd.Parameters.AddWithValue("hash", tokenHash);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        return (ReadToken(r), ReadUser(r, 13));
    }

    public async Task RevokeApiTokenAsync(Guid id, string revokedBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE api_tokens SET revoked_at = NOW(), revoked_by = @by WHERE id = @id AND revoked_at IS NULL";
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("by", revokedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task TouchApiTokenAsync(Guid id, DateTimeOffset at, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        // At most one write per minute per token.
        cmd.CommandText = "UPDATE api_tokens SET last_used_at = @at WHERE id = @id AND (last_used_at IS NULL OR last_used_at < @at - INTERVAL '1 minute')";
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("at", at);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    // ---------------- VEX ----------------
    public async Task<FindingVexRecord?> GetFindingVexAsync(Guid findingId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT finding_id, justification, impact_statement, updated_by, updated_at FROM finding_vex WHERE finding_id = @id";
        cmd.Parameters.AddWithValue("id", findingId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadVex(r) : null;
    }

    public async Task<IReadOnlyList<FindingVexRecord>> ListFindingVexAsync(CancellationToken ct = default)
    {
        var list = new List<FindingVexRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT finding_id, justification, impact_statement, updated_by, updated_at FROM finding_vex";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadVex(r));
        return list;
    }

    public async Task UpsertFindingVexAsync(FindingVexRecord v, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO finding_vex (finding_id, justification, impact_statement, updated_by, updated_at)
            VALUES (@id, @just, @impact, @by, NOW())
            ON CONFLICT (finding_id) DO UPDATE SET justification = EXCLUDED.justification,
                impact_statement = EXCLUDED.impact_statement, updated_by = EXCLUDED.updated_by, updated_at = NOW()
            """;
        cmd.Parameters.AddWithValue("id", v.FindingId);
        cmd.Parameters.Add(new NpgsqlParameter("just", NpgsqlDbType.Text) { Value = (object?)v.Justification ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("impact", NpgsqlDbType.Text) { Value = (object?)v.ImpactStatement ?? DBNull.Value });
        cmd.Parameters.AddWithValue("by", v.UpdatedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static FindingVexRecord ReadVex(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.IsDBNull(1) ? null : r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2),
        r.GetString(3), r.GetFieldValue<DateTimeOffset>(4));
}
