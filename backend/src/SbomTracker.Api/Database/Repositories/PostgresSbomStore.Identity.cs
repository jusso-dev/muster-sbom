using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using SbomTracker.Api.Models;
using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore(NpgsqlDataSource dataSource) : ISbomStore
{
    private static string SerializeStringList(IReadOnlyList<string> list) =>
        JsonSerializer.Serialize(list, AppJsonSerializerContext.Default.IReadOnlyListString);

    private static IReadOnlyList<string> DeserializeStringList(string? json) =>
        string.IsNullOrWhiteSpace(json)
            ? []
            : JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.ListString) ?? [];

    private static string SerializeGuidList(IReadOnlyList<Guid> list) =>
        JsonSerializer.Serialize(list, AppJsonSerializerContext.Default.IReadOnlyListGuid);

    private static IReadOnlyList<Guid> DeserializeGuidList(string? json) =>
        string.IsNullOrWhiteSpace(json)
            ? []
            : JsonSerializer.Deserialize(json, AppJsonSerializerContext.Default.ListGuid) ?? [];

    private static void AddJsonb(NpgsqlCommand cmd, string name, string json)
    {
        var p = cmd.Parameters.Add(name, NpgsqlDbType.Jsonb);
        p.Value = string.IsNullOrWhiteSpace(json) ? "{}" : json;
    }

    public async Task<UserRecord> UpsertUserAsync(string entraOid, string email, string displayName, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO users (entra_oid, email, display_name, last_login_at)
            VALUES (@oid, @email, @name, NOW())
            ON CONFLICT (entra_oid) DO UPDATE
            SET email = EXCLUDED.email, display_name = EXCLUDED.display_name, last_login_at = NOW()
            RETURNING id, entra_oid, email, display_name, created_at, last_login_at
            """;
        cmd.Parameters.AddWithValue("oid", entraOid);
        cmd.Parameters.AddWithValue("email", email);
        cmd.Parameters.AddWithValue("name", displayName);

        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadUser(r);
    }

    public async Task<UserRecord?> GetUserByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, entra_oid, email, display_name, created_at, last_login_at FROM users WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadUser(r) : null;
    }

    public async Task<IReadOnlyList<UserRecord>> ListUsersAsync(CancellationToken ct = default)
    {
        var list = new List<UserRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, entra_oid, email, display_name, created_at, last_login_at FROM users ORDER BY display_name";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadUser(r));
        return list;
    }

    public async Task<UserSessionRecord> CreateSessionAsync(UserSessionRecord session, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            INSERT INTO user_sessions (id, user_id, token_hash, roles_json, team_ids_json, entra_groups_json, saml_name_id, saml_session_index, expires_at,
                                       last_seen_at, ip_address, user_agent, auth_method)
            VALUES (@id, @userId, @tokenHash, @roles, @teams, @groups, @nameId, @sessionIndex, @expiresAt, NOW(), @ip, @ua, @method)
            RETURNING {SessionColumns}
            """;
        cmd.Parameters.AddWithValue("id", session.Id == Guid.Empty ? Guid.NewGuid() : session.Id);
        cmd.Parameters.AddWithValue("userId", session.UserId);
        cmd.Parameters.AddWithValue("tokenHash", session.TokenHash);
        AddJsonb(cmd, "roles", SerializeStringList(session.Roles));
        AddJsonb(cmd, "teams", SerializeGuidList(session.TeamIds));
        AddJsonb(cmd, "groups", SerializeStringList(session.EntraGroups));
        cmd.Parameters.AddWithValue("nameId", (object?)session.SamlNameId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("sessionIndex", (object?)session.SamlSessionIndex ?? DBNull.Value);
        cmd.Parameters.AddWithValue("expiresAt", session.ExpiresAt);
        cmd.Parameters.AddWithValue("ip", (object?)Truncate(session.IpAddress, 64) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("ua", (object?)Truncate(session.UserAgent, 256) ?? DBNull.Value);
        cmd.Parameters.AddWithValue("method", (object?)session.AuthMethod ?? DBNull.Value);

        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadSession(r);
    }

    public async Task<(UserSessionRecord Session, UserRecord User)?> GetSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT {SessionColumnsS},
                   u.id, u.entra_oid, u.email, u.display_name, u.created_at, u.last_login_at
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = @hash AND s.expires_at > NOW()
            """;
        cmd.Parameters.AddWithValue("hash", tokenHash);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return null;
        var session = ReadSession(r, 0);
        var user = ReadUser(r, SessionColumnCount);
        return (session, user);
    }

    private const int SessionColumnCount = 14;
    private const string SessionColumns =
        "id, user_id, token_hash, roles_json::text, team_ids_json::text, entra_groups_json::text, saml_name_id, saml_session_index, " +
        "expires_at, created_at, last_seen_at, ip_address, user_agent, auth_method";
    private const string SessionColumnsS =
        "s.id, s.user_id, s.token_hash, s.roles_json::text, s.team_ids_json::text, s.entra_groups_json::text, s.saml_name_id, s.saml_session_index, " +
        "s.expires_at, s.created_at, s.last_seen_at, s.ip_address, s.user_agent, s.auth_method";

    private static string? Truncate(string? v, int max) => v is null ? null : v.Length <= max ? v : v[..max];

    public async Task TouchSessionAsync(Guid sessionId, DateTimeOffset at, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE user_sessions SET last_seen_at = GREATEST(last_seen_at, @at) WHERE id = @id";
        cmd.Parameters.AddWithValue("id", sessionId);
        cmd.Parameters.AddWithValue("at", at);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<(UserSessionRecord Session, UserRecord User)>> ListActiveSessionsAsync(CancellationToken ct = default)
    {
        var list = new List<(UserSessionRecord, UserRecord)>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT {SessionColumnsS},
                   u.id, u.entra_oid, u.email, u.display_name, u.created_at, u.last_login_at
            FROM user_sessions s JOIN users u ON u.id = s.user_id
            WHERE s.expires_at > NOW()
            ORDER BY s.last_seen_at DESC
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add((ReadSession(r, 0), ReadUser(r, SessionColumnCount)));
        return list;
    }

    public async Task<UserSessionRecord?> GetSessionByIdAsync(Guid sessionId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {SessionColumns} FROM user_sessions WHERE id = @id";
        cmd.Parameters.AddWithValue("id", sessionId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadSession(r) : null;
    }

    public async Task DeleteSessionByIdAsync(Guid sessionId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM user_sessions WHERE id = @id";
        cmd.Parameters.AddWithValue("id", sessionId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<int> DeleteSessionsForUserAsync(Guid userId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM user_sessions WHERE user_id = @uid";
        cmd.Parameters.AddWithValue("uid", userId);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<int> TrimUserSessionsAsync(Guid userId, int keep, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            DELETE FROM user_sessions WHERE user_id = @uid AND id NOT IN
                (SELECT id FROM user_sessions WHERE user_id = @uid ORDER BY created_at DESC, id LIMIT @keep)
            """;
        cmd.Parameters.AddWithValue("uid", userId);
        cmd.Parameters.AddWithValue("keep", Math.Max(0, keep));
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteSessionByTokenHashAsync(string tokenHash, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM user_sessions WHERE token_hash = @hash";
        cmd.Parameters.AddWithValue("hash", tokenHash);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task PurgeExpiredSessionsAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM user_sessions WHERE expires_at <= NOW()";
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<SamlSettingsRecord> GetSamlSettingsAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT entity_id, acs_url, sls_url, idp_entity_id, idp_sso_url, idp_slo_url,
                   idp_signing_cert_pem, sp_signing_key_encrypted, sp_signing_cert_pem,
                   group_claim_uri, graph_tenant_id, graph_client_id, graph_client_secret_encrypted,
                   allow_idp_initiated, updated_at
            FROM saml_settings WHERE id = 1
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
        {
            return new SamlSettingsRecord(
                "https://sbom-tracker.local/saml/metadata",
                "https://sbom-tracker.local/api/auth/saml/acs",
                "https://sbom-tracker.local/api/auth/saml/sls",
                "", "", "", "", "", "",
                "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                "", "", "", true, DateTimeOffset.UtcNow);
        }
        return new SamlSettingsRecord(
            r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
            r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7),
            r.GetString(8), r.GetString(9), r.GetString(10), r.GetString(11),
            r.GetString(12), r.GetBoolean(13), r.GetFieldValue<DateTimeOffset>(14));
    }

    public async Task<SamlSettingsRecord> SaveSamlSettingsAsync(SamlSettingsRecord s, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO saml_settings (id, entity_id, acs_url, sls_url, idp_entity_id, idp_sso_url, idp_slo_url,
                idp_signing_cert_pem, sp_signing_key_encrypted, sp_signing_cert_pem, group_claim_uri,
                graph_tenant_id, graph_client_id, graph_client_secret_encrypted, allow_idp_initiated, updated_at)
            VALUES (1, @entityId, @acsUrl, @slsUrl, @idpEntityId, @idpSsoUrl, @idpSloUrl,
                @idpCert, @spKey, @spCert, @groupClaim, @gTenant, @gClient, @gSecret, @allowIdp, NOW())
            ON CONFLICT (id) DO UPDATE SET
                entity_id = EXCLUDED.entity_id,
                acs_url = EXCLUDED.acs_url,
                sls_url = EXCLUDED.sls_url,
                idp_entity_id = EXCLUDED.idp_entity_id,
                idp_sso_url = EXCLUDED.idp_sso_url,
                idp_slo_url = EXCLUDED.idp_slo_url,
                idp_signing_cert_pem = EXCLUDED.idp_signing_cert_pem,
                sp_signing_key_encrypted = EXCLUDED.sp_signing_key_encrypted,
                sp_signing_cert_pem = EXCLUDED.sp_signing_cert_pem,
                group_claim_uri = EXCLUDED.group_claim_uri,
                graph_tenant_id = EXCLUDED.graph_tenant_id,
                graph_client_id = EXCLUDED.graph_client_id,
                graph_client_secret_encrypted = EXCLUDED.graph_client_secret_encrypted,
                allow_idp_initiated = EXCLUDED.allow_idp_initiated,
                updated_at = NOW()
            """;
        cmd.Parameters.AddWithValue("entityId", s.EntityId);
        cmd.Parameters.AddWithValue("acsUrl", s.AcsUrl);
        cmd.Parameters.AddWithValue("slsUrl", s.SlsUrl);
        cmd.Parameters.AddWithValue("idpEntityId", s.IdpEntityId);
        cmd.Parameters.AddWithValue("idpSsoUrl", s.IdpSsoUrl);
        cmd.Parameters.AddWithValue("idpSloUrl", s.IdpSloUrl);
        cmd.Parameters.AddWithValue("idpCert", s.IdpSigningCertPem);
        cmd.Parameters.AddWithValue("spKey", s.SpSigningKeyEncrypted);
        cmd.Parameters.AddWithValue("spCert", s.SpSigningCertPem);
        cmd.Parameters.AddWithValue("groupClaim", s.GroupClaimUri);
        cmd.Parameters.AddWithValue("gTenant", s.GraphTenantId);
        cmd.Parameters.AddWithValue("gClient", s.GraphClientId);
        cmd.Parameters.AddWithValue("gSecret", s.GraphClientSecretEncrypted);
        cmd.Parameters.AddWithValue("allowIdp", s.AllowIdpInitiated);
        await cmd.ExecuteNonQueryAsync(ct);
        return await GetSamlSettingsAsync(ct);
    }

    public async Task StoreSamlAuthnRequestAsync(string requestId, string? relayState, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            DELETE FROM saml_authn_requests WHERE expires_at <= NOW();
            INSERT INTO saml_authn_requests (request_id, relay_state, expires_at)
            VALUES (@id, @relay, @exp)
            ON CONFLICT (request_id) DO UPDATE SET relay_state = EXCLUDED.relay_state, expires_at = EXCLUDED.expires_at
            """;
        cmd.Parameters.AddWithValue("id", requestId);
        cmd.Parameters.AddWithValue("relay", (object?)relayState ?? DBNull.Value);
        cmd.Parameters.AddWithValue("exp", expiresAt);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<(bool Found, string? RelayState)> ConsumeSamlAuthnRequestAsync(string requestId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM saml_authn_requests WHERE request_id = @id AND expires_at > NOW() RETURNING relay_state";
        cmd.Parameters.AddWithValue("id", requestId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return (false, null);
        return (true, r.IsDBNull(0) ? null : r.GetString(0));
    }

    public async Task<bool> TryConsumeSamlAssertionIdAsync(string assertionId, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using (var purge = conn.CreateCommand())
        {
            purge.CommandText = "DELETE FROM saml_consumed_assertions WHERE expires_at <= NOW()";
            await purge.ExecuteNonQueryAsync(ct);
        }
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO saml_consumed_assertions (assertion_id, expires_at) VALUES (@id, @exp)
            ON CONFLICT (assertion_id) DO NOTHING
            RETURNING assertion_id
            """;
        cmd.Parameters.AddWithValue("id", assertionId);
        cmd.Parameters.AddWithValue("exp", expiresAt);
        // A row comes back only when this call inserted the ID; a replay hits the conflict and returns nothing.
        return await cmd.ExecuteScalarAsync(ct) is not null;
    }

    public async Task<IReadOnlyList<EntraGroupRoleMappingRecord>> ListGroupMappingsAsync(CancellationToken ct = default)
    {
        var list = new List<EntraGroupRoleMappingRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, entra_group_id, group_display_name, role, team_id, created_at FROM entra_group_role_mappings ORDER BY role, group_display_name";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new EntraGroupRoleMappingRecord(
                r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3),
                r.IsDBNull(4) ? null : r.GetGuid(4), r.GetFieldValue<DateTimeOffset>(5)));
        }
        return list;
    }

    public async Task<EntraGroupRoleMappingRecord> CreateGroupMappingAsync(string entraGroupId, string displayName, string role, Guid? teamId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO entra_group_role_mappings (entra_group_id, group_display_name, role, team_id)
            VALUES (@gid, @name, @role, @teamId)
            RETURNING id, entra_group_id, group_display_name, role, team_id, created_at
            """;
        cmd.Parameters.AddWithValue("gid", entraGroupId);
        cmd.Parameters.AddWithValue("name", displayName);
        cmd.Parameters.AddWithValue("role", role);
        cmd.Parameters.AddWithValue("teamId", (object?)teamId ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return new EntraGroupRoleMappingRecord(
            r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3),
            r.IsDBNull(4) ? null : r.GetGuid(4), r.GetFieldValue<DateTimeOffset>(5));
    }

    public async Task DeleteGroupMappingAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM entra_group_role_mappings WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<TeamRecord>> ListTeamsAsync(CancellationToken ct = default)
    {
        var list = new List<TeamRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, slug, description, entra_group_id, default_sla_kev_days,
                   default_sla_critical_days, default_sla_high_days, default_sla_medium_days,
                   default_sla_low_days, created_at, updated_at, notification_emails
            FROM teams ORDER BY name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadTeam(r));
        return list;
    }

    public async Task<TeamRecord?> GetTeamByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, slug, description, entra_group_id, default_sla_kev_days,
                   default_sla_critical_days, default_sla_high_days, default_sla_medium_days,
                   default_sla_low_days, created_at, updated_at, notification_emails
            FROM teams WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadTeam(r) : null;
    }

    public async Task<TeamRecord> UpsertTeamAsync(TeamRecord team, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = team.Id == Guid.Empty ? Guid.NewGuid() : team.Id;
        cmd.CommandText = """
            INSERT INTO teams (id, name, slug, description, entra_group_id, default_sla_kev_days,
                default_sla_critical_days, default_sla_high_days, default_sla_medium_days, default_sla_low_days, notification_emails, updated_at)
            VALUES (@id, @name, @slug, @desc, @egid, @kev, @crit, @high, @med, @low, @emails, NOW())
            ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                slug = EXCLUDED.slug,
                description = EXCLUDED.description,
                entra_group_id = EXCLUDED.entra_group_id,
                default_sla_kev_days = EXCLUDED.default_sla_kev_days,
                default_sla_critical_days = EXCLUDED.default_sla_critical_days,
                default_sla_high_days = EXCLUDED.default_sla_high_days,
                default_sla_medium_days = EXCLUDED.default_sla_medium_days,
                default_sla_low_days = EXCLUDED.default_sla_low_days,
                notification_emails = EXCLUDED.notification_emails,
                updated_at = NOW()
            RETURNING id, name, slug, description, entra_group_id, default_sla_kev_days,
                      default_sla_critical_days, default_sla_high_days, default_sla_medium_days,
                      default_sla_low_days, created_at, updated_at, notification_emails
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("name", team.Name);
        cmd.Parameters.AddWithValue("slug", team.Slug);
        cmd.Parameters.AddWithValue("desc", team.Description);
        cmd.Parameters.AddWithValue("egid", (object?)team.EntraGroupId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("kev", team.DefaultSlaKevDays);
        cmd.Parameters.AddWithValue("crit", team.DefaultSlaCriticalDays);
        cmd.Parameters.AddWithValue("high", team.DefaultSlaHighDays);
        cmd.Parameters.AddWithValue("med", team.DefaultSlaMediumDays);
        cmd.Parameters.AddWithValue("low", team.DefaultSlaLowDays);
        cmd.Parameters.AddWithValue("emails", team.NotificationEmails ?? "");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadTeam(r);
    }

    public async Task DeleteTeamAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM teams WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static UserRecord ReadUser(NpgsqlDataReader r, int offset = 0) => new(
        r.GetGuid(offset + 0),
        r.GetString(offset + 1),
        r.GetString(offset + 2),
        r.GetString(offset + 3),
        r.GetFieldValue<DateTimeOffset>(offset + 4),
        r.GetFieldValue<DateTimeOffset>(offset + 5));

    private static UserSessionRecord ReadSession(NpgsqlDataReader r, int offset = 0) => new(
        r.GetGuid(offset + 0),
        r.GetGuid(offset + 1),
        r.GetString(offset + 2),
        DeserializeStringList(r.GetString(offset + 3)),
        DeserializeGuidList(r.GetString(offset + 4)),
        DeserializeStringList(r.GetString(offset + 5)),
        r.IsDBNull(offset + 6) ? null : r.GetString(offset + 6),
        r.IsDBNull(offset + 7) ? null : r.GetString(offset + 7),
        r.GetFieldValue<DateTimeOffset>(offset + 8),
        r.GetFieldValue<DateTimeOffset>(offset + 9),
        r.GetFieldValue<DateTimeOffset>(offset + 10),
        r.IsDBNull(offset + 11) ? null : r.GetString(offset + 11),
        r.IsDBNull(offset + 12) ? null : r.GetString(offset + 12),
        r.IsDBNull(offset + 13) ? null : r.GetString(offset + 13));

    private static TeamRecord ReadTeam(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3),
        r.IsDBNull(4) ? null : r.GetString(4),
        r.GetInt32(5), r.GetInt32(6), r.GetInt32(7), r.GetInt32(8), r.GetInt32(9),
        r.GetFieldValue<DateTimeOffset>(10), r.GetFieldValue<DateTimeOffset>(11),
        r.IsDBNull(12) ? "" : r.GetString(12));
}
