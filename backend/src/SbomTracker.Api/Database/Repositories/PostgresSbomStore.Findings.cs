using Npgsql;
using NpgsqlTypes;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore
{
    public async Task<IReadOnlyList<ThreatIntelFeedRecord>> ListThreatIntelFeedsAsync(CancellationToken ct = default)
    {
        var list = new List<ThreatIntelFeedRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, provider_key, display_name, feed_type, endpoint_url, api_key_encrypted,
                   sync_interval_minutes, is_enabled, last_synced_at, last_record_count, last_error,
                   config_json::text, updated_at
            FROM threat_intel_feeds ORDER BY display_name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadFeed(r));
        return list;
    }

    public async Task<ThreatIntelFeedRecord?> GetThreatIntelFeedByKeyAsync(string providerKey, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, provider_key, display_name, feed_type, endpoint_url, api_key_encrypted,
                   sync_interval_minutes, is_enabled, last_synced_at, last_record_count, last_error,
                   config_json::text, updated_at
            FROM threat_intel_feeds WHERE provider_key = @key
            """;
        cmd.Parameters.AddWithValue("key", providerKey);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadFeed(r) : null;
    }

    public async Task<ThreatIntelFeedRecord> UpsertThreatIntelFeedAsync(ThreatIntelFeedRecord feed, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = feed.Id == Guid.Empty ? Guid.NewGuid() : feed.Id;
        cmd.CommandText = """
            INSERT INTO threat_intel_feeds (id, provider_key, display_name, feed_type, endpoint_url, api_key_encrypted,
                sync_interval_minutes, is_enabled, config_json, updated_at)
            VALUES (@id, @key, @name, @type, @url, @apiKey, @interval, @enabled, @cfg, NOW())
            ON CONFLICT (provider_key) DO UPDATE SET
                display_name = EXCLUDED.display_name,
                feed_type = EXCLUDED.feed_type,
                endpoint_url = EXCLUDED.endpoint_url,
                api_key_encrypted = EXCLUDED.api_key_encrypted,
                sync_interval_minutes = EXCLUDED.sync_interval_minutes,
                is_enabled = EXCLUDED.is_enabled,
                config_json = EXCLUDED.config_json,
                updated_at = NOW()
            RETURNING id, provider_key, display_name, feed_type, endpoint_url, api_key_encrypted,
                      sync_interval_minutes, is_enabled, last_synced_at, last_record_count, last_error,
                      config_json::text, updated_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("key", feed.ProviderKey);
        cmd.Parameters.AddWithValue("name", feed.DisplayName);
        cmd.Parameters.AddWithValue("type", feed.FeedType);
        cmd.Parameters.AddWithValue("url", feed.EndpointUrl);
        cmd.Parameters.AddWithValue("apiKey", feed.ApiKeyEncrypted);
        cmd.Parameters.AddWithValue("interval", feed.SyncIntervalMinutes);
        cmd.Parameters.AddWithValue("enabled", feed.IsEnabled);
        AddJsonb(cmd, "cfg", feed.ConfigJson);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadFeed(r);
    }

    public async Task UpdateFeedSyncStatusAsync(Guid feedId, DateTimeOffset syncedAt, int recordCount, string? error, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE threat_intel_feeds
            SET last_synced_at = @at, last_record_count = @count, last_error = @err, updated_at = NOW()
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", feedId);
        cmd.Parameters.AddWithValue("at", syncedAt);
        cmd.Parameters.AddWithValue("count", recordCount);
        cmd.Parameters.AddWithValue("err", (object?)error ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpsertThreatIntelEntriesAsync(IReadOnlyList<ThreatIntelEntryRecord> entries, CancellationToken ct = default)
    {
        if (entries.Count == 0) return;
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        foreach (var e in entries)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO threat_intel_entries (cve_id, source, title, description, severity, cvss_v3_score, cvss_v4_score,
                    epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date, kev_ransomware_use,
                    pwn_watch_active, pwn_watch_url, pwn_watch_summary, cve_now_trending, cve_now_url,
                    affected_purls_json, fixed_versions_json, references_json, raw_json, updated_at, published_at)
                VALUES (@cve, @source, @title, @desc, @sev, @cvss3, @cvss4,
                    @epss, @epssPct, @isKev, @kevAdded, @kevDue, @kevRansom,
                    @pwnActive, @pwnUrl, @pwnSummary, @cveNow, @cveNowUrl,
                    @purls, @fixed, @refs, @raw, NOW(), @publishedAt)
                ON CONFLICT (cve_id, source) DO UPDATE SET
                    title = EXCLUDED.title,
                    description = EXCLUDED.description,
                    severity = EXCLUDED.severity,
                    cvss_v3_score = COALESCE(EXCLUDED.cvss_v3_score, threat_intel_entries.cvss_v3_score),
                    cvss_v4_score = COALESCE(EXCLUDED.cvss_v4_score, threat_intel_entries.cvss_v4_score),
                    epss_score = COALESCE(EXCLUDED.epss_score, threat_intel_entries.epss_score),
                    epss_percentile = COALESCE(EXCLUDED.epss_percentile, threat_intel_entries.epss_percentile),
                    is_kev = EXCLUDED.is_kev OR threat_intel_entries.is_kev,
                    kev_date_added = COALESCE(EXCLUDED.kev_date_added, threat_intel_entries.kev_date_added),
                    kev_due_date = COALESCE(EXCLUDED.kev_due_date, threat_intel_entries.kev_due_date),
                    kev_ransomware_use = EXCLUDED.kev_ransomware_use OR threat_intel_entries.kev_ransomware_use,
                    pwn_watch_active = EXCLUDED.pwn_watch_active OR threat_intel_entries.pwn_watch_active,
                    pwn_watch_url = COALESCE(EXCLUDED.pwn_watch_url, threat_intel_entries.pwn_watch_url),
                    pwn_watch_summary = COALESCE(EXCLUDED.pwn_watch_summary, threat_intel_entries.pwn_watch_summary),
                    cve_now_trending = EXCLUDED.cve_now_trending OR threat_intel_entries.cve_now_trending,
                    cve_now_url = COALESCE(EXCLUDED.cve_now_url, threat_intel_entries.cve_now_url),
                    affected_purls_json = EXCLUDED.affected_purls_json,
                    fixed_versions_json = EXCLUDED.fixed_versions_json,
                    references_json = EXCLUDED.references_json,
                    raw_json = EXCLUDED.raw_json,
                    published_at = LEAST(threat_intel_entries.published_at, EXCLUDED.published_at),
                    updated_at = NOW()
                """;
            cmd.Parameters.AddWithValue("cve", e.CveId);
            cmd.Parameters.AddWithValue("source", e.Source);
            cmd.Parameters.AddWithValue("title", e.Title);
            cmd.Parameters.AddWithValue("desc", e.Description);
            cmd.Parameters.AddWithValue("sev", e.Severity);
            cmd.Parameters.AddWithValue("cvss3", (object?)e.CvssV3Score ?? DBNull.Value);
            cmd.Parameters.AddWithValue("cvss4", (object?)e.CvssV4Score ?? DBNull.Value);
            cmd.Parameters.AddWithValue("epss", (object?)e.EpssScore ?? DBNull.Value);
            cmd.Parameters.AddWithValue("epssPct", (object?)e.EpssPercentile ?? DBNull.Value);
            cmd.Parameters.AddWithValue("isKev", e.IsKev);
            cmd.Parameters.AddWithValue("kevAdded", (object?)e.KevDateAdded ?? DBNull.Value);
            cmd.Parameters.AddWithValue("kevDue", (object?)e.KevDueDate ?? DBNull.Value);
            cmd.Parameters.AddWithValue("kevRansom", e.KevRansomwareUse);
            cmd.Parameters.AddWithValue("pwnActive", e.PwnWatchActive);
            cmd.Parameters.AddWithValue("pwnUrl", (object?)e.PwnWatchUrl ?? DBNull.Value);
            cmd.Parameters.AddWithValue("pwnSummary", (object?)e.PwnWatchSummary ?? DBNull.Value);
            cmd.Parameters.AddWithValue("cveNow", e.CveNowTrending);
            cmd.Parameters.AddWithValue("cveNowUrl", (object?)e.CveNowUrl ?? DBNull.Value);
            AddJsonb(cmd, "purls", SerializeStringList(e.AffectedPurls));
            AddJsonb(cmd, "fixed", SerializeStringList(e.FixedVersions));
            AddJsonb(cmd, "refs", SerializeStringList(e.References));
            AddJsonb(cmd, "raw", e.RawJson);
            cmd.Parameters.Add(new NpgsqlParameter("publishedAt", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = (object?)e.PublishedAt ?? DBNull.Value });
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await tx.CommitAsync(ct);
    }

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> GetThreatIntelByCvesAsync(IReadOnlyList<string> cveIds, CancellationToken ct = default)
    {
        if (cveIds.Count == 0) return [];
        var list = new List<ThreatIntelEntryRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, cve_id, source, title, description, severity, cvss_v3_score, cvss_v4_score,
                   epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date, kev_ransomware_use,
                   pwn_watch_active, pwn_watch_url, pwn_watch_summary, cve_now_trending, cve_now_url,
                   affected_purls_json::text, fixed_versions_json::text, references_json::text, raw_json::text, updated_at, published_at
            FROM threat_intel_entries WHERE cve_id = ANY(@cves)
            """;
        var p = cmd.Parameters.Add("cves", NpgsqlDbType.Array | NpgsqlDbType.Text);
        p.Value = cveIds.ToArray();
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadThreatIntelEntry(r));
        return list;
    }

    public async Task<IReadOnlyList<ThreatIntelEntryRecord>> ListAllThreatIntelEntriesAsync(CancellationToken ct = default)
    {
        var list = new List<ThreatIntelEntryRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, cve_id, source, title, description, severity, cvss_v3_score, cvss_v4_score,
                   epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date, kev_ransomware_use,
                   pwn_watch_active, pwn_watch_url, pwn_watch_summary, cve_now_trending, cve_now_url,
                   affected_purls_json::text, fixed_versions_json::text, references_json::text, raw_json::text, updated_at, published_at
            FROM threat_intel_entries
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadThreatIntelEntry(r));
        return list;
    }

    public async Task<IReadOnlyList<VulnerabilityFindingRecord>> ListFindingsAsync(CancellationToken ct = default)
    {
        var list = new List<VulnerabilityFindingRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, repository_id, snapshot_id, component_id, cve_id, advisory_id, title, description,
                   package_purl, package_name, package_version, ecosystem, fixed_version, is_direct,
                   severity, cvss_score, epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
                   kev_ransomware_use, pwn_watch_active, pwn_watch_url, cve_now_active, cve_now_url,
                   priority_score, status, assigned_team_id, assigned_user_id, sla_due_at,
                   risk_acceptance_reason, risk_approved_by, risk_expires_at, first_seen_at, last_seen_at, updated_at, resolved_at,
                   disclosed_at, acknowledged_at, acknowledged_by,
                   resolution_claimed_at, resolution_claimed_by, verification_state, verification_method,
                   verified_at, verified_by, verification_note, resolution_claim_commit
            FROM vulnerability_findings ORDER BY priority_score DESC, updated_at DESC
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadFinding(r));
        return list;
    }

    public async Task<VulnerabilityFindingRecord?> GetFindingByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, repository_id, snapshot_id, component_id, cve_id, advisory_id, title, description,
                   package_purl, package_name, package_version, ecosystem, fixed_version, is_direct,
                   severity, cvss_score, epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
                   kev_ransomware_use, pwn_watch_active, pwn_watch_url, cve_now_active, cve_now_url,
                   priority_score, status, assigned_team_id, assigned_user_id, sla_due_at,
                   risk_acceptance_reason, risk_approved_by, risk_expires_at, first_seen_at, last_seen_at, updated_at, resolved_at,
                   disclosed_at, acknowledged_at, acknowledged_by,
                   resolution_claimed_at, resolution_claimed_by, verification_state, verification_method,
                   verified_at, verified_by, verification_note, resolution_claim_commit
            FROM vulnerability_findings WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadFinding(r) : null;
    }

    public async Task<VulnerabilityFindingRecord> UpsertFindingAsync(VulnerabilityFindingRecord f, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = f.Id == Guid.Empty ? Guid.NewGuid() : f.Id;
        cmd.CommandText = """
            INSERT INTO vulnerability_findings (id, repository_id, snapshot_id, component_id, cve_id, advisory_id,
                title, description, package_purl, package_name, package_version, ecosystem, fixed_version, is_direct,
                severity, cvss_score, epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
                kev_ransomware_use, pwn_watch_active, pwn_watch_url, cve_now_active, cve_now_url,
                priority_score, status, assigned_team_id, assigned_user_id, sla_due_at,
                risk_acceptance_reason, risk_approved_by, risk_expires_at, first_seen_at, last_seen_at, updated_at, resolved_at,
                disclosed_at, acknowledged_at, acknowledged_by)
            VALUES (@id, @repoId, @snapId, @compId, @cve, @adv, @title, @desc, @purl, @pkgName, @pkgVer, @eco, @fixed, @direct,
                @sev, @cvss, @epss, @epssPct, @isKev, @kevAdded, @kevDue, @kevRansom, @pwn, @pwnUrl, @cveNow, @cveNowUrl,
                @prio, @status, @teamId, @userId, @sla, @riskReason, @riskBy, @riskExp, NOW(), NOW(), NOW(), @resolvedAt,
                @disclosedAt, @ackAt, @ackBy)
            ON CONFLICT (repository_id, cve_id, package_purl) DO UPDATE SET
                snapshot_id = EXCLUDED.snapshot_id,
                component_id = COALESCE(EXCLUDED.component_id, vulnerability_findings.component_id),
                title = CASE WHEN EXCLUDED.title <> '' THEN EXCLUDED.title ELSE vulnerability_findings.title END,
                description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE vulnerability_findings.description END,
                fixed_version = CASE WHEN EXCLUDED.fixed_version <> '' THEN EXCLUDED.fixed_version ELSE vulnerability_findings.fixed_version END,
                is_direct = EXCLUDED.is_direct,
                severity = EXCLUDED.severity,
                cvss_score = GREATEST(EXCLUDED.cvss_score, vulnerability_findings.cvss_score),
                epss_score = GREATEST(EXCLUDED.epss_score, vulnerability_findings.epss_score),
                epss_percentile = GREATEST(EXCLUDED.epss_percentile, vulnerability_findings.epss_percentile),
                is_kev = EXCLUDED.is_kev OR vulnerability_findings.is_kev,
                kev_date_added = COALESCE(EXCLUDED.kev_date_added, vulnerability_findings.kev_date_added),
                kev_due_date = COALESCE(EXCLUDED.kev_due_date, vulnerability_findings.kev_due_date),
                kev_ransomware_use = EXCLUDED.kev_ransomware_use OR vulnerability_findings.kev_ransomware_use,
                pwn_watch_active = EXCLUDED.pwn_watch_active OR vulnerability_findings.pwn_watch_active,
                pwn_watch_url = COALESCE(EXCLUDED.pwn_watch_url, vulnerability_findings.pwn_watch_url),
                cve_now_active = EXCLUDED.cve_now_active OR vulnerability_findings.cve_now_active,
                cve_now_url = COALESCE(EXCLUDED.cve_now_url, vulnerability_findings.cve_now_url),
                priority_score = EXCLUDED.priority_score,
                disclosed_at = LEAST(vulnerability_findings.disclosed_at, EXCLUDED.disclosed_at),
                last_seen_at = NOW(),
                updated_at = NOW()
            RETURNING id, repository_id, snapshot_id, component_id, cve_id, advisory_id, title, description,
                      package_purl, package_name, package_version, ecosystem, fixed_version, is_direct,
                      severity, cvss_score, epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
                      kev_ransomware_use, pwn_watch_active, pwn_watch_url, cve_now_active, cve_now_url,
                      priority_score, status, assigned_team_id, assigned_user_id, sla_due_at,
                      risk_acceptance_reason, risk_approved_by, risk_expires_at, first_seen_at, last_seen_at, updated_at, resolved_at,
                      disclosed_at, acknowledged_at, acknowledged_by,
                      resolution_claimed_at, resolution_claimed_by, verification_state, verification_method,
                      verified_at, verified_by, verification_note, resolution_claim_commit
            """;
        BindFindingParams(cmd, f, id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadFinding(r);
    }

    public async Task UpdateFindingAsync(VulnerabilityFindingRecord f, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE vulnerability_findings
            SET severity = @sev, cvss_score = @cvss, epss_score = @epss, epss_percentile = @epssPct,
                is_kev = @isKev, kev_date_added = @kevAdded, kev_due_date = @kevDue, kev_ransomware_use = @kevRansom,
                pwn_watch_active = @pwn, pwn_watch_url = @pwnUrl, cve_now_active = @cveNow, cve_now_url = @cveNowUrl,
                priority_score = @prio, status = @status, assigned_team_id = @teamId, assigned_user_id = @userId,
                sla_due_at = @sla, risk_acceptance_reason = @riskReason, risk_approved_by = @riskBy,
                risk_expires_at = @riskExp, resolved_at = @resolvedAt,
                disclosed_at = LEAST(disclosed_at, @disclosedAt),
                acknowledged_at = COALESCE(acknowledged_at, @ackAt),
                acknowledged_by = COALESCE(acknowledged_by, @ackBy),
                resolution_claimed_at = @claimAt, resolution_claimed_by = @claimBy,
                verification_state = @verState, verification_method = @verMethod,
                verified_at = @verAt, verified_by = @verBy, verification_note = @verNote,
                resolution_claim_commit = @claimCommit,
                updated_at = NOW()
            WHERE id = @id
            """;
        BindFindingParams(cmd, f, f.Id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateFindingIntelAsync(VulnerabilityFindingRecord f, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        // Column-scoped on purpose: a long-running feed re-evaluation must never revert a concurrent triage,
        // reassignment or risk decision (audit X-5cdcc28fa1). SLA only ever moves earlier.
        cmd.CommandText = """
            UPDATE vulnerability_findings
            SET severity = @sev, cvss_score = @cvss, epss_score = @epss, epss_percentile = @epssPct,
                is_kev = @isKev, kev_date_added = @kevAdded, kev_due_date = @kevDue, kev_ransomware_use = @kevRansom,
                pwn_watch_active = @pwn, pwn_watch_url = @pwnUrl, cve_now_active = @cveNow, cve_now_url = @cveNowUrl,
                priority_score = @prio,
                disclosed_at = LEAST(disclosed_at, @disclosedAt),
                sla_due_at = CASE WHEN @sla IS NULL THEN sla_due_at
                                  WHEN sla_due_at IS NULL OR @sla < sla_due_at THEN @sla ELSE sla_due_at END,
                updated_at = NOW()
            WHERE id = @id
            """;
        BindFindingParams(cmd, f, f.Id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task ReassignRepositoryFindingsTeamAsync(Guid repoId, Guid? fromTeamId, Guid? toTeamId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE vulnerability_findings SET assigned_team_id = @to, updated_at = NOW()
            WHERE repository_id = @repo AND assigned_team_id IS NOT DISTINCT FROM @from
            """;
        cmd.Parameters.AddWithValue("repo", repoId);
        cmd.Parameters.Add(new NpgsqlParameter("from", NpgsqlTypes.NpgsqlDbType.Uuid) { Value = (object?)fromTeamId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("to", NpgsqlTypes.NpgsqlDbType.Uuid) { Value = (object?)toTeamId ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<SbomReportRecord>> ListReportsAsync(CancellationToken ct = default)
    {
        var list = new List<SbomReportRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, title, repository_id, snapshot_id, assigned_team_id, assigned_owner_id, assigned_by,
                   status, sla_due_at, notes, finding_filter_json::text, created_at, updated_at
            FROM sbom_reports ORDER BY created_at DESC
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadReport(r));
        return list;
    }

    public async Task<SbomReportRecord?> GetReportByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, title, repository_id, snapshot_id, assigned_team_id, assigned_owner_id, assigned_by,
                   status, sla_due_at, notes, finding_filter_json::text, created_at, updated_at
            FROM sbom_reports WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadReport(r) : null;
    }

    public async Task<SbomReportRecord> CreateReportAsync(SbomReportRecord report, IReadOnlyList<Guid> findingIds, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var id = report.Id == Guid.Empty ? Guid.NewGuid() : report.Id;

        await using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO sbom_reports (id, title, repository_id, snapshot_id, assigned_team_id, assigned_owner_id,
                    assigned_by, status, sla_due_at, notes, finding_filter_json)
                VALUES (@id, @title, @repoId, @snapId, @teamId, @ownerId, @by, @status, @sla, @notes, @filter)
                """;
            cmd.Parameters.AddWithValue("id", id);
            cmd.Parameters.AddWithValue("title", report.Title);
            cmd.Parameters.AddWithValue("repoId", report.RepositoryId);
            cmd.Parameters.AddWithValue("snapId", report.SnapshotId);
            cmd.Parameters.AddWithValue("teamId", report.AssignedTeamId);
            cmd.Parameters.AddWithValue("ownerId", (object?)report.AssignedOwnerId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("by", report.AssignedBy);
            cmd.Parameters.AddWithValue("status", report.Status);
            cmd.Parameters.AddWithValue("sla", report.SlaDueAt);
            cmd.Parameters.AddWithValue("notes", report.Notes);
            AddJsonb(cmd, "filter", report.FindingFilterJson);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var fid in findingIds.Distinct())
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO sbom_report_findings (report_id, finding_id) VALUES (@rid, @fid) ON CONFLICT DO NOTHING";
            cmd.Parameters.AddWithValue("rid", id);
            cmd.Parameters.AddWithValue("fid", fid);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return (await GetReportByIdAsync(id, ct))!;
    }

    public async Task UpdateReportAsync(SbomReportRecord report, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE sbom_reports
            SET status = @status, assigned_team_id = @teamId, assigned_owner_id = @ownerId,
                sla_due_at = @sla, notes = @notes, updated_at = NOW()
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", report.Id);
        cmd.Parameters.AddWithValue("status", report.Status);
        cmd.Parameters.AddWithValue("teamId", report.AssignedTeamId);
        cmd.Parameters.AddWithValue("ownerId", (object?)report.AssignedOwnerId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("sla", report.SlaDueAt);
        cmd.Parameters.AddWithValue("notes", report.Notes);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<Guid>> ListReportFindingIdsAsync(Guid reportId, CancellationToken ct = default)
    {
        var list = new List<Guid>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT finding_id FROM sbom_report_findings WHERE report_id = @rid";
        cmd.Parameters.AddWithValue("rid", reportId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(r.GetGuid(0));
        return list;
    }

    public async Task<FindingCommentRecord> AddCommentAsync(FindingCommentRecord comment, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = comment.Id == Guid.Empty ? Guid.NewGuid() : comment.Id;
        cmd.CommandText = """
            INSERT INTO finding_comments (id, finding_id, report_id, author_id, author_name, body)
            VALUES (@id, @fid, @rid, @aid, @aname, @body)
            RETURNING id, finding_id, report_id, author_id, author_name, body, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("fid", (object?)comment.FindingId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("rid", (object?)comment.ReportId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("aid", (object?)comment.AuthorId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("aname", comment.AuthorName);
        cmd.Parameters.AddWithValue("body", comment.Body);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return new FindingCommentRecord(
            r.GetGuid(0), r.IsDBNull(1) ? null : r.GetGuid(1), r.IsDBNull(2) ? null : r.GetGuid(2),
            r.IsDBNull(3) ? null : r.GetGuid(3), r.GetString(4), r.GetString(5), r.GetFieldValue<DateTimeOffset>(6));
    }

    public async Task<IReadOnlyList<FindingCommentRecord>> ListCommentsAsync(Guid? findingId, Guid? reportId, CancellationToken ct = default)
    {
        var list = new List<FindingCommentRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        if (findingId.HasValue)
        {
            cmd.CommandText = "SELECT id, finding_id, report_id, author_id, author_name, body, created_at FROM finding_comments WHERE finding_id = @id ORDER BY created_at";
            cmd.Parameters.AddWithValue("id", findingId.Value);
        }
        else if (reportId.HasValue)
        {
            cmd.CommandText = "SELECT id, finding_id, report_id, author_id, author_name, body, created_at FROM finding_comments WHERE report_id = @id ORDER BY created_at";
            cmd.Parameters.AddWithValue("id", reportId.Value);
        }
        else
        {
            return list;
        }
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new FindingCommentRecord(
                r.GetGuid(0), r.IsDBNull(1) ? null : r.GetGuid(1), r.IsDBNull(2) ? null : r.GetGuid(2),
                r.IsDBNull(3) ? null : r.GetGuid(3), r.GetString(4), r.GetString(5), r.GetFieldValue<DateTimeOffset>(6)));
        }
        return list;
    }

    public async Task AddAuditLogAsync(Guid? actorId, string actorEmail, string action, string entityType, string entityId, string detailsJson, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_logs (actor_id, actor_email, action, entity_type, entity_id, details_json)
            VALUES (@aid, @email, @action, @etype, @eid, @details)
            """;
        cmd.Parameters.AddWithValue("aid", (object?)actorId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("email", actorEmail);
        cmd.Parameters.AddWithValue("action", action);
        cmd.Parameters.AddWithValue("etype", entityType);
        cmd.Parameters.AddWithValue("eid", entityId);
        AddJsonb(cmd, "details", detailsJson);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private const string AuditColumns = "id, actor_id, actor_email, action, entity_type, entity_id, details_json::text, created_at, prev_hash, entry_hash";

    private static AuditLogRecord ReadAudit(NpgsqlDataReader r) => new(
        r.GetInt64(0), r.IsDBNull(1) ? null : r.GetGuid(1), r.GetString(2), r.GetString(3),
        r.GetString(4), r.GetString(5), r.GetString(6), r.GetFieldValue<DateTimeOffset>(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.IsDBNull(9) ? null : r.GetString(9));

    public Task<IReadOnlyList<AuditLogRecord>> ListAuditLogsAsync(string? entityType = null, string? entityId = null, int limit = 100, CancellationToken ct = default) =>
        SearchAuditLogsAsync(!string.IsNullOrEmpty(entityType) && !string.IsNullOrEmpty(entityId)
            ? new AuditLogQuery(EntityType: entityType, EntityId: entityId, Limit: limit)
            : new AuditLogQuery(Limit: limit), ct);

    public async Task<IReadOnlyList<AuditLogRecord>> SearchAuditLogsAsync(AuditLogQuery q, CancellationToken ct = default)
    {
        var list = new List<AuditLogRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(q.Actor)) { where.Add("actor_email ILIKE @actor ESCAPE '\\'"); cmd.Parameters.AddWithValue("actor", "%" + EscapeLike(q.Actor.Trim()) + "%"); }
        if (!string.IsNullOrWhiteSpace(q.Action)) { where.Add("action = @action"); cmd.Parameters.AddWithValue("action", q.Action.Trim()); }
        if (!string.IsNullOrWhiteSpace(q.EntityType)) { where.Add("entity_type = @etype"); cmd.Parameters.AddWithValue("etype", q.EntityType.Trim()); }
        if (!string.IsNullOrWhiteSpace(q.EntityId)) { where.Add("entity_id = @eid"); cmd.Parameters.AddWithValue("eid", q.EntityId.Trim()); }
        if (q.From.HasValue) { where.Add("created_at >= @from"); cmd.Parameters.AddWithValue("from", q.From.Value); }
        if (q.To.HasValue) { where.Add("created_at < @to"); cmd.Parameters.AddWithValue("to", q.To.Value); }
        if (q.BeforeId.HasValue) { where.Add("id < @before"); cmd.Parameters.AddWithValue("before", q.BeforeId.Value); }
        cmd.CommandText = $"SELECT {AuditColumns} FROM audit_logs {(where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : "")} ORDER BY id DESC LIMIT @limit";
        cmd.Parameters.AddWithValue("limit", Math.Clamp(q.Limit, 1, 10_000));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadAudit(r));
        return list;
    }

    private static string EscapeLike(string v) => v.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    public async Task<IReadOnlyList<AuditLogRecord>> ReadAuditChainAsync(long afterId, int limit, CancellationToken ct = default)
    {
        var list = new List<AuditLogRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {AuditColumns} FROM audit_logs WHERE id > @after ORDER BY id LIMIT @limit";
        cmd.Parameters.AddWithValue("after", afterId);
        cmd.Parameters.AddWithValue("limit", Math.Clamp(limit, 1, 10_000));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadAudit(r));
        return list;
    }

    private static void BindFindingParams(NpgsqlCommand cmd, VulnerabilityFindingRecord f, Guid id)
    {
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("repoId", f.RepositoryId);
        cmd.Parameters.AddWithValue("snapId", f.SnapshotId);
        cmd.Parameters.AddWithValue("compId", (object?)f.ComponentId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cve", f.CveId);
        cmd.Parameters.AddWithValue("adv", f.AdvisoryId);
        cmd.Parameters.AddWithValue("title", f.Title);
        cmd.Parameters.AddWithValue("desc", f.Description);
        cmd.Parameters.AddWithValue("purl", f.PackagePurl);
        cmd.Parameters.AddWithValue("pkgName", f.PackageName);
        cmd.Parameters.AddWithValue("pkgVer", f.PackageVersion);
        cmd.Parameters.AddWithValue("eco", f.Ecosystem);
        cmd.Parameters.AddWithValue("fixed", f.FixedVersion);
        cmd.Parameters.AddWithValue("direct", f.IsDirect);
        cmd.Parameters.AddWithValue("sev", f.Severity);
        cmd.Parameters.AddWithValue("cvss", f.CvssScore);
        cmd.Parameters.AddWithValue("epss", f.EpssScore);
        cmd.Parameters.AddWithValue("epssPct", f.EpssPercentile);
        cmd.Parameters.AddWithValue("isKev", f.IsKev);
        cmd.Parameters.AddWithValue("kevAdded", (object?)f.KevDateAdded ?? DBNull.Value);
        cmd.Parameters.AddWithValue("kevDue", (object?)f.KevDueDate ?? DBNull.Value);
        cmd.Parameters.AddWithValue("kevRansom", f.KevRansomwareUse);
        cmd.Parameters.AddWithValue("pwn", f.PwnWatchActive);
        cmd.Parameters.AddWithValue("pwnUrl", (object?)f.PwnWatchUrl ?? DBNull.Value);
        cmd.Parameters.AddWithValue("cveNow", f.CveNowActive);
        cmd.Parameters.AddWithValue("cveNowUrl", (object?)f.CveNowUrl ?? DBNull.Value);
        cmd.Parameters.AddWithValue("prio", f.PriorityScore);
        cmd.Parameters.AddWithValue("status", f.Status);
        cmd.Parameters.AddWithValue("teamId", (object?)f.AssignedTeamId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("userId", (object?)f.AssignedUserId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("sla", (object?)f.SlaDueAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("riskReason", (object?)f.RiskAcceptanceReason ?? DBNull.Value);
        cmd.Parameters.AddWithValue("riskBy", (object?)f.RiskApprovedBy ?? DBNull.Value);
        cmd.Parameters.AddWithValue("riskExp", (object?)f.RiskExpiresAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("resolvedAt", (object?)f.ResolvedAt ?? DBNull.Value);
        cmd.Parameters.Add(new NpgsqlParameter("disclosedAt", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = (object?)f.DisclosedAt ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("ackAt", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = (object?)f.AcknowledgedAt ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("ackBy", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.AcknowledgedBy ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("claimAt", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = (object?)f.ResolutionClaimedAt ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("claimBy", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.ResolutionClaimedBy ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("verState", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.VerificationState ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("verMethod", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.VerificationMethod ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("verAt", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = (object?)f.VerifiedAt ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("verBy", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.VerifiedBy ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("verNote", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.VerificationNote ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("claimCommit", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)f.ResolutionClaimCommit ?? DBNull.Value });
    }

    private static ThreatIntelFeedRecord ReadFeed(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.GetInt32(6), r.GetBoolean(7), r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8),
        r.GetInt32(9), r.IsDBNull(10) ? null : r.GetString(10), r.GetString(11), r.GetFieldValue<DateTimeOffset>(12));

    private static ThreatIntelEntryRecord ReadThreatIntelEntry(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
        r.IsDBNull(6) ? null : r.GetDouble(6), r.IsDBNull(7) ? null : r.GetDouble(7),
        r.IsDBNull(8) ? null : r.GetDouble(8), r.IsDBNull(9) ? null : r.GetDouble(9),
        r.GetBoolean(10),
        r.IsDBNull(11) ? null : r.GetFieldValue<DateOnly>(11),
        r.IsDBNull(12) ? null : r.GetFieldValue<DateOnly>(12),
        r.GetBoolean(13), r.GetBoolean(14),
        r.IsDBNull(15) ? null : r.GetString(15),
        r.IsDBNull(16) ? null : r.GetString(16),
        r.GetBoolean(17),
        r.IsDBNull(18) ? null : r.GetString(18),
        DeserializeStringList(r.GetString(19)),
        DeserializeStringList(r.GetString(20)),
        DeserializeStringList(r.GetString(21)),
        r.GetString(22),
        r.GetFieldValue<DateTimeOffset>(23),
        r.IsDBNull(24) ? null : r.GetFieldValue<DateTimeOffset>(24));

    private static VulnerabilityFindingRecord ReadFinding(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.IsDBNull(3) ? null : r.GetGuid(3),
        r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7), r.GetString(8),
        r.GetString(9), r.GetString(10), r.GetString(11), r.GetString(12), r.GetBoolean(13),
        r.GetString(14), r.GetDouble(15), r.GetDouble(16), r.GetDouble(17),
        r.GetBoolean(18),
        r.IsDBNull(19) ? null : r.GetFieldValue<DateOnly>(19),
        r.IsDBNull(20) ? null : r.GetFieldValue<DateOnly>(20),
        r.GetBoolean(21), r.GetBoolean(22),
        r.IsDBNull(23) ? null : r.GetString(23),
        r.GetBoolean(24),
        r.IsDBNull(25) ? null : r.GetString(25),
        r.GetInt32(26), r.GetString(27),
        r.IsDBNull(28) ? null : r.GetGuid(28),
        r.IsDBNull(29) ? null : r.GetGuid(29),
        r.IsDBNull(30) ? null : r.GetFieldValue<DateTimeOffset>(30),
        r.IsDBNull(31) ? null : r.GetString(31),
        r.IsDBNull(32) ? null : r.GetString(32),
        r.IsDBNull(33) ? null : r.GetFieldValue<DateTimeOffset>(33),
        r.GetFieldValue<DateTimeOffset>(34),
        r.GetFieldValue<DateTimeOffset>(35),
        r.GetFieldValue<DateTimeOffset>(36),
        r.IsDBNull(37) ? null : r.GetFieldValue<DateTimeOffset>(37),
        r.IsDBNull(38) ? null : r.GetFieldValue<DateTimeOffset>(38),
        r.IsDBNull(39) ? null : r.GetFieldValue<DateTimeOffset>(39),
        r.IsDBNull(40) ? null : r.GetString(40),
        r.IsDBNull(41) ? null : r.GetFieldValue<DateTimeOffset>(41),
        r.IsDBNull(42) ? null : r.GetString(42),
        r.IsDBNull(43) ? null : r.GetString(43),
        r.IsDBNull(44) ? null : r.GetString(44),
        r.IsDBNull(45) ? null : r.GetFieldValue<DateTimeOffset>(45),
        r.IsDBNull(46) ? null : r.GetString(46),
        r.IsDBNull(47) ? null : r.GetString(47),
        r.IsDBNull(48) ? null : r.GetString(48));

    private static SbomReportRecord ReadReport(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetGuid(2), r.GetGuid(3), r.GetGuid(4),
        r.IsDBNull(5) ? null : r.GetGuid(5), r.GetString(6), r.GetString(7),
        r.GetFieldValue<DateTimeOffset>(8), r.GetString(9), r.GetString(10),
        r.GetFieldValue<DateTimeOffset>(11), r.GetFieldValue<DateTimeOffset>(12));
}
