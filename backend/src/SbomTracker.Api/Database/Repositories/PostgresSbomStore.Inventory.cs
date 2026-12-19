using Npgsql;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore
{
    public async Task<IReadOnlyList<AzureDevOpsOrgRecord>> ListAzureDevOpsOrgsAsync(CancellationToken ct = default)
    {
        var list = new List<AzureDevOpsOrgRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, organization_url, auth_type, secret_encrypted, tenant_id, client_id,
                   include_projects_filter, exclude_projects_filter, include_repos_filter, exclude_repos_filter,
                   tag_filter, poll_interval_minutes, is_enabled, last_polled_at, last_error, created_at, updated_at, provider
            FROM azure_devops_orgs ORDER BY name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadOrg(r));
        return list;
    }

    public async Task<AzureDevOpsOrgRecord?> GetAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, organization_url, auth_type, secret_encrypted, tenant_id, client_id,
                   include_projects_filter, exclude_projects_filter, include_repos_filter, exclude_repos_filter,
                   tag_filter, poll_interval_minutes, is_enabled, last_polled_at, last_error, created_at, updated_at, provider
            FROM azure_devops_orgs WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadOrg(r) : null;
    }

    public async Task<AzureDevOpsOrgRecord> UpsertAzureDevOpsOrgAsync(AzureDevOpsOrgRecord org, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = org.Id == Guid.Empty ? Guid.NewGuid() : org.Id;
        cmd.CommandText = """
            INSERT INTO azure_devops_orgs (id, name, organization_url, auth_type, secret_encrypted, tenant_id, client_id,
                include_projects_filter, exclude_projects_filter, include_repos_filter, exclude_repos_filter,
                tag_filter, poll_interval_minutes, is_enabled, updated_at, provider)
            VALUES (@id, @name, @url, @authType, @secret, @tenantId, @clientId,
                @incProj, @excProj, @incRepo, @excRepo, @tag, @poll, @enabled, NOW(), @provider)
            ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                organization_url = EXCLUDED.organization_url,
                auth_type = EXCLUDED.auth_type,
                secret_encrypted = EXCLUDED.secret_encrypted,
                tenant_id = EXCLUDED.tenant_id,
                client_id = EXCLUDED.client_id,
                include_projects_filter = EXCLUDED.include_projects_filter,
                exclude_projects_filter = EXCLUDED.exclude_projects_filter,
                include_repos_filter = EXCLUDED.include_repos_filter,
                exclude_repos_filter = EXCLUDED.exclude_repos_filter,
                tag_filter = EXCLUDED.tag_filter,
                poll_interval_minutes = EXCLUDED.poll_interval_minutes,
                is_enabled = EXCLUDED.is_enabled,
                provider = EXCLUDED.provider,
                updated_at = NOW()
            RETURNING id, name, organization_url, auth_type, secret_encrypted, tenant_id, client_id,
                      include_projects_filter, exclude_projects_filter, include_repos_filter, exclude_repos_filter,
                      tag_filter, poll_interval_minutes, is_enabled, last_polled_at, last_error, created_at, updated_at, provider
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("name", org.Name);
        cmd.Parameters.AddWithValue("url", org.OrganizationUrl);
        cmd.Parameters.AddWithValue("authType", org.AuthType);
        cmd.Parameters.AddWithValue("secret", org.SecretEncrypted);
        cmd.Parameters.AddWithValue("tenantId", org.TenantId);
        cmd.Parameters.AddWithValue("clientId", org.ClientId);
        cmd.Parameters.AddWithValue("incProj", org.IncludeProjectsFilter);
        cmd.Parameters.AddWithValue("excProj", org.ExcludeProjectsFilter);
        cmd.Parameters.AddWithValue("incRepo", org.IncludeReposFilter);
        cmd.Parameters.AddWithValue("excRepo", org.ExcludeReposFilter);
        cmd.Parameters.AddWithValue("tag", org.TagFilter);
        cmd.Parameters.AddWithValue("poll", org.PollIntervalMinutes);
        cmd.Parameters.AddWithValue("enabled", org.IsEnabled);
        cmd.Parameters.AddWithValue("provider", org.Provider);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadOrg(r);
    }

    public async Task UpdateOrgPollStatusAsync(Guid orgId, DateTimeOffset polledAt, string? lastError, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE azure_devops_orgs SET last_polled_at = @polled, last_error = @err, updated_at = NOW() WHERE id = @id";
        cmd.Parameters.AddWithValue("id", orgId);
        cmd.Parameters.AddWithValue("polled", polledAt);
        cmd.Parameters.AddWithValue("err", (object?)lastError ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteAzureDevOpsOrgAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM azure_devops_orgs WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<RepositoryRecord>> ListRepositoriesAsync(CancellationToken ct = default)
    {
        var list = new List<RepositoryRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, org_id, external_repo_id, project_name, name, default_branch, remote_url,
                   tags_json::text, default_team_id, last_scanned_commit_sha, last_scanned_at,
                   last_scan_status, is_enabled, created_at, updated_at
            FROM repositories ORDER BY project_name, name
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadRepo(r));
        return list;
    }

    public async Task<RepositoryRecord?> GetRepositoryByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, org_id, external_repo_id, project_name, name, default_branch, remote_url,
                   tags_json::text, default_team_id, last_scanned_commit_sha, last_scanned_at,
                   last_scan_status, is_enabled, created_at, updated_at
            FROM repositories WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadRepo(r) : null;
    }

    public async Task<RepositoryRecord> UpsertRepositoryAsync(RepositoryRecord repo, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = repo.Id == Guid.Empty ? Guid.NewGuid() : repo.Id;
        // Audit X-fe58674d42: project grants are keyed on (org_id, project_name). When AzDO renames a project,
        // move its grants to the new name in the same transaction so an isolated project stays isolated. Any grants
        // already sitting on the new name (stale, from an old project) are dropped first so they can't
        // inherit this project's data.
        await using var tx = await conn.BeginTransactionAsync(ct);
        string? previousProject = null;
        await using (var find = conn.CreateCommand())
        {
            find.Transaction = tx;
            find.CommandText = "SELECT project_name FROM repositories WHERE org_id = @orgId AND external_repo_id = @extId FOR UPDATE";
            find.Parameters.AddWithValue("orgId", repo.OrgId);
            find.Parameters.AddWithValue("extId", repo.ExternalRepoId);
            previousProject = await find.ExecuteScalarAsync(ct) as string;
        }
        if (previousProject is not null && !string.Equals(previousProject, repo.ProjectName, StringComparison.OrdinalIgnoreCase))
        {
            // Grant keys are case-insensitive (ProjectKey lowercases), so match with lower(). Grants move only when
            // this is a project RENAME (no other repo is left under the old name). A single repo transferred to
            // another project leaves the old project's grants with its remaining repos, and the repo picks up the
            // destination project's grants. If the destination has no grants yet, the old project's isolation is
            // copied to it so the moved repo never falls back to open default-team visibility.
            await using var move = conn.CreateCommand();
            move.Transaction = tx;
            move.CommandText = """
                WITH others AS (
                    SELECT 1 FROM repositories
                    WHERE org_id = @orgId AND lower(project_name) = lower(@oldName) AND external_repo_id <> @extId
                    LIMIT 1
                )
                UPDATE project_access_grants SET project_name = @newName
                WHERE org_id = @orgId AND lower(project_name) = lower(@oldName)
                  AND NOT EXISTS (SELECT 1 FROM others)
                  AND NOT EXISTS (SELECT 1 FROM project_access_grants d WHERE d.org_id = @orgId AND lower(d.project_name) = lower(@newName));
                INSERT INTO project_access_grants (org_id, project_name, principal_type, principal_id, principal_display_name, access_level, created_by)
                SELECT org_id, @newName, principal_type, principal_id, principal_display_name, access_level, 'system:repo-transfer'
                FROM project_access_grants
                WHERE org_id = @orgId AND lower(project_name) = lower(@oldName)
                  AND NOT EXISTS (SELECT 1 FROM project_access_grants d WHERE d.org_id = @orgId AND lower(d.project_name) = lower(@newName))
                ON CONFLICT DO NOTHING;
                """;
            move.Parameters.AddWithValue("extId", repo.ExternalRepoId);
            move.Parameters.AddWithValue("orgId", repo.OrgId);
            move.Parameters.AddWithValue("oldName", previousProject);
            move.Parameters.AddWithValue("newName", repo.ProjectName);
            await move.ExecuteNonQueryAsync(ct);
        }
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO repositories (id, org_id, external_repo_id, project_name, name, default_branch,
                remote_url, tags_json, default_team_id, is_enabled, updated_at)
            VALUES (@id, @orgId, @extId, @proj, @name, @branch, @url, @tags, @teamId, @enabled, NOW())
            ON CONFLICT (org_id, external_repo_id) DO UPDATE SET
                project_name = EXCLUDED.project_name,
                name = EXCLUDED.name,
                default_branch = EXCLUDED.default_branch,
                remote_url = EXCLUDED.remote_url,
                tags_json = EXCLUDED.tags_json,
                updated_at = NOW()
            RETURNING id, org_id, external_repo_id, project_name, name, default_branch, remote_url,
                      tags_json::text, default_team_id, last_scanned_commit_sha, last_scanned_at,
                      last_scan_status, is_enabled, created_at, updated_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("orgId", repo.OrgId);
        cmd.Parameters.AddWithValue("extId", repo.ExternalRepoId);
        cmd.Parameters.AddWithValue("proj", repo.ProjectName);
        cmd.Parameters.AddWithValue("name", repo.Name);
        cmd.Parameters.AddWithValue("branch", repo.DefaultBranch);
        cmd.Parameters.AddWithValue("url", repo.RemoteUrl);
        AddJsonb(cmd, "tags", SerializeStringList(repo.Tags));
        cmd.Parameters.AddWithValue("teamId", (object?)repo.DefaultTeamId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("enabled", repo.IsEnabled);
        RepositoryRecord saved;
        await using (var r = await cmd.ExecuteReaderAsync(ct))
        {
            await r.ReadAsync(ct);
            saved = ReadRepo(r);
        }
        await tx.CommitAsync(ct);
        return saved;
    }

    public async Task UpdateRepositoryScanStateAsync(Guid repoId, string? commitSha, DateTimeOffset scannedAt, string status, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE repositories
            SET last_scanned_commit_sha = COALESCE(@sha, last_scanned_commit_sha),
                last_scanned_at = @at,
                last_scan_status = @status,
                updated_at = NOW()
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", repoId);
        cmd.Parameters.AddWithValue("sha", (object?)commitSha ?? DBNull.Value);
        cmd.Parameters.AddWithValue("at", scannedAt);
        cmd.Parameters.AddWithValue("status", status);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateRepositorySettingsAsync(Guid repoId, Guid? defaultTeamId, bool? isEnabled, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE repositories
            SET default_team_id = COALESCE(@teamId, default_team_id),
                is_enabled = COALESCE(@enabled, is_enabled),
                updated_at = NOW()
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", repoId);
        cmd.Parameters.AddWithValue("teamId", (object?)defaultTeamId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("enabled", (object?)isEnabled ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<ScanJobRecord> CreateScanJobAsync(ScanJobRecord job, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        var id = job.Id == Guid.Empty ? Guid.NewGuid() : job.Id;
        cmd.CommandText = """
            INSERT INTO scan_jobs (id, repository_id, trigger_type, triggered_by, status, commit_sha, attempt_count, max_attempts, started_at, completed_at, error_message)
            VALUES (@id, @repoId, @trigger, @by, @status, @sha, @attempts, @max, @started, @completed, @err)
            RETURNING id, repository_id, trigger_type, triggered_by, status, commit_sha, attempt_count, max_attempts, started_at, completed_at, error_message, created_at
            """;
        cmd.Parameters.AddWithValue("id", id);
        cmd.Parameters.AddWithValue("repoId", job.RepositoryId);
        cmd.Parameters.AddWithValue("trigger", job.TriggerType);
        cmd.Parameters.AddWithValue("by", job.TriggeredBy);
        cmd.Parameters.AddWithValue("status", job.Status);
        cmd.Parameters.AddWithValue("sha", (object?)job.CommitSha ?? DBNull.Value);
        cmd.Parameters.AddWithValue("attempts", job.AttemptCount);
        cmd.Parameters.AddWithValue("max", job.MaxAttempts);
        cmd.Parameters.AddWithValue("started", (object?)job.StartedAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("completed", (object?)job.CompletedAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("err", (object?)job.ErrorMessage ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return ReadScanJob(r);
    }

    public async Task<ScanJobRecord?> GetScanJobAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, repository_id, trigger_type, triggered_by, status, commit_sha, attempt_count, max_attempts, started_at, completed_at, error_message, created_at FROM scan_jobs WHERE id = @id";
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadScanJob(r) : null;
    }

    public async Task<IReadOnlyList<ScanJobRecord>> ListScanJobsAsync(Guid? repositoryId = null, int limit = 50, CancellationToken ct = default)
    {
        var list = new List<ScanJobRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = repositoryId.HasValue
            ? "SELECT id, repository_id, trigger_type, triggered_by, status, commit_sha, attempt_count, max_attempts, started_at, completed_at, error_message, created_at FROM scan_jobs WHERE repository_id = @repoId ORDER BY created_at DESC LIMIT @limit"
            : "SELECT id, repository_id, trigger_type, triggered_by, status, commit_sha, attempt_count, max_attempts, started_at, completed_at, error_message, created_at FROM scan_jobs ORDER BY created_at DESC LIMIT @limit";
        if (repositoryId.HasValue) cmd.Parameters.AddWithValue("repoId", repositoryId.Value);
        cmd.Parameters.AddWithValue("limit", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadScanJob(r));
        return list;
    }

    public async Task UpdateScanJobAsync(ScanJobRecord job, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE scan_jobs
            SET status = @status, commit_sha = @sha, attempt_count = @attempts,
                started_at = @started, completed_at = @completed, error_message = @err
            WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", job.Id);
        cmd.Parameters.AddWithValue("status", job.Status);
        cmd.Parameters.AddWithValue("sha", (object?)job.CommitSha ?? DBNull.Value);
        cmd.Parameters.AddWithValue("attempts", job.AttemptCount);
        cmd.Parameters.AddWithValue("started", (object?)job.StartedAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("completed", (object?)job.CompletedAt ?? DBNull.Value);
        cmd.Parameters.AddWithValue("err", (object?)job.ErrorMessage ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task AppendScanJobLogAsync(Guid jobId, string level, string message, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO scan_job_logs (scan_job_id, level, message) VALUES (@jobId, @level, @msg)";
        cmd.Parameters.AddWithValue("jobId", jobId);
        cmd.Parameters.AddWithValue("level", level);
        cmd.Parameters.AddWithValue("msg", message);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<ScanJobLogRecord>> ListScanJobLogsAsync(Guid jobId, CancellationToken ct = default)
    {
        var list = new List<ScanJobLogRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, scan_job_id, level, message, logged_at FROM scan_job_logs WHERE scan_job_id = @jobId ORDER BY id";
        cmd.Parameters.AddWithValue("jobId", jobId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new ScanJobLogRecord(r.GetInt64(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetFieldValue<DateTimeOffset>(4)));
        }
        return list;
    }

    public async Task<SbomSnapshotRecord> CreateSnapshotAsync(
        SbomSnapshotRecord snapshot,
        IReadOnlyList<SbomComponentRecord> components,
        IReadOnlyList<SbomDiffRecord> diffs,
        CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var snapId = snapshot.Id == Guid.Empty ? Guid.NewGuid() : snapshot.Id;

        await using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO sbom_snapshots (id, repository_id, scan_job_id, commit_sha, branch, scanner_name,
                    component_count, ecosystems_json, cyclonedx_json, spdx_json)
                VALUES (@id, @repoId, @jobId, @sha, @branch, @scanner, @count, @ecosystems, @cdx, @spdx)
                """;
            cmd.Parameters.AddWithValue("id", snapId);
            cmd.Parameters.AddWithValue("repoId", snapshot.RepositoryId);
            cmd.Parameters.AddWithValue("jobId", (object?)snapshot.ScanJobId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("sha", snapshot.CommitSha);
            cmd.Parameters.AddWithValue("branch", snapshot.Branch);
            cmd.Parameters.AddWithValue("scanner", snapshot.ScannerName);
            cmd.Parameters.AddWithValue("count", components.Count);
            AddJsonb(cmd, "ecosystems", SerializeStringList(snapshot.Ecosystems));
            cmd.Parameters.AddWithValue("cdx", snapshot.CycloneDxJson);
            cmd.Parameters.AddWithValue("spdx", snapshot.SpdxJson);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var c in components)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO sbom_components (id, snapshot_id, purl, name, version, ecosystem, is_direct, license, manifest_path, sha256)
                VALUES (@id, @snapId, @purl, @name, @ver, @eco, @direct, @lic, @manifest, @sha)
                """;
            cmd.Parameters.AddWithValue("id", c.Id == Guid.Empty ? Guid.NewGuid() : c.Id);
            cmd.Parameters.AddWithValue("snapId", snapId);
            cmd.Parameters.AddWithValue("purl", c.Purl);
            cmd.Parameters.AddWithValue("name", c.Name);
            cmd.Parameters.AddWithValue("ver", c.Version);
            cmd.Parameters.AddWithValue("eco", c.Ecosystem);
            cmd.Parameters.AddWithValue("direct", c.IsDirect);
            cmd.Parameters.AddWithValue("lic", c.License);
            cmd.Parameters.AddWithValue("manifest", c.ManifestPath);
            cmd.Parameters.AddWithValue("sha", c.Sha256);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        foreach (var d in diffs)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO sbom_diffs (id, snapshot_id, previous_snapshot_id, change_type, purl, name, ecosystem, previous_version, new_version)
                VALUES (@id, @snapId, @prevId, @type, @purl, @name, @eco, @prevVer, @newVer)
                """;
            cmd.Parameters.AddWithValue("id", d.Id == Guid.Empty ? Guid.NewGuid() : d.Id);
            cmd.Parameters.AddWithValue("snapId", snapId);
            cmd.Parameters.AddWithValue("prevId", (object?)d.PreviousSnapshotId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("type", d.ChangeType);
            cmd.Parameters.AddWithValue("purl", d.Purl);
            cmd.Parameters.AddWithValue("name", d.Name);
            cmd.Parameters.AddWithValue("eco", d.Ecosystem);
            cmd.Parameters.AddWithValue("prevVer", (object?)d.PreviousVersion ?? DBNull.Value);
            cmd.Parameters.AddWithValue("newVer", (object?)d.NewVersion ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return (await GetSnapshotByIdAsync(snapId, ct))!;
    }

    public async Task<SbomSnapshotRecord?> GetSnapshotByIdAsync(Guid id, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, repository_id, scan_job_id, commit_sha, branch, scanner_name,
                   component_count, ecosystems_json::text, cyclonedx_json, spdx_json, created_at
            FROM sbom_snapshots WHERE id = @id
            """;
        cmd.Parameters.AddWithValue("id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadSnapshot(r) : null;
    }

    public async Task<SbomSnapshotRecord?> GetLatestSnapshotForRepoAsync(Guid repoId, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, repository_id, scan_job_id, commit_sha, branch, scanner_name,
                   component_count, ecosystems_json::text, cyclonedx_json, spdx_json, created_at
            FROM sbom_snapshots WHERE repository_id = @repoId ORDER BY created_at DESC LIMIT 1
            """;
        cmd.Parameters.AddWithValue("repoId", repoId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadSnapshot(r) : null;
    }

    public async Task<IReadOnlyList<SbomSnapshotRecord>> ListSnapshotsForRepoAsync(Guid repoId, int limit = 20, CancellationToken ct = default)
    {
        var list = new List<SbomSnapshotRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, repository_id, scan_job_id, commit_sha, branch, scanner_name,
                   component_count, ecosystems_json::text, '', '', created_at
            FROM sbom_snapshots WHERE repository_id = @repoId ORDER BY created_at DESC LIMIT @limit
            """;
        cmd.Parameters.AddWithValue("repoId", repoId);
        cmd.Parameters.AddWithValue("limit", limit);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadSnapshot(r));
        return list;
    }

    public async Task<IReadOnlyList<SbomComponentRecord>> ListComponentsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default)
    {
        var list = new List<SbomComponentRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, snapshot_id, purl, name, version, ecosystem, is_direct, license, manifest_path, sha256
            FROM sbom_components WHERE snapshot_id = @snapId ORDER BY ecosystem, name, version
            """;
        cmd.Parameters.AddWithValue("snapId", snapshotId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SbomComponentRecord(
                r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4),
                r.GetString(5), r.GetBoolean(6), r.GetString(7), r.GetString(8), r.GetString(9)));
        }
        return list;
    }

    public async Task<IReadOnlyList<SbomDiffRecord>> ListDiffsForSnapshotAsync(Guid snapshotId, CancellationToken ct = default)
    {
        var list = new List<SbomDiffRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, snapshot_id, previous_snapshot_id, change_type, purl, name, ecosystem, previous_version, new_version
            FROM sbom_diffs WHERE snapshot_id = @snapId ORDER BY change_type, ecosystem, name
            """;
        cmd.Parameters.AddWithValue("snapId", snapshotId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SbomDiffRecord(
                r.GetGuid(0), r.GetGuid(1), r.IsDBNull(2) ? null : r.GetGuid(2),
                r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6),
                r.IsDBNull(7) ? null : r.GetString(7), r.IsDBNull(8) ? null : r.GetString(8)));
        }
        return list;
    }

    private static AzureDevOpsOrgRecord ReadOrg(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetString(5), r.GetString(6), r.GetString(7), r.GetString(8), r.GetString(9),
        r.GetString(10), r.GetString(11), r.GetInt32(12), r.GetBoolean(13),
        r.IsDBNull(14) ? null : r.GetFieldValue<DateTimeOffset>(14),
        r.IsDBNull(15) ? null : r.GetString(15),
        r.GetFieldValue<DateTimeOffset>(16), r.GetFieldValue<DateTimeOffset>(17),
        r.GetString(18));

    private static RepositoryRecord ReadRepo(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.GetString(5), r.GetString(6), DeserializeStringList(r.GetString(7)),
        r.IsDBNull(8) ? null : r.GetGuid(8),
        r.IsDBNull(9) ? null : r.GetString(9),
        r.IsDBNull(10) ? null : r.GetFieldValue<DateTimeOffset>(10),
        r.GetString(11), r.GetBoolean(12),
        r.GetFieldValue<DateTimeOffset>(13), r.GetFieldValue<DateTimeOffset>(14));

    private static ScanJobRecord ReadScanJob(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4),
        r.IsDBNull(5) ? null : r.GetString(5), r.GetInt32(6), r.GetInt32(7),
        r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8),
        r.IsDBNull(9) ? null : r.GetFieldValue<DateTimeOffset>(9),
        r.IsDBNull(10) ? null : r.GetString(10),
        r.GetFieldValue<DateTimeOffset>(11));

    private static SbomSnapshotRecord ReadSnapshot(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetGuid(1), r.IsDBNull(2) ? null : r.GetGuid(2),
        r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt32(6),
        DeserializeStringList(r.GetString(7)), r.GetString(8), r.GetString(9),
        r.GetFieldValue<DateTimeOffset>(10));
}
