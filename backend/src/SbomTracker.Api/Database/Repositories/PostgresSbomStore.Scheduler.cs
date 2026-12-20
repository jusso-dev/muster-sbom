using Npgsql;
using NpgsqlTypes;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Database.Repositories;

public sealed partial class PostgresSbomStore
{
    private const string JobColumns = """
        key, display_name, job_type, target, cron_expression, time_zone, is_enabled, next_run_at, last_run_at,
        last_status, last_duration_ms, last_message, run_requested, updated_by, updated_at
        """;

    private static ScheduledJobRecord ReadJob(NpgsqlDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
        r.GetString(4), r.GetString(5), r.GetBoolean(6),
        r.IsDBNull(7) ? null : r.GetFieldValue<DateTimeOffset>(7),
        r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8),
        r.IsDBNull(9) ? null : r.GetString(9),
        r.IsDBNull(10) ? null : r.GetInt32(10),
        r.IsDBNull(11) ? null : r.GetString(11),
        r.GetBoolean(12), r.GetString(13), r.GetFieldValue<DateTimeOffset>(14));

    public async Task<IReadOnlyList<ScheduledJobRecord>> ListScheduledJobsAsync(CancellationToken ct = default)
    {
        var list = new List<ScheduledJobRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {JobColumns} FROM scheduled_jobs ORDER BY job_type, display_name";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(ReadJob(r));
        return list;
    }

    public async Task<ScheduledJobRecord?> GetScheduledJobAsync(string key, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {JobColumns} FROM scheduled_jobs WHERE key = @key";
        cmd.Parameters.AddWithValue("key", key);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadJob(r) : null;
    }

    public async Task EnsureScheduledJobAsync(ScheduledJobRecord job, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO scheduled_jobs (key, display_name, job_type, target, cron_expression, time_zone, is_enabled, next_run_at, updated_by)
            VALUES (@key, @name, @type, @target, @cron, @tz, @enabled, @next, @by)
            ON CONFLICT (key) DO UPDATE SET display_name = EXCLUDED.display_name, job_type = EXCLUDED.job_type,
                target = EXCLUDED.target, updated_at = NOW()
            """;
        cmd.Parameters.AddWithValue("key", job.Key);
        cmd.Parameters.AddWithValue("name", job.DisplayName);
        cmd.Parameters.AddWithValue("type", job.JobType);
        cmd.Parameters.Add(new NpgsqlParameter("target", NpgsqlDbType.Text) { Value = (object?)job.Target ?? DBNull.Value });
        cmd.Parameters.AddWithValue("cron", job.CronExpression);
        cmd.Parameters.AddWithValue("tz", job.TimeZone);
        cmd.Parameters.AddWithValue("enabled", job.IsEnabled);
        cmd.Parameters.Add(new NpgsqlParameter("next", NpgsqlDbType.TimestampTz) { Value = (object?)job.NextRunAt ?? DBNull.Value });
        cmd.Parameters.AddWithValue("by", job.UpdatedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateScheduledJobScheduleAsync(string key, string cron, string timeZone, bool isEnabled, DateTimeOffset? nextRunAt, string updatedBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE scheduled_jobs SET cron_expression = @cron, time_zone = @tz, is_enabled = @enabled,
                next_run_at = @next, updated_by = @by, updated_at = NOW()
            WHERE key = @key
            """;
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("cron", cron);
        cmd.Parameters.AddWithValue("tz", timeZone);
        cmd.Parameters.AddWithValue("enabled", isEnabled);
        cmd.Parameters.Add(new NpgsqlParameter("next", NpgsqlDbType.TimestampTz) { Value = (object?)nextRunAt ?? DBNull.Value });
        cmd.Parameters.AddWithValue("by", updatedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteScheduledJobAsync(string key, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scheduled_jobs WHERE key = @key";
        cmd.Parameters.AddWithValue("key", key);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RequestScheduledJobRunAsync(string key, string requestedBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE scheduled_jobs SET run_requested = TRUE, updated_by = @by, updated_at = NOW() WHERE key = @key";
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("by", requestedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<ScheduledJobRecord?> TryClaimScheduledJobAsync(string key, string instanceId, DateTimeOffset now, TimeSpan lease, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        // One statement = one atomic claim: only a due (or run-requested) job whose lease is free or expired.
        cmd.CommandText = $"""
            UPDATE scheduled_jobs SET locked_by = @inst, locked_until = @until
            WHERE key = @key
              AND (run_requested OR (is_enabled AND next_run_at IS NOT NULL AND next_run_at <= @now))
              AND (locked_until IS NULL OR locked_until < @now)
            RETURNING {JobColumns}
            """;
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("inst", instanceId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("until", now + lease);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? ReadJob(r) : null;
    }

    public async Task<long> StartJobRunAsync(string key, string trigger, string triggeredBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE scheduled_jobs SET run_requested = FALSE WHERE key = @key;
            INSERT INTO job_runs (job_key, trigger, triggered_by) VALUES (@key, @trigger, @by) RETURNING id;
            """;
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("trigger", trigger);
        cmd.Parameters.AddWithValue("by", triggeredBy);
        return (long)(await cmd.ExecuteScalarAsync(ct))!;
    }

    public async Task CompleteJobRunAsync(long runId, string key, string status, string? message, int durationMs, DateTimeOffset? nextRunAt, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE job_runs SET finished_at = NOW(), status = @status, message = @msg WHERE id = @run;
            UPDATE scheduled_jobs SET last_run_at = NOW(), last_status = @status, last_message = @msg,
                last_duration_ms = @dur, next_run_at = @next, locked_by = NULL, locked_until = NULL
            WHERE key = @key;
            DELETE FROM job_runs WHERE job_key = @key AND id NOT IN
                (SELECT id FROM job_runs WHERE job_key = @key ORDER BY started_at DESC LIMIT 200);
            """;
        cmd.Parameters.AddWithValue("run", runId);
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("status", status);
        cmd.Parameters.Add(new NpgsqlParameter("msg", NpgsqlDbType.Text) { Value = (object?)message ?? DBNull.Value });
        cmd.Parameters.AddWithValue("dur", durationMs);
        cmd.Parameters.Add(new NpgsqlParameter("next", NpgsqlDbType.TimestampTz) { Value = (object?)nextRunAt ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<IReadOnlyList<JobRunRecord>> ListJobRunsAsync(string? key, int limit, CancellationToken ct = default)
    {
        var list = new List<JobRunRecord>();
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, job_key, trigger, triggered_by, started_at, finished_at, status, message FROM job_runs
            WHERE (@key::text IS NULL OR job_key = @key) ORDER BY started_at DESC LIMIT @limit
            """;
        cmd.Parameters.Add(new NpgsqlParameter("key", NpgsqlDbType.Text) { Value = (object?)key ?? DBNull.Value });
        cmd.Parameters.AddWithValue("limit", Math.Clamp(limit, 1, 500));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new JobRunRecord(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3),
                r.GetFieldValue<DateTimeOffset>(4), r.IsDBNull(5) ? null : r.GetFieldValue<DateTimeOffset>(5),
                r.GetString(6), r.IsDBNull(7) ? null : r.GetString(7)));
        return list;
    }

    public async Task<string?> GetAppSettingAsync(string key, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM app_settings WHERE key = @key";
        cmd.Parameters.AddWithValue("key", key);
        return await cmd.ExecuteScalarAsync(ct) as string;
    }

    public async Task SetAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (@key, @value, @by, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()
            """;
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("value", value);
        cmd.Parameters.AddWithValue("by", updatedBy);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<bool> TryAddAppSettingAsync(string key, string value, string updatedBy, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (@key, @value, @by, NOW())
            ON CONFLICT (key) DO NOTHING
            """;
        cmd.Parameters.AddWithValue("key", key);
        cmd.Parameters.AddWithValue("value", value);
        cmd.Parameters.AddWithValue("by", updatedBy);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    public async Task DeleteThreatIntelFeedAsync(string providerKey, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            DELETE FROM scheduled_jobs WHERE key = 'feed:' || @key;
            DELETE FROM threat_intel_feeds WHERE provider_key = @key;
            """;
        cmd.Parameters.AddWithValue("key", providerKey);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
