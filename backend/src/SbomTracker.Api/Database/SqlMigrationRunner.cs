using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace SbomTracker.Api.Database;

/// <summary>
/// AOT-safe embedded SQL migration runner with PostgreSQL advisory locking
/// and SHA-256 checksum tracking in schema_migrations.
/// </summary>
public sealed class SqlMigrationRunner(NpgsqlDataSource dataSource, ILogger<SqlMigrationRunner> logger)
{
    private const long MigrationAdvisoryLockKey = 7482910451923411L;

    public async Task RunMigrationsAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);

        await using (var lockCmd = conn.CreateCommand())
        {
            lockCmd.CommandText = "SELECT pg_advisory_lock(@key)";
            lockCmd.Parameters.AddWithValue("key", MigrationAdvisoryLockKey);
            await lockCmd.ExecuteNonQueryAsync(ct);
        }

        try
        {
            await using (var initCmd = conn.CreateCommand())
            {
                initCmd.CommandText = """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        checksum TEXT NOT NULL,
                        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    """;
                await initCmd.ExecuteNonQueryAsync(ct);
            }

            var applied = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            await using (var readCmd = conn.CreateCommand())
            {
                readCmd.CommandText = "SELECT version, checksum FROM schema_migrations";
                await using var reader = await readCmd.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    applied[reader.GetString(0)] = reader.GetString(1);
                }
            }

            var assembly = typeof(SqlMigrationRunner).Assembly;
            var resources = assembly.GetManifestResourceNames()
                .Where(n => n.EndsWith(".sql", StringComparison.OrdinalIgnoreCase))
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToList();

            foreach (var resourceName in resources)
            {
                var version = ExtractMigrationVersion(resourceName);
                await using var stream = assembly.GetManifestResourceStream(resourceName)
                    ?? throw new InvalidOperationException($"Missing embedded SQL resource {resourceName}");
                using var sr = new StreamReader(stream, Encoding.UTF8);
                var sql = await sr.ReadToEndAsync(ct);
                var checksum = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sql)));

                if (applied.TryGetValue(version, out var existingChecksum))
                {
                    if (!string.Equals(existingChecksum, checksum, StringComparison.OrdinalIgnoreCase))
                    {
                        logger.LogWarning("Migration {Version} checksum differs from applied version; skipping re-run.", version);
                    }
                    continue;
                }

                logger.LogInformation("Applying database migration {Version}...", version);
                await using var tx = await conn.BeginTransactionAsync(ct);
                await using (var execCmd = conn.CreateCommand())
                {
                    execCmd.Transaction = tx;
                    execCmd.CommandText = sql;
                    // Generous: a migration may backfill large tables (008 chains the whole audit log).
                    execCmd.CommandTimeout = 3600;
                    await execCmd.ExecuteNonQueryAsync(ct);
                }

                await using (var recordCmd = conn.CreateCommand())
                {
                    recordCmd.Transaction = tx;
                    recordCmd.CommandText = "INSERT INTO schema_migrations (version, checksum) VALUES (@version, @checksum)";
                    recordCmd.Parameters.AddWithValue("version", version);
                    recordCmd.Parameters.AddWithValue("checksum", checksum);
                    await recordCmd.ExecuteNonQueryAsync(ct);
                }

                await tx.CommitAsync(ct);
                logger.LogInformation("Applied database migration {Version}.", version);
            }
        }
        finally
        {
            await using var unlockCmd = conn.CreateCommand();
            unlockCmd.CommandText = "SELECT pg_advisory_unlock(@key)";
            unlockCmd.Parameters.AddWithValue("key", MigrationAdvisoryLockKey);
            await unlockCmd.ExecuteNonQueryAsync(ct);
        }
    }

    private static string ExtractMigrationVersion(string resourceName)
    {
        var marker = ".Migrations.";
        var idx = resourceName.IndexOf(marker, StringComparison.Ordinal);
        return idx >= 0 ? resourceName[(idx + marker.Length)..] : resourceName;
    }
}
