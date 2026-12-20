using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;

namespace SbomTracker.Api.Services.Audit;

/// <summary>
/// The audit log is a SHA-256 hash chain: every entry's hash covers its own fields and the previous entry's hash, so
/// changing, inserting or deleting any past entry breaks every hash after it. PostgreSQL computes the hash in a trigger
/// (migration 008) and refuses UPDATE, DELETE and TRUNCATE; this class recomputes it independently to verify the chain.
/// </summary>
public static class AuditChain
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";
    private const string Version = "muster-audit-v1";

    /// <summary>Must stay byte-for-byte identical to muster_audit_hash() in 008_enterprise_controls.sql.</summary>
    public static string ComputeHash(string prevHash, long id, DateTimeOffset createdAt, Guid? actorId, string actorEmail,
        string action, string entityType, string entityId, string detailsJson)
    {
        var sb = new StringBuilder(256);
        Field(sb, Version);
        Field(sb, prevHash);
        Field(sb, id.ToString(CultureInfo.InvariantCulture));
        Field(sb, FormatTimestamp(createdAt));
        Field(sb, actorId?.ToString() ?? "");
        Field(sb, actorEmail);
        Field(sb, action);
        Field(sb, entityType);
        Field(sb, entityId);
        Field(sb, detailsJson);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    public static string ComputeHash(AuditLogRecord e, string prevHash) =>
        ComputeHash(prevHash, e.Id, e.CreatedAt, e.ActorId, e.ActorEmail, e.Action, e.EntityType, e.EntityId, e.DetailsJson);

    /// <summary>PostgreSQL stores microseconds; to_char(... 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') in UTC.</summary>
    public static string FormatTimestamp(DateTimeOffset t) =>
        t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);

    private static void Field(StringBuilder sb, string value) =>
        sb.Append(Encoding.UTF8.GetByteCount(value).ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append(';');

    /// <summary>
    /// The text a checkpoint signature covers. It includes the previous checkpoint's signature, so checkpoints form their
    /// own chain: deleting or re-ordering checkpoints breaks every signature after them.
    /// </summary>
    public static string CheckpointPayload(long lastEntryId, string headHash, long entryCount, DateTimeOffset createdAt, string prevSignature) =>
        $"muster-audit-checkpoint-v2|{lastEntryId.ToString(CultureInfo.InvariantCulture)}|{headHash}|{entryCount.ToString(CultureInfo.InvariantCulture)}|{FormatTimestamp(createdAt)}|{prevSignature}";
}

public sealed record AuditVerificationResult(
    bool Valid,
    long EntriesChecked,
    long? HeadEntryId,
    string? HeadHash,
    long? BrokenAtEntryId,
    string? Problem,
    int CheckpointsChecked,
    AuditCheckpointRecord? LatestCheckpoint,
    DateTimeOffset VerifiedAt);

/// <summary>
/// Verifies the chain and signs checkpoints. A checkpoint is an HMAC-SHA256 over (last entry id, head hash, count, time,
/// previous checkpoint's signature), keyed by a random 256-bit key that is stored only in encrypted form (wrapped by the
/// app's KEK). Checkpoints chain to each other and are announced in the audit chain, so someone with database access
/// but without the KEK can't rewrite history, delete the tail, or delete checkpoints without verification failing.
/// Forwarding the log to a SIEM gives a second, independent copy.
/// </summary>
public sealed class AuditChainService(ISbomStore store, ISecretProtector protector, ILogger<AuditChainService> logger)
{
    private const string KeySetting = "audit.checkpoint_key";
    private byte[]? _key;
    private string? _keyId;
    private readonly SemaphoreSlim _keyLock = new(1, 1);

    public async Task<AuditVerificationResult> VerifyAsync(CancellationToken ct = default)
    {
        const int batch = 5000;
        long afterId = 0, checkedCount = 0;
        var prev = AuditChain.Genesis;
        long? lastId = null;
        var hashesById = new Dictionary<long, string>();
        // Every signed checkpoint also writes an AuditCheckpointSigned entry into the chain itself. If the chain says a
        // checkpoint was signed but the checkpoint table no longer has it, checkpoints were deleted.
        var checkpointsAnnounced = new HashSet<long>();

        var checkpoints = await store.ListAuditCheckpointsAsync(int.MaxValue, ct);
        var wanted = checkpoints.Select(c => c.LastEntryId).ToHashSet();

        while (true)
        {
            var page = await store.ReadAuditChainAsync(afterId, batch, ct);
            if (page.Count == 0) break;
            foreach (var e in page)
            {
                if (!string.Equals(e.PrevHash, prev, StringComparison.Ordinal))
                    return Fail(checkedCount, e.Id, $"Entry {e.Id} does not link to the entry before it: an entry was removed, inserted or reordered.");
                var expected = AuditChain.ComputeHash(e, prev);
                if (!string.Equals(e.EntryHash, expected, StringComparison.Ordinal))
                    return Fail(checkedCount, e.Id, $"Entry {e.Id} was changed after it was written (its hash no longer matches its contents).");
                if (wanted.Contains(e.Id)) hashesById[e.Id] = expected;
                if (e.Action == CheckpointAction && e.EntityType == "AuditCheckpoint" && long.TryParse(e.EntityId, out var cpId))
                    checkpointsAnnounced.Add(cpId);
                prev = expected;
                lastId = e.Id;
                checkedCount++;
            }
            afterId = page[^1].Id;
        }

        // Verification never creates a key: a missing key with checkpoints present means it was deleted.
        var key = await GetKeyAsync(createIfMissing: checkpoints.Count == 0, ct);
        if (key is null)
            return Fail(checkedCount, 0, "The checkpoint signing key is missing while signed checkpoints exist: it was deleted or replaced.");
        var checkedCheckpoints = 0;
        var prevSignature = "";
        var ordered = checkpoints.OrderBy(c => c.Id).ToList();
        for (var i = 0; i < ordered.Count; i++)
        {
            var cp = ordered[i];
            if (!string.Equals(cp.KeyId, key.Value.KeyId, StringComparison.Ordinal))
                return Fail(checkedCount, cp.LastEntryId, $"Checkpoint {cp.Id} was signed with an unknown key: it was forged or the key was replaced.");
            if (!hashesById.TryGetValue(cp.LastEntryId, out var h))
                return Fail(checkedCount, cp.LastEntryId,
                    $"Checkpoint {cp.Id} vouches for entry {cp.LastEntryId}, which is no longer in the log: entries were deleted.");
            if (!string.Equals(h, cp.HeadHash, StringComparison.Ordinal))
                return Fail(checkedCount, cp.LastEntryId, $"Checkpoint {cp.Id} does not match entry {cp.LastEntryId}: history was rewritten.");
            if (!IsHex(cp.Signature) || !CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(cp.Signature), Sign(key.Value.Key, cp.LastEntryId, cp.HeadHash, cp.EntryCount, cp.CreatedAt, prevSignature)))
                return Fail(checkedCount, cp.LastEntryId,
                    $"Checkpoint {cp.Id} has an invalid signature: it was forged or altered, or an earlier checkpoint was deleted.");
            prevSignature = cp.Signature;
            checkedCheckpoints++;
        }
        var present = ordered.Select(c => c.Id).ToHashSet();
        var missing = checkpointsAnnounced.Where(id => !present.Contains(id)).OrderBy(id => id).ToList();
        if (missing.Count > 0)
            return Fail(checkedCount, 0, $"Checkpoint {missing[0]} is recorded in the audit chain but no longer exists: checkpoints were deleted.");
        // Checkpoint ids are a sequence; a gap means one was deleted.
        for (var i = 1; i < ordered.Count; i++)
            if (ordered[i].Id != ordered[i - 1].Id + 1)
                return Fail(checkedCount, ordered[i].LastEntryId, $"Checkpoint {ordered[i - 1].Id + 1} is missing: checkpoints were deleted.");

        return new AuditVerificationResult(true, checkedCount, lastId, lastId is null ? null : prev, null, null,
            checkedCheckpoints, checkpoints.OrderByDescending(c => c.Id).FirstOrDefault(), DateTimeOffset.UtcNow);

        AuditVerificationResult Fail(long n, long at, string problem)
        {
            logger.LogError("Audit chain verification failed at entry {EntryId}: {Problem}", at, problem);
            return new AuditVerificationResult(false, n, lastId, prev, at, problem, 0,
                checkpoints.OrderByDescending(c => c.Id).FirstOrDefault(), DateTimeOffset.UtcNow);
        }
    }

    /// <summary>Signs the current chain head. Returns null when the log is empty or the head is already checkpointed.</summary>
    public async Task<AuditCheckpointRecord?> CreateCheckpointAsync(CancellationToken ct = default)
    {
        var head = await store.GetAuditHeadAsync(ct);
        if (head is null) return null;
        var latest = (await store.ListAuditCheckpointsAsync(1, ct)).FirstOrDefault();
        if (latest is not null && latest.LastEntryId == head.Value.LastId) return null;

        var key = await GetKeyAsync(createIfMissing: latest is null, ct)
            ?? throw new InvalidOperationException("The checkpoint signing key is missing while signed checkpoints exist. Refusing to sign with a new key.");
        var now = DateTimeOffset.UtcNow;
        now = new DateTimeOffset(now.Ticks - now.Ticks % 10, TimeSpan.Zero); // microsecond precision, as stored
        var sig = Convert.ToHexStringLower(Sign(key.Key, head.Value.LastId, head.Value.Hash, head.Value.Count, now, latest?.Signature ?? ""));
        var saved = await store.AddAuditCheckpointAsync(new AuditCheckpointRecord(
            0, head.Value.LastId, head.Value.Hash, head.Value.Count, key.KeyId, sig, now), ct);
        // Announce it in the chain (and so in the SIEM), which is what makes deleting checkpoints detectable.
        await store.AddAuditLogAsync(null, "system:audit-checkpoint", CheckpointAction, "AuditCheckpoint",
            saved.Id.ToString(CultureInfo.InvariantCulture),
            $"{{\"lastEntryId\":{saved.LastEntryId},\"headHash\":\"{saved.HeadHash}\",\"entries\":{saved.EntryCount},\"keyId\":\"{saved.KeyId}\"}}", ct);
        return saved;
    }

    public const string CheckpointAction = "AuditCheckpointSigned";

    private static bool IsHex(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);

    private static byte[] Sign(byte[] key, long lastId, string headHash, long count, DateTimeOffset createdAt, string prevSignature) =>
        HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(AuditChain.CheckpointPayload(lastId, headHash, count, createdAt, prevSignature)));

    /// <summary>Loads the signing key; creates one only when allowed (no checkpoints exist yet).</summary>
    private async Task<(byte[] Key, string KeyId, bool Created)?> GetKeyAsync(bool createIfMissing, CancellationToken ct)
    {
        if (_key is not null) return (_key, _keyId!, false);
        await _keyLock.WaitAsync(ct);
        try
        {
            if (_key is not null) return (_key, _keyId!, false);
            var stored = await store.GetAppSettingAsync(KeySetting, ct);
            byte[] key;
            var created = false;
            if (string.IsNullOrWhiteSpace(stored))
            {
                if (!createIfMissing) return null;
                created = true;
                key = RandomNumberGenerator.GetBytes(32);
                var wrapped = await protector.ProtectAsync(Convert.ToBase64String(key), ct);
                // Never overwrite: if another replica created a key at the same moment, the first one stored wins.
                if (!await store.TryAddAppSettingAsync(KeySetting, wrapped, "system", ct))
                    key = Convert.FromBase64String(await protector.UnprotectAsync((await store.GetAppSettingAsync(KeySetting, ct))!, ct));
            }
            else
            {
                key = Convert.FromBase64String(await protector.UnprotectAsync(stored, ct));
            }
            _keyId = Convert.ToHexStringLower(SHA256.HashData(key))[..16];
            _key = key;
            return (_key, _keyId, created);
        }
        finally { _keyLock.Release(); }
    }
}
