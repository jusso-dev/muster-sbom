using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;

namespace SbomTracker.Api.Services.Metrics;

/// <summary>
/// Proof of remediation. A team claiming "Resolved" or "Mitigated" does not stop the MTTR clock on its own:
///   * a later scan of the repository that no longer detects the vulnerable package VERIFIES the fix automatically;
///   * a scan that still detects it REJECTS the claim and reopens the finding (the clock keeps running);
///   * anything a scan can't prove (a mitigation such as a WAF rule, or the AdminOnly policy) waits for a
///     SecurityAdmin/Analyst to confirm or reject it in Muster.
/// Only Verified resolutions count towards MTTR, which ends at the moment the team claimed the fix.
/// </summary>
public static class ResolutionVerification
{
    /// <summary>A team or admin marks the finding fixed. Starts a Pending claim (or re-claims after a rejection).</summary>
    public static VulnerabilityFindingRecord Claim(VulnerabilityFindingRecord f, string status, string actor, DateTimeOffset now, string? lastScannedCommit) =>
        f with
        {
            ResolutionClaimCommit = lastScannedCommit,
            ResolutionClaimedAt = now,
            ResolutionClaimedBy = actor,
            VerificationState = VerificationStates.Pending,
            VerificationMethod = null,
            VerifiedAt = null,
            VerifiedBy = null,
            VerificationNote = status == FindingStatuses.Mitigated
                ? "Mitigation claimed: needs confirmation from the security team (a scan can't prove a mitigation)."
                : "Fix claimed: waiting for the next scan to confirm the vulnerable package is gone."
        };

    /// <summary>Moving a finding back to an open status withdraws any claim.</summary>
    public static VulnerabilityFindingRecord Withdraw(VulnerabilityFindingRecord f) =>
        f with { ResolutionClaimedAt = null, ResolutionClaimedBy = null, VerificationState = null, VerificationMethod = null,
                 VerifiedAt = null, VerifiedBy = null, VerificationNote = null, ResolutionClaimCommit = null };

    public static VulnerabilityFindingRecord Verify(VulnerabilityFindingRecord f, string method, string by, string note, DateTimeOffset now) =>
        f with { VerificationState = VerificationStates.Verified, VerificationMethod = method, VerifiedAt = now, VerifiedBy = by, VerificationNote = note };

    /// <summary>The claim did not hold: reopen the finding so the MTTR clock and SLA keep running.</summary>
    public static VulnerabilityFindingRecord Reject(VulnerabilityFindingRecord f, string by, string note, DateTimeOffset now) =>
        f with
        {
            Status = f.AssignedTeamId.HasValue ? FindingStatuses.InProgress : FindingStatuses.New,
            ResolvedAt = null,
            VerificationState = VerificationStates.Rejected,
            VerificationMethod = by.StartsWith("scan:", StringComparison.Ordinal) ? VerificationMethods.Rescan : VerificationMethods.AdminConfirmed,
            VerifiedAt = now,
            VerifiedBy = by,
            VerificationNote = note
        };

    public static bool IsPending(VulnerabilityFindingRecord f) => f.VerificationState == VerificationStates.Pending;
}

/// <summary>Applies scan evidence to pending claims. Called after every successful repository scan.</summary>
public sealed class ResolutionVerificationService(ISbomStore store, ILogger<ResolutionVerificationService> logger)
{
    /// <summary>How long a claim may wait for proof before it is flagged for review (setting mttr.verification_sla_hours).</summary>
    public async Task<TimeSpan> GetReviewWindowAsync(CancellationToken ct) =>
        TimeSpan.FromHours(int.TryParse(await store.GetAppSettingAsync("mttr.verification_sla_hours", ct), out var h) ? Math.Clamp(h, 1, 24 * 30) : 72);

    public async Task<string> GetPolicyAsync(CancellationToken ct) =>
        await store.GetAppSettingAsync("mttr.verification", ct) is { } p && VerificationPolicies.IsValid(p) ? p : VerificationPolicies.RescanOrAdmin;

    /// <summary>
    /// After a scan of <paramref name="repoId"/> at <paramref name="commitSha"/>: every Pending claim in that repo is either still
    /// detected (reject + reopen) or gone (verify, if the policy allows scan proof and the claim is a code fix).
    /// </summary>
    public async Task<(int Verified, int Rejected)> ApplyScanEvidenceAsync(
        Guid repoId, string commitSha, DateTimeOffset scanStartedAt, IReadOnlySet<string> detectedKeys, CancellationToken ct)
    {
        var policy = await GetPolicyAsync(ct);
        var reviewWindow = await GetReviewWindowAsync(ct);
        var verified = 0;
        var rejected = 0;
        var shortSha = commitSha.Length > 8 ? commitSha[..8] : commitSha;
        foreach (var f in (await store.ListFindingsAsync(ct)).Where(x => x.RepositoryId == repoId && ResolutionVerification.IsPending(x)))
        {
            // Only scans that started after the claim count as evidence.
            if (f.ResolutionClaimedAt is not { } claimed || scanStartedAt <= claimed) continue;
            var stillPresent = detectedKeys.Contains(Key(f.CveId, f.PackagePurl));
            var now = DateTimeOffset.UtcNow;

            var sameCommit = !string.IsNullOrEmpty(f.ResolutionClaimCommit) &&
                             string.Equals(f.ResolutionClaimCommit, commitSha, StringComparison.OrdinalIgnoreCase);
            if (stillPresent && f.Status == FindingStatuses.Resolved && sameCommit && now - claimed < reviewWindow)
            {
                // Same commit as when the fix was claimed: the fix may simply not be pushed yet. Keep waiting.
                await store.UpdateFindingAsync(f with
                {
                    VerificationNote = $"Waiting for a new commit: the scan of {shortSha} is the same code as when the fix was claimed."
                }, ct);
            }
            else if (stillPresent && f.Status == FindingStatuses.Resolved)
            {
                // A code fix that the scan still sees was not fixed. Mitigations are expected to still be detected.
                await store.UpdateFindingAsync(ResolutionVerification.Reject(f, $"scan:{shortSha}",
                    $"Scan of commit {shortSha} still found {f.PackageName}@{f.PackageVersion}. Reopened.", now), ct);
                await store.AddAuditLogAsync(null, "system:verification", "ResolutionRejected", "Finding", f.Id.ToString(),
                    $"{{\"method\":\"Rescan\",\"commit\":\"{AuditJson.S(shortSha)}\"}}", ct);
                rejected++;
            }
            else if (!stillPresent && f.Status == FindingStatuses.Resolved && policy != VerificationPolicies.AdminOnly)
            {
                await store.UpdateFindingAsync(ResolutionVerification.Verify(f, VerificationMethods.Rescan, $"scan:{shortSha}",
                    $"Scan of commit {shortSha} no longer detects {f.PackageName}@{f.PackageVersion}.", now), ct);
                await store.AddAuditLogAsync(null, "system:verification", "ResolutionVerified", "Finding", f.Id.ToString(),
                    $"{{\"method\":\"Rescan\",\"commit\":\"{AuditJson.S(shortSha)}\"}}", ct);
                verified++;
            }
            else if (!stillPresent)
            {
                // AdminOnly, or a mitigation that turned into a real fix: record the evidence, keep it for the admin.
                await store.UpdateFindingAsync(f with
                {
                    VerificationNote = $"Evidence: scan of commit {shortSha} no longer detects {f.PackageName}@{f.PackageVersion}. Waiting for the security team to confirm."
                }, ct);
            }
        }
        if (verified + rejected > 0)
            logger.LogInformation("Resolution verification for repo {Repo}: {Verified} verified, {Rejected} rejected.", repoId, verified, rejected);
        return (verified, rejected);
    }

    public static string Key(string cveId, string purl) => $"{cveId.ToUpperInvariant()}|{purl.ToLowerInvariant()}";
}
