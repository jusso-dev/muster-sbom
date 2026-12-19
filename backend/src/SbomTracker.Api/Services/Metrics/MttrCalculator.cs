using SbomTracker.Api.Models;

namespace SbomTracker.Api.Services.Metrics;

/// <summary>
/// The single definition of MTTR in Muster: mean time to REMEDIATE, counting only PROVEN fixes.
///
///   start = when the vulnerability was disclosed publicly OR first found by a Muster scan
///           (configurable: earliest of the two [default], disclosure only, or found only)
///   end   = when the team marked the finding Resolved or Mitigated (resolution_claimed_at),
///           counted ONLY once the claim is verified: a later scan no longer detects it, or the security team confirmed it.
///
/// MTTR = average(end - start) over verified fixes. Claims still waiting for proof, and open findings, are excluded
/// from the average and reported separately. Mean time to ACKNOWLEDGE (first assignment or triage) is reported
/// alongside it as a responsiveness metric.
/// </summary>
public static class MttrCalculator
{
    public static DateTimeOffset StartOf(VulnerabilityFindingRecord f, string mode) => mode switch
    {
        MttrStartModes.Found => f.FirstSeenAt,
        MttrStartModes.Disclosed => f.DisclosedAt ?? f.FirstSeenAt,
        _ => f.DisclosedAt is { } d && d < f.FirstSeenAt ? d : f.FirstSeenAt
    };

    public static bool IsVerifiedFix(VulnerabilityFindingRecord f) =>
        f.VerificationState == VerificationStates.Verified &&
        f.ResolutionClaimedAt.HasValue &&
        f.Status is FindingStatuses.Resolved or FindingStatuses.Mitigated;

    /// <summary>Time from start to the (verified) claimed fix; null until the fix is verified.</summary>
    public static double? HoursToRemediate(VulnerabilityFindingRecord f, string mode) =>
        IsVerifiedFix(f) ? Math.Max(0, (f.ResolutionClaimedAt!.Value - StartOf(f, mode)).TotalHours) : null;

    public static double? HoursToAcknowledge(VulnerabilityFindingRecord f, string mode) =>
        f.AcknowledgedAt is { } ack ? Math.Max(0, (ack - StartOf(f, mode)).TotalHours) : null;

    /// <summary>MTTR (remediate, verified fixes only).</summary>
    public static double? ComputeHours(IEnumerable<VulnerabilityFindingRecord> findings, string mode) =>
        Average(findings.Select(f => HoursToRemediate(f, mode)));

    /// <summary>Mean time to acknowledge.</summary>
    public static double? ComputeAcknowledgeHours(IEnumerable<VulnerabilityFindingRecord> findings, string mode) =>
        Average(findings.Select(f => HoursToAcknowledge(f, mode)));

    private static double? Average(IEnumerable<double?> values)
    {
        var list = values.Where(v => v.HasValue).Select(v => v!.Value).ToList();
        return list.Count == 0 ? null : Math.Round(list.Average(), 1);
    }

    public static string NormalizeMode(string? mode) => MttrStartModes.IsValid(mode) ? mode! : MttrStartModes.EarliestOfDisclosedOrFound;

    public static string Describe(string mode, string policy = VerificationPolicies.RescanOrAdmin)
    {
        var start = mode switch
        {
            MttrStartModes.Found => "when a Muster scan first found the vulnerability in a repository",
            MttrStartModes.Disclosed => "the vulnerability's public disclosure date (the first scan date when unknown)",
            _ => "the earlier of public disclosure or first detection by a Muster scan"
        };
        var proof = policy switch
        {
            VerificationPolicies.AdminOnly => "once the security team confirms it",
            VerificationPolicies.RescanOnly => "once a later scan no longer detects it (mitigations need the security team to confirm)",
            _ => "once a later scan no longer detects it, or the security team confirms it"
        };
        return $"MTTR is measured from {start} to when the team marked the finding resolved. A fix only counts {proof}.";
    }

    /// <summary>First person action on a finding. Returns the record with AcknowledgedAt set the first time only.</summary>
    public static VulnerabilityFindingRecord Acknowledge(VulnerabilityFindingRecord f, string actor, DateTimeOffset now) =>
        f.AcknowledgedAt is null ? f with { AcknowledgedAt = now, AcknowledgedBy = actor } : f;
}
