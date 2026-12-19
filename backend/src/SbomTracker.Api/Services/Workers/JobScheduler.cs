using System.Diagnostics;
using Cronos;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;

namespace SbomTracker.Api.Services.Workers;

/// <summary>Validates cron expressions and time zones and computes next occurrences.</summary>
public static class CronSchedule
{
    /// <summary>Returns null when valid, else a user-facing error.</summary>
    public static string? Validate(string? cron, string? timeZone)
    {
        if (string.IsNullOrWhiteSpace(cron)) return "Schedule is required.";
        try { CronExpression.Parse(cron.Trim(), CronFormat.Standard); }
        catch (CronFormatException ex) { return $"Invalid cron expression: {ex.Message}"; }
        if (ResolveTimeZone(timeZone) is null) return $"Unknown time zone '{timeZone}'. Use an IANA name such as Australia/Sydney or UTC.";
        return null;
    }

    public static DateTimeOffset? Next(string cron, string timeZone, DateTimeOffset from)
    {
        var tz = ResolveTimeZone(timeZone) ?? TimeZoneInfo.Utc;
        var next = CronExpression.Parse(cron.Trim(), CronFormat.Standard).GetNextOccurrence(from.UtcDateTime, tz);
        return next is null ? null : new DateTimeOffset(next.Value, TimeSpan.Zero);
    }

    /// <summary>The next <paramref name="count"/> run times, shown in the UI so users see what a cron means.</summary>
    public static IReadOnlyList<DateTimeOffset> Preview(string cron, string timeZone, DateTimeOffset from, int count)
    {
        var list = new List<DateTimeOffset>(count);
        var cursor = from;
        for (var i = 0; i < count; i++)
        {
            var n = Next(cron, timeZone, cursor);
            if (n is null) break;
            list.Add(n.Value);
            cursor = n.Value;
        }
        return list;
    }

    public static TimeZoneInfo? ResolveTimeZone(string? id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Equals("UTC", StringComparison.OrdinalIgnoreCase)) return TimeZoneInfo.Utc;
        return TimeZoneInfo.TryFindSystemTimeZoneById(id.Trim(), out var tz) ? tz : null;
    }

    /// <summary>The smallest allowed gap between two runs, so a schedule can't hammer an external API.</summary>
    public static TimeSpan MinimumInterval(string jobType) => jobType switch
    {
        ScheduledJobTypes.FeedSync => TimeSpan.FromMinutes(15),
        ScheduledJobTypes.RepoPoll => TimeSpan.FromMinutes(5),
        _ => TimeSpan.FromMinutes(1)
    };

    public static string? ValidateMinimumInterval(string cron, string timeZone, string jobType)
    {
        var runs = Preview(cron, timeZone, DateTimeOffset.UtcNow, 6);
        var min = MinimumInterval(jobType);
        for (var i = 1; i < runs.Count; i++)
            if (runs[i] - runs[i - 1] < min)
                return $"This job can run at most every {min.TotalMinutes:0} minutes.";
        return null;
    }
}

/// <summary>
/// Built-in job scheduler for the standalone Docker deployment. Every recurring task is a row in scheduled_jobs that
/// an admin edits in Settings → Schedules (cron + time zone, enable/disable, run now). Runs are leased in PostgreSQL,
/// so several app replicas never run the same job at the same time, and every run is recorded in job_runs.
/// </summary>
public sealed class JobSchedulerService(
    ISbomStore store,
    PeriodicSyncWorkerService jobs,
    IOptions<WorkerOptions> workerOptions,
    ILogger<JobSchedulerService> logger) : BackgroundService
{
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(30);
    private readonly string _instanceId = Truncate($"{Environment.MachineName}:{Environment.ProcessId}:{Guid.NewGuid():N}", 64);

    private static string Truncate(string v, int max) => v.Length <= max ? v : v[..max];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!workerOptions.Value.EnableBackgroundWorkers) return;
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await SyncFeedJobsAsync(stoppingToken);
                foreach (var job in await store.ListScheduledJobsAsync(stoppingToken))
                {
                    if (stoppingToken.IsCancellationRequested) break;
                    // Give a new or re-enabled job its first slot instead of running it immediately.
                    if (job.IsEnabled && job.NextRunAt is null && !job.RunRequested)
                    {
                        await store.UpdateScheduledJobScheduleAsync(job.Key, job.CronExpression, job.TimeZone, true,
                            CronSchedule.Next(job.CronExpression, job.TimeZone, DateTimeOffset.UtcNow), job.UpdatedBy, stoppingToken);
                        continue;
                    }
                    var claimed = await store.TryClaimScheduledJobAsync(job.Key, _instanceId, DateTimeOffset.UtcNow, Lease, stoppingToken);
                    if (claimed is not null)
                        await RunClaimedAsync(claimed, stoppingToken);
                }
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "Scheduler tick failed.");
            }
            await Task.Delay(Tick, stoppingToken);
        }
    }

    /// <summary>Every threat-intel feed gets its own schedule row; deleted feeds lose theirs.</summary>
    private async Task SyncFeedJobsAsync(CancellationToken ct)
    {
        var feeds = await store.ListThreatIntelFeedsAsync(ct);
        var jobsByKey = (await store.ListScheduledJobsAsync(ct)).ToDictionary(j => j.Key);
        foreach (var f in feeds)
        {
            var key = $"feed:{f.ProviderKey}";
            if (jobsByKey.ContainsKey(key)) continue;
            await store.EnsureScheduledJobAsync(new ScheduledJobRecord(key, $"Fetch CVE data: {f.DisplayName}", ScheduledJobTypes.FeedSync,
                f.ProviderKey, "0 */6 * * *", "UTC", f.IsEnabled, null, null, null, null, null, false, "system", DateTimeOffset.UtcNow), ct);
        }
        var feedKeys = feeds.Select(f => $"feed:{f.ProviderKey}").ToHashSet();
        foreach (var orphan in jobsByKey.Values.Where(j => j.JobType == ScheduledJobTypes.FeedSync && !feedKeys.Contains(j.Key)))
            await store.DeleteScheduledJobAsync(orphan.Key, ct);
    }

    public async Task RunClaimedAsync(ScheduledJobRecord job, CancellationToken ct)
    {
        var trigger = job.RunRequested ? "Manual" : "Schedule";
        var runId = await store.StartJobRunAsync(job.Key, trigger, job.RunRequested ? job.UpdatedBy : "scheduler", ct);
        var sw = Stopwatch.StartNew();
        string status = "Succeeded";
        string? message;
        try
        {
            message = await jobs.ExecuteJobAsync(job, ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            status = "Failed";
            message = System.Text.RegularExpressions.Regex.Replace(ex.Message, @"(https?://)[^/\s@]+@", "$1[REDACTED]@");
            logger.LogWarning(ex, "Scheduled job {Job} failed.", job.Key);
        }

        // A manual run of a disabled job keeps it disabled (no next slot).
        var next = job.IsEnabled ? CronSchedule.Next(job.CronExpression, job.TimeZone, DateTimeOffset.UtcNow) : null;
        await store.CompleteJobRunAsync(runId, job.Key, status, message, (int)Math.Min(int.MaxValue, sw.ElapsedMilliseconds), next, CancellationToken.None);
    }
}
