using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Functions;

/// <summary>
/// Serverless Azure Functions host for Muster:
/// - Timer-triggered Azure DevOps repo polling, SBOM scanning & threat-intel refresh
/// - Timer-triggered ACS Email nagging/escalation reminders (overdue SLAs & urgent KEVs)
/// - Timer-triggered Weekly Team Outstanding Remediation & MTTR Scorecard digests
/// - On-demand HTTP trigger for pipelines / Logic Apps
/// </summary>
public sealed class MusterFunctions(
    SqlMigrationRunner migrator,
    ISbomStore store,
    PeriodicSyncWorkerService poller,
    ScanWorkerService scanWorker,
    ScanJobQueue scanQueue,
    ThreatIntelEnrichmentService threatIntel,
    EmailEscalationService emailEscalation,
    ILogger<MusterFunctions> logger)
{
    [Function("ScheduledPollAndScan")]
    public async Task ScheduledPollAndScan(
        [TimerTrigger("%MUSTER_SCAN_CRON%")] TimerInfo timer,
        CancellationToken ct)
    {
        await migrator.RunMigrationsAsync(ct);
        var summary = await ExecutePollAndScanAsync(force: false, ct);
        logger.LogInformation("ScheduledPollAndScan completed: {Summary}", summary);
    }

    [Function("SendReminderEmails")]
    public async Task SendReminderEmails(
        [TimerTrigger("%MUSTER_NAG_CRON%")] TimerInfo timer,
        CancellationToken ct)
    {
        await migrator.RunMigrationsAsync(ct);
        var sent = await emailEscalation.RunAutomatedNaggingCycleAsync(ct);
        logger.LogInformation("SendReminderEmails completed: {Count} ACS reminder email(s) dispatched.", sent);
    }

    [Function("SendWeeklySummaryReports")]
    public async Task SendWeeklySummaryReports(
        [TimerTrigger("%MUSTER_WEEKLY_CRON%")] TimerInfo timer,
        CancellationToken ct)
    {
        await migrator.RunMigrationsAsync(ct);
        var sent = await ExecuteWeeklyDigestsAsync(ct);
        logger.LogInformation("SendWeeklySummaryReports completed: {Count} team digest(s) sent.", sent);
    }

    [Function("RunMusterTaskHttp")]
    public async Task<HttpResponseData> RunMusterTaskHttp(
        [HttpTrigger(AuthorizationLevel.Function, "post", Route = "muster/run/{task}")] HttpRequestData req,
        string task,
        CancellationToken ct)
    {
        await migrator.RunMigrationsAsync(ct);
        var resp = req.CreateResponse(HttpStatusCode.OK);
        var result = task.ToLowerInvariant() switch
        {
            "scan" => await ExecutePollAndScanAsync(force: false, ct),
            "force-scan" => await ExecutePollAndScanAsync(force: true, ct),
            "reminders" => $"Dispatched {await emailEscalation.RunAutomatedNaggingCycleAsync(ct)} reminder email(s).",
            "weekly-digest" => $"Dispatched {await ExecuteWeeklyDigestsAsync(ct)} weekly team digest(s).",
            _ => "Unknown task. Use: scan, force-scan, reminders, weekly-digest."
        };
        await resp.WriteStringAsync(result, ct);
        return resp;
    }

    private async Task<string> ExecutePollAndScanAsync(bool force, CancellationToken ct)
    {
        var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).Where(o => o.IsEnabled).ToList();
        var totalQueued = 0;
        foreach (var org in orgs)
        {
            totalQueued += await poller.PollOrganisationAsync(org, force, "azure-function", ct);
        }

        var processed = 0;
        if (totalQueued > 0)
        {
            await foreach (var item in scanQueue.ReadAllAsync(ct))
            {
                await scanWorker.ProcessJobWithRetryAsync(item, ct);
                processed++;
                if (processed >= totalQueued) break;
            }
        }

        foreach (var feed in (await store.ListThreatIntelFeedsAsync(ct)).Where(f => f.IsEnabled))
        {
            try { await threatIntel.SyncFeedAsync(feed.ProviderKey, ct); }
            catch (Exception ex) { logger.LogWarning(ex, "Feed {Key} sync error.", feed.ProviderKey); }
        }

        return $"Polled {orgs.Count} org(s), completed {processed} scan(s).";
    }

    private async Task<int> ExecuteWeeklyDigestsAsync(CancellationToken ct)
    {
        var teams = await store.ListTeamsAsync(ct);
        var sent = 0;
        foreach (var team in teams)
        {
            var log = await emailEscalation.SendNudgeAsync(
                new SendEmailNudgeRequest(team.Id, null, null, "weekly-team-digest", null, null),
                "azure-function:weekly-digest", ct);
            if (log.Status == "Sent") sent++;
        }
        return sent;
    }
}
