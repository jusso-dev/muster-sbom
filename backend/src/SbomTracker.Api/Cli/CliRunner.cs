using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Serialization;
using SbomTracker.Api.Services.AzureDevOps;
using SbomTracker.Api.Services.Notifications;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Scanners;
using SbomTracker.Api.Services.ThreatIntel;
using SbomTracker.Api.Services.Ticketing;
using SbomTracker.Api.Services.Workers;

namespace SbomTracker.Api.Cli;

/// <summary>
/// Headless CLI / Console mode for running the .NET 11 Native AOT binary directly in Azure DevOps Pipelines
/// or scheduled automation (scanning workspaces, generating CycloneDX/SPDX/HTML/CSV, enforcing KEV gates,
/// and sending themed Azure Communication Services reminder/alert emails without needing a web server).
/// </summary>
public static class CliRunner
{
    public static bool IsCliInvocation(string[] args) =>
        args.Length > 0 && args[0].ToLowerInvariant() is "scan" or "send-email" or "send-reminders" or "poll-and-scan" or "help" or "--help" or "-h";

    public static async Task<int> RunAsync(string[] args, CancellationToken ct = default)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 0;
        }

        var cmd = args[0].ToLowerInvariant();
        if (cmd is "help" or "--help" or "-h")
        {
            PrintUsage();
            return 0;
        }

        if (cmd == "scan")
            return await RunStandaloneScanAsync(args[1..], ct);

        if (cmd == "send-email")
            return await RunStandaloneSendEmailAsync(args[1..], ct);

        if (cmd == "send-reminders")
            return await RunDatabaseRemindersAsync(args[1..], ct);

        if (cmd == "poll-and-scan")
            return await RunDatabasePollAndScanAsync(args[1..], ct);

        PrintUsage();
        return 1;
    }

    private static async Task<int> RunStandaloneScanAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseFlags(args);
        var path = Path.GetFullPath(opts.GetValueOrDefault("path") ?? Directory.GetCurrentDirectory());
        // Azure Pipelines (BUILD_*/SYSTEM_*) and GitHub Actions (GITHUB_*) are both detected automatically.
        var ghRepo = Environment.GetEnvironmentVariable("GITHUB_REPOSITORY"); // owner/name
        var ghOwner = ghRepo?.Split('/')[0];
        var ghName = ghRepo?.Split('/').ElementAtOrDefault(1);
        var repoName = opts.GetValueOrDefault("repo") ?? Environment.GetEnvironmentVariable("BUILD_REPOSITORY_NAME") ?? ghName ?? Path.GetFileName(path);
        var projectName = opts.GetValueOrDefault("project") ?? Environment.GetEnvironmentVariable("SYSTEM_TEAMPROJECT") ?? ghOwner ?? "Pipeline";
        var branch = opts.GetValueOrDefault("branch") ?? Environment.GetEnvironmentVariable("BUILD_SOURCEBRANCHNAME") ?? Environment.GetEnvironmentVariable("GITHUB_REF_NAME") ?? "main";
        var commitSha = opts.GetValueOrDefault("commit") ?? Environment.GetEnvironmentVariable("BUILD_SOURCEVERSION") ?? Environment.GetEnvironmentVariable("GITHUB_SHA") ?? "local";
        var teamName = opts.GetValueOrDefault("team") ?? projectName;

        var outCdx = opts.GetValueOrDefault("out-cdx") ?? "sbom.cdx.json";
        var outSpdx = opts.GetValueOrDefault("out-spdx") ?? "sbom.spdx.json";
        var outCsv = opts.GetValueOrDefault("out-csv") ?? "findings.csv";
        var outHtml = opts.GetValueOrDefault("out-html") ?? "sbom-summary.html";
        var failOnKev = opts.ContainsKey("fail-on-kev");
        var failOnSev = opts.GetValueOrDefault("fail-on-severity");
        var skipOnlineIntel = opts.ContainsKey("offline");

        Console.WriteLine($"[muster-cli] Scanning '{path}' ({projectName}/{repoName} @ {commitSha})...");

        var scannerOpts = Options.Create(new ScannerOptions());
        var builtIn = new BuiltInManifestSbomGenerator(scannerOpts);
        ISbomGenerator[] generators = [new SyftSbomGenerator(scannerOpts), new TrivySbomGenerator(scannerOpts), builtIn];
        IVulnerabilityScanner[] scanners = [new TrivyVulnerabilityScanner(scannerOpts), new OsvScannerVulnerabilityScanner(scannerOpts)];
        var orchestrator = new ScannerOrchestrator(generators, scanners, scannerOpts, NullLogger<ScannerOrchestrator>.Instance);

        var scanCtx = new SbomScanContext(path, repoName, projectName, branch, commitSha);
        var sbom = await orchestrator.GenerateSbomAsync(scanCtx, ct);
        var detected = (await orchestrator.ScanVulnerabilitiesAsync(new VulnScanContext(path, sbom.Components, sbom.CycloneDxJson), ct)).ToList();

        // Live CISA KEV + OSV + EPSS enrichment (no DB required!)
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("MusterCLI/1.0");
        var kevSet = new Dictionary<string, CisaKevEntry>(StringComparer.OrdinalIgnoreCase);
        var epssMap = new Dictionary<string, (double Score, double Pct)>(StringComparer.OrdinalIgnoreCase);

        var osvDates = new Dictionary<string, (DateTimeOffset? Published, DateTimeOffset? Modified)>(StringComparer.OrdinalIgnoreCase);

        if (!skipOnlineIntel)
        {
            // Query OSV batch API and hydrate individual vulnerability records for CVE aliases, severities, fixes & dates
            try
            {
                var purls = sbom.Components.Where(c => !string.IsNullOrWhiteSpace(c.Purl) && !c.Purl.StartsWith("pkg:generic/", StringComparison.OrdinalIgnoreCase)).Take(100).ToList();
                if (purls.Count > 0)
                {
                    var reqObj = new OsvBatchQueryRequest { Queries = purls.Select(c => new OsvQueryItem { Package = new OsvQueryPackage { Purl = c.Purl } }).ToList() };
                    var reqJson = JsonSerializer.Serialize(reqObj, AppJsonSerializerContext.Default.OsvBatchQueryRequest);
                    using var resp = await http.PostAsync("https://api.osv.dev/v1/querybatch", new StringContent(reqJson, System.Text.Encoding.UTF8, "application/json"), ct);
                    if (resp.IsSuccessStatusCode)
                    {
                        var parsed = JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(ct), AppJsonSerializerContext.Default.OsvBatchQueryResponse);
                        if (parsed?.Results is not null)
                        {
                            // Collect unique OSV IDs to hydrate full CVE aliases, severity, fixed versions & published dates
                            var uniqueIds = parsed.Results
                                .SelectMany(r => r.Vulns ?? [])
                                .Select(v => v.Id)
                                .Where(id => !string.IsNullOrWhiteSpace(id))
                                .Distinct(StringComparer.OrdinalIgnoreCase)
                                .Take(60)
                                .ToList();

                            var hydrated = new System.Collections.Concurrent.ConcurrentDictionary<string, OsvVuln>(StringComparer.OrdinalIgnoreCase);
                            using var gate = new SemaphoreSlim(12);
                            await Task.WhenAll(uniqueIds.Select(async id =>
                            {
                                await gate.WaitAsync(ct);
                                try
                                {
                                    using var vResp = await http.GetAsync($"https://api.osv.dev/v1/vulns/{Uri.EscapeDataString(id)}", ct);
                                    if (vResp.IsSuccessStatusCode)
                                    {
                                        var full = JsonSerializer.Deserialize(await vResp.Content.ReadAsStringAsync(ct), AppJsonSerializerContext.Default.OsvVuln);
                                        if (full is not null) hydrated[id] = full;
                                    }
                                }
                                catch { /* non-fatal per-advisory hydration failure */ }
                                finally { gate.Release(); }
                            }));

                            for (var i = 0; i < parsed.Results.Count && i < purls.Count; i++)
                            {
                                var comp = purls[i];
                                foreach (var stub in parsed.Results[i].Vulns ?? [])
                                {
                                    var v = hydrated.GetValueOrDefault(stub.Id, stub);
                                    var cve = v.Aliases?.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) ?? v.Id;
                                    if (detected.Any(d => d.CveId.Equals(cve, StringComparison.OrdinalIgnoreCase) && d.PackagePurl.Equals(comp.Purl, StringComparison.OrdinalIgnoreCase)))
                                        continue;
                                    var fix = v.Affected?.SelectMany(a => a.Ranges ?? []).SelectMany(r => r.Events ?? []).FirstOrDefault(e => !string.IsNullOrWhiteSpace(e.Fixed))?.Fixed ?? "";
                                    var dbSev = v.DatabaseSpecific?.Severity;
                                    var normSev = !string.IsNullOrWhiteSpace(dbSev)
                                        ? (dbSev.Equals("MODERATE", StringComparison.OrdinalIgnoreCase) ? SeverityLevels.Medium : SeverityLevels.Normalize(dbSev))
                                        : SeverityLevels.High;
                                    var cvss = normSev switch
                                    {
                                        SeverityLevels.Critical => 9.5,
                                        SeverityLevels.High => 7.5,
                                        SeverityLevels.Medium => 5.5,
                                        SeverityLevels.Low => 3.1,
                                        _ => 5.0
                                    };
                                    DateTimeOffset? pub = DateTimeOffset.TryParse(v.Published, out var pDt) ? pDt.ToUniversalTime() : null;
                                    DateTimeOffset? mod = DateTimeOffset.TryParse(v.Modified, out var mDt) ? mDt.ToUniversalTime() : null;
                                    osvDates[cve] = (pub, mod);
                                    detected.Add(new DetectedVulnerability(cve, v.Id, v.Summary ?? cve, v.Details ?? "", comp.Purl, comp.Name, comp.Version, comp.Ecosystem, fix, normSev, cvss));
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine($"[muster-cli] OSV enrichment skipped: {ex.Message}"); }

            // Fetch CISA KEV catalog
            try
            {
                var kevJson = await http.GetStringAsync("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", ct);
                var catalog = JsonSerializer.Deserialize(kevJson, AppJsonSerializerContext.Default.CisaKevCatalog);
                foreach (var v in catalog?.Vulnerabilities ?? [])
                    if (!string.IsNullOrWhiteSpace(v.CveId)) kevSet[v.CveId.Trim()] = v;
            }
            catch (Exception ex) { Console.WriteLine($"[muster-cli] CISA KEV lookup skipped: {ex.Message}"); }

            // Fetch FIRST EPSS scores for discovered CVEs
            try
            {
                var cves = detected.Select(d => d.CveId).Where(c => c.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)).Distinct().Take(80).ToList();
                if (cves.Count > 0)
                {
                    var epssJson = await http.GetStringAsync($"https://api.first.org/data/v1/epss?cve={Uri.EscapeDataString(string.Join(",", cves))}", ct);
                    var epssResp = JsonSerializer.Deserialize(epssJson, AppJsonSerializerContext.Default.EpssApiResponse);
                    foreach (var item in epssResp?.Data ?? [])
                    {
                        double.TryParse(item.Epss, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var s);
                        double.TryParse(item.Percentile, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var p);
                        epssMap[item.Cve] = (s, p);
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine($"[muster-cli] EPSS lookup skipped: {ex.Message}"); }
        }

        // Build enriched findings records
        var fakeRepoId = Guid.NewGuid();
        var fakeSnapId = Guid.NewGuid();
        var compByPurl = sbom.Components.GroupBy(c => c.Purl, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var nowUtc = DateTimeOffset.UtcNow;
        var findings = detected.Select(d =>
        {
            var isKev = kevSet.TryGetValue(d.CveId, out var kevEntry);
            var ransomware = isKev && string.Equals(kevEntry?.KnownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase);
            var sev = isKev ? SeverityLevels.Critical : SeverityLevels.Normalize(d.Severity);
            var (epss, pct) = epssMap.TryGetValue(d.CveId, out var ep) ? ep : (0.0, 0.0);
            var isDirect = compByPurl.TryGetValue(d.PackagePurl, out var comp) && comp.IsDirect;
            var score = PriorityScoringEngine.ComputeBreakdown(sev, d.CvssScore, isKev, ransomware, false, false, epss, isDirect).TotalScore;
            var firstSeen = osvDates.TryGetValue(d.CveId, out var dtPair) && dtPair.Published.HasValue ? dtPair.Published.Value : nowUtc;
            return new VulnerabilityFindingRecord(
                Guid.NewGuid(), fakeRepoId, fakeSnapId, null, d.CveId, d.AdvisoryId, d.Title, d.Description,
                d.PackagePurl, d.PackageName, d.PackageVersion, d.Ecosystem, d.FixedVersion, isDirect,
                sev, d.CvssScore, epss, pct, isKev, null, null, ransomware, false, null, false, null,
                score, FindingStatuses.New, null, null, PriorityScoringEngine.ComputeSlaDueAt(sev, isKev, null),
                null, null, null, firstSeen, nowUtc, nowUtc);
        }).OrderByDescending(f => f.PriorityScore).ToList();

        // Write artifacts
        await File.WriteAllTextAsync(outCdx, sbom.CycloneDxJson, ct);
        await File.WriteAllTextAsync(outSpdx, sbom.SpdxJson, ct);
        await File.WriteAllTextAsync(outCsv, ReportExporter.BuildFindingsCsv(findings), ct);

        var compRecords = sbom.Components.Select(c => new SbomComponentRecord(Guid.NewGuid(), fakeSnapId, c.Purl, c.Name, c.Version, c.Ecosystem, c.IsDirect, c.License, c.ManifestPath, c.Sha256)).ToList();
        var repoRec = new RepositoryRecord(fakeRepoId, Guid.Empty, repoName, projectName, repoName, branch, "", [], null, commitSha, DateTimeOffset.UtcNow, "Succeeded", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        var snapRec = new SbomSnapshotRecord(fakeSnapId, fakeRepoId, null, commitSha, branch, sbom.ScannerName, compRecords.Count, sbom.Components.Select(c => c.Ecosystem).Distinct().ToList(), sbom.CycloneDxJson, sbom.SpdxJson, DateTimeOffset.UtcNow);
        await File.WriteAllTextAsync(outHtml, ReportExporter.BuildPrintableHtmlSummary($"Muster Pipeline SBOM — {projectName}/{repoName}", repoRec, snapRec, null, compRecords, findings), ct);

        var kevCount = findings.Count(f => f.IsKev);
        var critCount = findings.Count(f => f.Severity == SeverityLevels.Critical);
        var highCount = findings.Count(f => f.Severity == SeverityLevels.High);
        Console.WriteLine($"[muster-cli] Discovered {sbom.Components.Count} components ({sbom.ScannerName}) and {findings.Count} findings (KEV={kevCount}, Critical={critCount}, High={highCount}).");
        Console.WriteLine($"[muster-cli] Wrote: {outCdx}, {outSpdx}, {outCsv}, {outHtml}");

        // Optional Azure Communication Services email dispatch straight from the pipeline!
        var acsConnStr = opts.GetValueOrDefault("acs-connection-string") ?? Environment.GetEnvironmentVariable("ACS_CONNECTION_STRING") ?? "";
        var acsSender = opts.GetValueOrDefault("acs-sender") ?? Environment.GetEnvironmentVariable("ACS_SENDER_ADDRESS") ?? "";
        var emailTo = opts.GetValueOrDefault("email-to") ?? Environment.GetEnvironmentVariable("MUSTER_EMAIL_TO") ?? "";
        var alwaysEmail = opts.ContainsKey("always-email");
        var waitEmail = opts.ContainsKey("wait-email");
        var failOnEmailError = opts.ContainsKey("fail-on-email-error");

        if (!string.IsNullOrWhiteSpace(acsConnStr) && !string.IsNullOrWhiteSpace(acsSender) && !string.IsNullOrWhiteSpace(emailTo) && (findings.Count > 0 || alwaysEmail))
        {
            var (ep, key) = AzureCommunicationEmailClient.ParseConnectionString(acsConnStr);
            var recipients = emailTo.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var firstRep = findings.Count > 0 ? findings.Min(f => f.FirstSeenAt).UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'") : nowUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'");
            var lastRep = nowUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'");
            var tpl = new EmailTemplateRecord(
                Guid.Empty, "pipeline-alert", "Pipeline SBOM Alert", kevCount > 0 ? "KevAlert" : "SlaNag",
                kevCount > 0
                    ? "[URGENT KEV] {{project_name}}/{{repo_name}}: {{kev_count}} KEV / {{open_count}} findings in pipeline"
                    : "[Muster Pipeline] {{project_name}}/{{repo_name}}: {{open_count}} findings detected",
                opts.GetValueOrDefault("template-title") ?? (kevCount > 0 ? "Pipeline KEV Security Alert" : "Pipeline SBOM Scan Summary"),
                "<p>Automated Azure DevOps pipeline scan for <strong>{{project_name}} / {{repo_name}}</strong> (<code>{{branch}}</code> @ <code>{{commit}}</code>) identified <strong>{{open_count}}</strong> vulnerability findings (<strong>{{kev_count}} CISA KEV</strong>).</p><ul><li><strong>Earliest Advisory / First Reported:</strong> {{first_reported}}</li><li><strong>Pipeline Scan (Last Reported):</strong> {{last_reported}}</li><li><strong>Target SLA Due:</strong> {{sla_due}}</li></ul>{{findings_table}}",
                opts.GetValueOrDefault("template-footer") ?? "Sent by Muster .NET 11 Native AOT CLI via Azure Communication Services",
                opts.GetValueOrDefault("primary-color") ?? (kevCount > 0 ? "#991B1B" : "#4F46E5"),
                opts.GetValueOrDefault("accent-color") ?? "#22D3EE",
                "#0F172A", "",
                opts.GetValueOrDefault("tone") ?? (kevCount > 0 ? "Urgent" : "Firm"),
                false, DateTimeOffset.UtcNow);

            var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["team_name"] = teamName,
                ["project_name"] = projectName,
                ["repo_name"] = repoName,
                ["branch"] = branch,
                ["commit"] = commitSha.Length > 8 ? commitSha[..8] : commitSha,
                ["open_count"] = findings.Count.ToString(),
                ["kev_count"] = kevCount.ToString(),
                ["overdue_count"] = "0",
                ["first_reported"] = firstRep,
                ["last_reported"] = lastRep,
                ["last_notified"] = lastRep,
                ["mttr_display"] = "N/A",
                ["nag_count"] = "1",
                ["sla_due"] = DateTimeOffset.UtcNow.AddDays(kevCount > 0 ? 7 : 14).ToString("yyyy-MM-dd"),
                ["portal_url"] = opts.GetValueOrDefault("portal-url") ?? ""
            };

            var (subj, html, plain) = EmailTemplateRenderer.Render(tpl, vars, findings);
            var acsClient = new AzureCommunicationEmailClient(new SimpleHttpClientFactory());
            var (ok, msgId, err) = await acsClient.SendAsync(ep, key, acsSender, recipients, subj, html, plain, ct);
            if (ok && waitEmail && !string.IsNullOrWhiteSpace(msgId))
            {
                var (wOk, status, wErr) = await acsClient.WaitForOperationAsync(ep, key, msgId, TimeSpan.FromSeconds(45), ct);
                Console.WriteLine($"[muster-cli] ACS email delivery status for {msgId}: {status}{(wErr is not null ? $" ({wErr})" : "")}");
                if (!wOk) { ok = false; err = wErr ?? status; }
            }
            else
            {
                Console.WriteLine(ok
                    ? $"[muster-cli] Sent ACS email to {string.Join(", ", recipients)} (Operation ID: {msgId})."
                    : $"[muster-cli] ACS email failed: {err}");
            }

            if (!ok && failOnEmailError)
            {
                Console.Error.WriteLine($"[muster-cli] Failing due to --fail-on-email-error: {err}");
                return 3;
            }
        }

        // Enforce pipeline quality gates
        if (failOnKev && kevCount > 0)
        {
            Console.Error.WriteLine($"[muster-cli] GATE FAILED: {kevCount} CISA KEV finding(s) detected (--fail-on-kev).");
            return 2;
        }
        if (!string.IsNullOrWhiteSpace(failOnSev))
        {
            var minRank = SeverityLevels.Rank(failOnSev);
            var breaching = findings.Count(f => SeverityLevels.Rank(f.Severity) >= minRank);
            if (breaching > 0)
            {
                Console.Error.WriteLine($"[muster-cli] GATE FAILED: {breaching} finding(s) at or above '{failOnSev}' severity.");
                return 2;
            }
        }

        return 0;
    }

    private static async Task<int> RunStandaloneSendEmailAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseFlags(args);
        var acsConnStr = opts.GetValueOrDefault("acs-connection-string") ?? Environment.GetEnvironmentVariable("ACS_CONNECTION_STRING") ?? "";
        var acsSender = opts.GetValueOrDefault("acs-sender") ?? Environment.GetEnvironmentVariable("ACS_SENDER_ADDRESS") ?? "";
        var emailTo = opts.GetValueOrDefault("to") ?? opts.GetValueOrDefault("email-to") ?? Environment.GetEnvironmentVariable("MUSTER_EMAIL_TO") ?? "";
        var subject = opts.GetValueOrDefault("subject") ?? "[Muster CLI] Azure Communication Services Verification";
        var title = opts.GetValueOrDefault("template-title") ?? "Muster Security Notification";
        var body = opts.GetValueOrDefault("body") ?? "<p>This is a live themed email sent directly from the standalone <strong>Muster .NET 11 Native AOT CLI</strong> using Azure Communication Services.</p>";
        var tone = opts.GetValueOrDefault("tone") ?? "Executive";
        var primaryColor = opts.GetValueOrDefault("primary-color") ?? "#4F46E5";
        var accentColor = opts.GetValueOrDefault("accent-color") ?? "#22D3EE";
        var waitEmail = opts.ContainsKey("wait-email");

        if (string.IsNullOrWhiteSpace(acsConnStr) || string.IsNullOrWhiteSpace(acsSender) || string.IsNullOrWhiteSpace(emailTo))
        {
            Console.Error.WriteLine("[muster-cli] Required: ACS_CONNECTION_STRING (or --acs-connection-string), ACS_SENDER_ADDRESS (or --acs-sender), and --to (or MUSTER_EMAIL_TO).");
            return 1;
        }

        var (ep, key) = AzureCommunicationEmailClient.ParseConnectionString(acsConnStr);
        var recipients = emailTo.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var tpl = new EmailTemplateRecord(
            Guid.Empty, "cli-direct", "CLI Direct Email", "Custom",
            subject, title, body,
            opts.GetValueOrDefault("template-footer") ?? "Sent by Muster .NET 11 Native AOT CLI via Azure Communication Services",
            primaryColor, accentColor, "#0F172A", "", tone, false, DateTimeOffset.UtcNow);

        var (subj, html, plain) = EmailTemplateRenderer.Render(tpl, new Dictionary<string, string>(), null);
        var acsClient = new AzureCommunicationEmailClient(new SimpleHttpClientFactory());
        var (ok, msgId, err) = await acsClient.SendAsync(ep, key, acsSender, recipients, subj, html, plain, ct);
        if (!ok)
        {
            Console.Error.WriteLine($"[muster-cli] ACS send failed: {err}");
            return 1;
        }

        Console.WriteLine($"[muster-cli] ACS email accepted (Operation ID: {msgId}) -> {string.Join(", ", recipients)}");
        if (waitEmail && !string.IsNullOrWhiteSpace(msgId))
        {
            var (wOk, status, wErr) = await acsClient.WaitForOperationAsync(ep, key, msgId, TimeSpan.FromSeconds(45), ct);
            Console.WriteLine($"[muster-cli] ACS delivery status: {status}{(wErr is not null ? $" ({wErr})" : "")}");
            return wOk ? 0 : 1;
        }
        return 0;
    }

    private static async Task<int> RunDatabaseRemindersAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseFlags(args);
        var weeklyDigest = opts.ContainsKey("weekly-digest");
        await using var host = BuildHeadlessHost();
        var migrator = host.Services.GetRequiredService<SqlMigrationRunner>();
        await migrator.RunMigrationsAsync(ct);

        var store = host.Services.GetRequiredService<ISbomStore>();
        var escalation = host.Services.GetRequiredService<EmailEscalationService>();

        if (weeklyDigest)
        {
            var teams = await store.ListTeamsAsync(ct);
            var sent = 0;
            foreach (var t in teams)
            {
                var log = await escalation.SendNudgeAsync(new SendEmailNudgeRequest(t.Id, null, null, "weekly-team-digest", null, null), "cli:weekly-digest", ct);
                Console.WriteLine($"[muster-cli] Weekly digest for {t.Name}: {log.Status} ({log.ErrorMessage ?? log.Recipients})");
                if (log.Status == "Sent") sent++;
            }
            Console.WriteLine($"[muster-cli] Weekly summary emails dispatched: {sent}/{teams.Count}");
            return 0;
        }

        var count = await escalation.RunAutomatedNaggingCycleAsync(ct);
        Console.WriteLine($"[muster-cli] Automated SLA/KEV reminder emails sent: {count}");
        return 0;
    }

    private static async Task<int> RunDatabasePollAndScanAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseFlags(args);
        var force = opts.ContainsKey("force");
        await using var host = BuildHeadlessHost();
        var migrator = host.Services.GetRequiredService<SqlMigrationRunner>();
        await migrator.RunMigrationsAsync(ct);

        var store = host.Services.GetRequiredService<ISbomStore>();
        var poller = host.Services.GetRequiredService<PeriodicSyncWorkerService>();
        var worker = host.Services.GetRequiredService<ScanWorkerService>();
        var queue = host.Services.GetRequiredService<ScanJobQueue>();

        var orgs = (await store.ListAzureDevOpsOrgsAsync(ct)).Where(o => o.IsEnabled).ToList();
        var totalQueued = 0;
        foreach (var org in orgs)
        {
            var queued = await poller.PollOrganisationAsync(org, force, "cli:poll-and-scan", ct);
            Console.WriteLine($"[muster-cli] Polled org '{org.Name}': queued {queued} scan(s).");
            totalQueued += queued;
        }

        // Drain queued jobs synchronously
        var processed = 0;
        await foreach (var req in queue.ReadAllAsync(ct))
        {
            await worker.ProcessJobWithRetryAsync(req, ct);
            processed++;
            if (processed >= totalQueued) break;
        }
        Console.WriteLine($"[muster-cli] Completed {processed} repository scan(s).");
        return 0;
    }

    private static WebApplication BuildHeadlessHost()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Services.Configure<AppOptions>(builder.Configuration.GetSection("App"));
        builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Auth"));
        builder.Services.Configure<CryptoOptions>(builder.Configuration.GetSection("Crypto"));
        builder.Services.Configure<ScannerOptions>(builder.Configuration.GetSection("Scanner"));
        builder.Services.Configure<WorkerOptions>(o => o.EnableBackgroundWorkers = false);

        builder.Services.AddHttpClient("azdo", c => c.Timeout = TimeSpan.FromSeconds(45));
        builder.Services.AddHttpClient("github", c => c.Timeout = TimeSpan.FromSeconds(45)).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        builder.Services.AddHttpClient("threatintel", c =>
        {
            c.Timeout = TimeSpan.FromSeconds(60);
            c.MaxResponseContentBufferSize = 200L * 1024 * 1024;
        });
        builder.Services.AddHttpClient("threatintel-keyed", c =>
        {
            c.Timeout = TimeSpan.FromSeconds(60);
            c.MaxResponseContentBufferSize = 200L * 1024 * 1024;
        }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        builder.Services.AddHttpClient("ticketing", c => c.Timeout = TimeSpan.FromSeconds(30));
        builder.Services.AddHttpClient("notifications", c => c.Timeout = TimeSpan.FromSeconds(20));

        var connStr = builder.Configuration.GetConnectionString("Postgres")
            ?? Environment.GetEnvironmentVariable("DATABASE_URL")
            ?? throw new InvalidOperationException("Set ConnectionStrings__Postgres or DATABASE_URL.");
        builder.Services.AddSingleton(_ => new NpgsqlDataSourceBuilder(connStr).Build());
        builder.Services.AddSingleton<SqlMigrationRunner>();
        builder.Services.AddSingleton<ISbomStore, PostgresSbomStore>();
        builder.Services.AddSingleton<IKekProvider, MasterKeyKekProvider>();
        builder.Services.AddSingleton<ISecretProtector, EnvelopeSecretProtector>();
        builder.Services.AddSingleton<SbomTracker.Api.Services.GitHub.GitHubSourceClient>();
        builder.Services.AddSingleton<AzureDevOpsClient>();
        builder.Services.AddSingleton<ISbomGenerator, SyftSbomGenerator>();
        builder.Services.AddSingleton<ISbomGenerator, TrivySbomGenerator>();
        builder.Services.AddSingleton<ISbomGenerator, BuiltInManifestSbomGenerator>();
        builder.Services.AddSingleton<LocalThreatIntelVulnerabilityScanner>();
        builder.Services.AddSingleton<IVulnerabilityScanner, TrivyVulnerabilityScanner>();
        builder.Services.AddSingleton<IVulnerabilityScanner, OsvScannerVulnerabilityScanner>();
        builder.Services.AddSingleton<IVulnerabilityScanner>(sp => sp.GetRequiredService<LocalThreatIntelVulnerabilityScanner>());
        builder.Services.AddSingleton<ScannerOrchestrator>();
        builder.Services.AddSingleton<IThreatIntelFeed, OsvThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, CisaKevThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, EpssThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, PwnWatchThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, CveNowThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, CustomJsonThreatIntelFeed>();
        builder.Services.AddSingleton<IThreatIntelFeed, ConfigurableJsonThreatIntelFeed>();
        builder.Services.AddSingleton<ThreatIntelEnrichmentService>();
        builder.Services.AddSingleton<ITicketingIntegration, ServiceNowTicketingIntegration>();
        builder.Services.AddSingleton<ITicketingIntegration, JiraTicketingIntegration>();
        builder.Services.AddSingleton<TicketingService>();
        builder.Services.AddSingleton<INotificationDispatcher, NotificationDispatcher>();
        builder.Services.AddSingleton<AzureCommunicationEmailClient>();
        builder.Services.AddSingleton<EmailEscalationService>();
        builder.Services.AddSingleton<ScanJobQueue>();
        builder.Services.AddSingleton<SbomTracker.Api.Services.Metrics.ResolutionVerificationService>();
        builder.Services.AddSingleton<ScanWorkerService>();
        builder.Services.AddSingleton<PeriodicSyncWorkerService>();
        return builder.Build();
    }

    private static Dictionary<string, string> ParseFlags(string[] args)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            var key = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                dict[key] = args[++i];
            }
            else
            {
                dict[key] = "true";
            }
        }
        return dict;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            Muster (.NET 11 Native AOT) — Standalone CLI & Azure DevOps Pipeline Runner

            Subcommands:
              muster scan --path <dir> [--repo <name>] [--project <name>] [--branch <name>] [--commit <sha>]
                          [--out-cdx sbom.cdx.json] [--out-spdx sbom.spdx.json]
                          [--out-csv findings.csv] [--out-html sbom-summary.html]
                          [--fail-on-kev] [--fail-on-severity Critical|High]
                          [--acs-connection-string <cs>] [--acs-sender <addr>]
                          [--email-to <a@b.com,c@d.com>] [--always-email] [--wait-email]
                          [--fail-on-email-error] [--tone Urgent|Firm|Friendly|Executive]
                          [--primary-color #hex] [--accent-color #hex] [--offline]

              muster send-email --to <a@b.com> [--subject <text>] [--body <html>]
                                [--tone Urgent|Firm|Friendly|Executive] [--wait-email]

              muster poll-and-scan [--force]
              muster send-reminders [--weekly-digest]
            """);
    }

    private sealed class SimpleHttpClientFactory : IHttpClientFactory
    {
        private static readonly HttpClient Shared = new() { Timeout = TimeSpan.FromSeconds(25) };
        public HttpClient CreateClient(string name) => Shared;
    }
}
