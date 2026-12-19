using System.Net;
using System.Text;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Services.Reports;

/// <summary>
/// Exports SBOM snapshots and team-assigned reports to CSV and print-ready HTML/PDF summary formats.
/// (CycloneDX JSON and SPDX JSON are served directly from snapshot payloads.)
/// </summary>
public static class ReportExporter
{
    public static string BuildComponentsCsv(IReadOnlyList<SbomComponentRecord> components)
    {
        var sb = new StringBuilder();
        sb.AppendLine("PURL,Name,Version,Ecosystem,Direct,License,ManifestPath");
        foreach (var c in components)
        {
            sb.Append(Csv(c.Purl)).Append(',')
              .Append(Csv(c.Name)).Append(',')
              .Append(Csv(c.Version)).Append(',')
              .Append(Csv(c.Ecosystem)).Append(',')
              .Append(c.IsDirect ? "Direct" : "Transitive").Append(',')
              .Append(Csv(c.License)).Append(',')
              .Append(Csv(c.ManifestPath)).AppendLine();
        }
        return sb.ToString();
    }

    public static string BuildFindingsCsv(IReadOnlyList<VulnerabilityFindingRecord> findings)
    {
        var sb = new StringBuilder();
        sb.AppendLine("CVE,Severity,PriorityScore,KEV,PwnWatch,CveNow,CVSS,EPSS,Package,Version,FixedVersion,Ecosystem,Direct,Status,FirstReported,LastReported,SlaDueAt");
        foreach (var f in findings)
        {
            sb.Append(Csv(f.CveId)).Append(',')
              .Append(Csv(f.Severity)).Append(',')
              .Append(f.PriorityScore).Append(',')
              .Append(f.IsKev ? "YES" : "NO").Append(',')
              .Append(f.PwnWatchActive ? "YES" : "NO").Append(',')
              .Append(f.CveNowActive ? "YES" : "NO").Append(',')
              .Append(f.CvssScore.ToString("0.0")).Append(',')
              .Append((f.EpssScore * 100).ToString("0.00") + "%").Append(',')
              .Append(Csv(f.PackageName)).Append(',')
              .Append(Csv(f.PackageVersion)).Append(',')
              .Append(Csv(f.FixedVersion)).Append(',')
              .Append(Csv(f.Ecosystem)).Append(',')
              .Append(f.IsDirect ? "Direct" : "Transitive").Append(',')
              .Append(Csv(f.Status)).Append(',')
              .Append(f.FirstSeenAt.UtcDateTime.ToString("yyyy-MM-dd")).Append(',')
              .Append(f.LastSeenAt.UtcDateTime.ToString("yyyy-MM-dd")).Append(',')
              .Append(f.SlaDueAt?.ToString("yyyy-MM-dd") ?? "").AppendLine();
        }
        return sb.ToString();
    }

    public static string BuildPrintableHtmlSummary(
        string title,
        RepositoryRecord repo,
        SbomSnapshotRecord snapshot,
        TeamRecord? team,
        IReadOnlyList<SbomComponentRecord> components,
        IReadOnlyList<VulnerabilityFindingRecord> findings,
        string? notes = null,
        DateTimeOffset? slaDueAt = null)
    {
        static string enc(string? s) => WebUtility.HtmlEncode(s) ?? string.Empty;
        var sb = new StringBuilder();
        sb.Append("""
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <title>
            """).Append(enc(title)).Append("""
              </title>
              <style>
                body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
                header { border-bottom: 2px solid #1e293b; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: baseline; }
                h1 { margin: 0; font-size: 22px; }
                .meta { font-size: 13px; color: #475569; margin-top: 6px; }
                .cards { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 20px; }
                .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
                .card .label { font-size: 11px; text-transform: uppercase; color: #64748b; }
                .card .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
                table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }
                th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; }
                th { background: #f1f5f9; font-weight: 600; }
                .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-weight: 600; font-size: 11px; }
                .Critical { background: #fee2e2; color: #991b1b; }
                .High { background: #ffedd5; color: #9a3412; }
                .Medium { background: #fef9c3; color: #854d0e; }
                .Low { background: #e0f2fe; color: #075985; }
                .kev { background: #7f1d1d; color: #fff; }
                @media print { body { margin: 12px; } .no-print { display: none; } }
              </style>
            </head>
            <body>
              <div class="no-print" style="margin-bottom:14px;">
                <button onclick="window.print()" style="padding:6px 14px;cursor:pointer;font-weight:600;">Print / Save as PDF</button>
              </div>
              <header>
                <div>
                  <h1>
            """).Append(enc(title)).Append("</h1>")
              .Append($"<div class=\"meta\">Repository: <strong>{enc(repo.ProjectName)}/{enc(repo.Name)}</strong> &middot; Branch: {enc(snapshot.Branch)} &middot; Commit: <code>{enc(snapshot.CommitSha)}</code>")
              .Append(team is not null ? $" &middot; Team: <strong>{enc(team.Name)}</strong>" : "")
              .Append(slaDueAt.HasValue ? $" &middot; SLA Due: <strong>{slaDueAt.Value:yyyy-MM-dd}</strong>" : "")
              .Append($"</div></div><div class=\"meta\">Generated {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm} UTC</div></header>");

        if (!string.IsNullOrWhiteSpace(notes))
            sb.Append($"<p style=\"background:#f8fafc;border-left:3px solid #4f46e5;padding:8px 12px;\"><strong>Notes:</strong> {enc(notes)}</p>");

        sb.Append($"""
            <div class="cards">
              <div class="card"><div class="label">Components</div><div class="val">{components.Count}</div></div>
              <div class="card"><div class="label">Total Findings</div><div class="val">{findings.Count}</div></div>
              <div class="card"><div class="label">CISA KEV</div><div class="val" style="color:#991b1b">{findings.Count(f => f.IsKev)}</div></div>
              <div class="card"><div class="label">Critical / High</div><div class="val">{findings.Count(f => f.Severity is "Critical" or "High")}</div></div>
              <div class="card"><div class="label">Active Exploits</div><div class="val">{findings.Count(f => f.PwnWatchActive || f.CveNowActive)}</div></div>
            </div>
            <h2>Vulnerability Findings</h2>
            <table>
              <thead><tr><th>Priority</th><th>CVE</th><th>Severity / Intel</th><th>Package</th><th>Fixed In</th><th>EPSS</th><th>Status</th><th>First Reported</th><th>Last Reported</th><th>SLA</th></tr></thead>
              <tbody>
            """);

        foreach (var f in findings.OrderByDescending(x => x.PriorityScore))
        {
            sb.Append("<tr>")
              .Append($"<td><strong>{f.PriorityScore}</strong></td>")
              .Append($"<td><code>{enc(f.CveId)}</code></td>")
              .Append($"<td><span class=\"badge {enc(f.Severity)}\">{enc(f.Severity)}</span>")
              .Append(f.IsKev ? " <span class=\"badge kev\">KEV</span>" : "")
              .Append(f.PwnWatchActive ? " <span class=\"badge Critical\">pwn.watch</span>" : "")
              .Append(f.CveNowActive ? " <span class=\"badge High\">cve.now</span>" : "")
              .Append("</td>")
              .Append($"<td>{enc(f.PackageName)}@{enc(f.PackageVersion)} <small>({enc(f.Ecosystem)})</small></td>")
              .Append($"<td>{enc(string.IsNullOrEmpty(f.FixedVersion) ? "—" : f.FixedVersion)}</td>")
              .Append($"<td>{(f.EpssScore * 100):0.1}%</td>")
              .Append($"<td>{enc(f.Status)}</td>")
              .Append($"<td>{f.FirstSeenAt.UtcDateTime:yyyy-MM-dd}</td>")
              .Append($"<td>{f.LastSeenAt.UtcDateTime:yyyy-MM-dd}</td>")
              .Append($"<td>{(f.SlaDueAt.HasValue ? f.SlaDueAt.Value.ToString("yyyy-MM-dd") : "—")}</td>")
              .Append("</tr>");
        }

        sb.Append("""
              </tbody>
            </table>
            <h2>SBOM Components (Top 100)</h2>
            <table>
              <thead><tr><th>Ecosystem</th><th>Name</th><th>Version</th><th>Scope</th><th>License</th><th>PURL</th></tr></thead>
              <tbody>
            """);

        foreach (var c in components.Take(100))
        {
            sb.Append($"<tr><td>{enc(c.Ecosystem)}</td><td>{enc(c.Name)}</td><td>{enc(c.Version)}</td><td>{(c.IsDirect ? "Direct" : "Transitive")}</td><td>{enc(c.License)}</td><td><code>{enc(c.Purl)}</code></td></tr>");
        }

        sb.Append("</tbody></table></body></html>");
        return sb.ToString();
    }

    public static string Csv(string? value)
    {
        var v = value ?? "";
        // Neutralise spreadsheet formula injection from repository-controlled fields (CWE-1236).
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            v = "'" + v;
        return v.Contains(',') || v.Contains('"') || v.Contains('\n') || v.Contains('\r')
            ? $"\"{v.Replace("\"", "\"\"")}\""
            : v;
    }
}
