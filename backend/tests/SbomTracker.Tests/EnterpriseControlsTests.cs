using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Services.Audit;
using SbomTracker.Api.Services.Reports;
using SbomTracker.Api.Services.Siem;
using Xunit;

namespace SbomTracker.Tests;

public sealed class EnterpriseControlsTests
{
    private static readonly MethodInfo CreateServer =
        typeof(ApiIntegrationAndRbacTests).GetMethod("CreateTestServerAsync", BindingFlags.NonPublic | BindingFlags.Static)!;

    private static async Task<(WebApplication App, HttpClient Client, InMemorySbomStore Store)> Server() =>
        await (Task<(WebApplication, HttpClient, InMemorySbomStore)>)CreateServer.Invoke(null, null)!;

    private const string AdminGroup = "00000000-0000-0000-0000-000000000001";
    private const string AnalystGroup = "00000000-0000-0000-0000-000000000002";
    private const string PlatformLeadGroup = "00000000-0000-0000-0000-000000000010";
    private const string PaymentsMemberGroup = "00000000-0000-0000-0000-000000000020";

    private static async Task<string> Session(WebApplication app, string oid, string group)
    {
        var (token, _) = await app.Services.GetRequiredService<AuthSessionService>().CreateUserSessionAsync(oid, $"{oid}@x", oid, [group]);
        return token;
    }

    private static HttpRequestMessage Req(HttpMethod m, string url, string token, object? body = null)
    {
        var r = new HttpRequestMessage(m, url);
        if (body is not null) r.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    private static AuditChainService Chain(InMemorySbomStore store) =>
        new(store, new EnvelopeSecretProtector(
            new MasterKeyKekProvider(Microsoft.Extensions.Options.Options.Create(new SbomTracker.Api.Configuration.CryptoOptions()),
                new TestEnv(), NullLogger<MasterKeyKekProvider>.Instance)),
            NullLogger<AuditChainService>.Instance);

    private sealed class TestEnv : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Testing";
        public string ApplicationName { get; set; } = "tests";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    // ---------------- 1. Hash-chained audit log ----------------

    [Fact]
    public void AuditHash_IsDeterministic_AndCoversEveryField()
    {
        var at = new DateTimeOffset(2026, 12, 20, 1, 2, 3, TimeSpan.Zero).AddTicks(1234560);
        var actor = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var h = AuditChain.ComputeHash(AuditChain.Genesis, 7, at, actor, "a@x", "Act", "Finding", "f1", "{\"k\":1}");
        Assert.Equal(h, AuditChain.ComputeHash(AuditChain.Genesis, 7, at, actor, "a@x", "Act", "Finding", "f1", "{\"k\":1}"));
        Assert.Matches("^[0-9a-f]{64}$", h);
        Assert.NotEqual(h, AuditChain.ComputeHash(AuditChain.Genesis, 8, at, actor, "a@x", "Act", "Finding", "f1", "{\"k\":1}"));
        Assert.NotEqual(h, AuditChain.ComputeHash(AuditChain.Genesis, 7, at.AddTicks(10), actor, "a@x", "Act", "Finding", "f1", "{\"k\":1}"));
        Assert.NotEqual(h, AuditChain.ComputeHash(AuditChain.Genesis, 7, at, null, "a@x", "Act", "Finding", "f1", "{\"k\":1}"));
        Assert.NotEqual(h, AuditChain.ComputeHash(AuditChain.Genesis, 7, at, actor, "a@x", "Act", "Finding", "f1", "{\"k\":2}"));
        // Length-prefixing: moving characters between fields changes the hash.
        Assert.NotEqual(AuditChain.ComputeHash(AuditChain.Genesis, 7, at, null, "ab", "c", "e", "i", "{}"),
                        AuditChain.ComputeHash(AuditChain.Genesis, 7, at, null, "a", "bc", "e", "i", "{}"));
        Assert.Equal("2026-12-20T01:02:03.123456Z", AuditChain.FormatTimestamp(at));
    }

    [Fact]
    public async Task AuditChain_DetectsEdits_Deletions_AndForgedCheckpoints()
    {
        var store = new InMemorySbomStore();
        for (var i = 0; i < 10; i++) await store.AddAuditLogAsync(null, "a@x", "Act" + i, "Finding", "f" + i, $"{{\"n\":{i}}}");
        var chain = Chain(store);

        var ok = await chain.VerifyAsync();
        Assert.True(ok.Valid);
        Assert.Equal(10, ok.EntriesChecked);

        var cp = await chain.CreateCheckpointAsync();
        Assert.NotNull(cp);
        Assert.True((await chain.VerifyAsync()).Valid);

        // Someone edits an entry's details in the database.
        store.TamperAuditEntry(4, e => e with { DetailsJson = "{\"n\":999}" });
        var edited = await chain.VerifyAsync();
        Assert.False(edited.Valid);
        Assert.Equal(4, edited.BrokenAtEntryId);
        Assert.Contains("changed", edited.Problem);
        store.TamperAuditEntry(4, e => e with { DetailsJson = "{\"n\":3}" });
        Assert.True((await chain.VerifyAsync()).Valid);

        // ...and recomputes that entry's hash: the next entry no longer links to it.
        store.TamperAuditEntry(4, e => e with { DetailsJson = "{\"n\":999}", EntryHash = AuditChain.ComputeHash(e with { DetailsJson = "{\"n\":999}" }, e.PrevHash!) });
        var rehashed = await chain.VerifyAsync();
        Assert.False(rehashed.Valid);
        Assert.Equal(5, rehashed.BrokenAtEntryId);
    }

    [Fact]
    public async Task AuditChain_DeletingTheTail_IsCaughtByTheCheckpoint()
    {
        var store = new InMemorySbomStore();
        for (var i = 0; i < 5; i++) await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x", "{}");
        var chain = Chain(store);
        await chain.CreateCheckpointAsync(); // signs entry 5, then writes the announcement as entry 6
        // Deleting the newest entries (including the announcement) leaves a valid-looking shorter chain 1..4;
        // only the signed checkpoint, which vouches for entry 5, reveals it.
        store.DeleteAuditEntry(6);
        store.DeleteAuditEntry(5);
        var r = await chain.VerifyAsync();
        Assert.False(r.Valid);
        Assert.Contains("deleted", r.Problem);
    }

    [Fact]
    public async Task Checkpoints_CannotBeDeleted_Forged_OrResignedWithANewKey()
    {
        var store = new InMemorySbomStore();
        for (var i = 0; i < 3; i++) await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x", "{}");
        var chain = Chain(store);
        var cp1 = (await chain.CreateCheckpointAsync())!;
        await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x", "{}");
        var cp2 = (await chain.CreateCheckpointAsync())!;
        Assert.True((await chain.VerifyAsync()).Valid);
        // Each checkpoint is announced in the chain itself.
        Assert.Equal(2, (await store.SearchAuditLogsAsync(new AuditLogQuery(Action: AuditChainService.CheckpointAction))).Count);

        // Deleting every checkpoint is caught by the announcements in the chain.
        var noCheckpoints = new InMemorySbomStore();
        foreach (var e in await store.ReadAuditChainAsync(0, 100))
            await noCheckpoints.AddAuditLogAsync(e.ActorId, e.ActorEmail, e.Action, e.EntityType, e.EntityId, e.DetailsJson);
        var r = await Chain(noCheckpoints).VerifyAsync();
        Assert.False(r.Valid);
        Assert.Contains("checkpoints were deleted", r.Problem);

        // A checkpoint signed with a made-up key id is rejected rather than skipped.
        await store.AddAuditCheckpointAsync(cp2 with { Id = 0, KeyId = "attacker", Signature = new string('a', 64) });
        Assert.Contains("unknown key", (await chain.VerifyAsync()).Problem);

        // Removing the signing key does not make verification mint a new one.
        var keyless = new InMemorySbomStore();
        for (var i = 0; i < 2; i++) await keyless.AddAuditLogAsync(null, "a@x", "Act", "X", "x", "{}");
        await Chain(keyless).CreateCheckpointAsync();
        await keyless.SetAppSettingAsync("audit.checkpoint_key", "", "attacker");
        var k = await Chain(keyless).VerifyAsync();
        Assert.False(k.Valid);
        Assert.Contains("signing key is missing", k.Problem);
        Assert.Equal(cp1.Id + 1, cp2.Id);
    }

    [Fact]
    public async Task AuditApi_PagesFiltersExportsAndVerifies_AnalystCannotCheckpoint()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var admin = await Session(app, "adm", AdminGroup);
        var analyst = await Session(app, "ana", AnalystGroup);
        var member = await Session(app, "mem", PaymentsMemberGroup);
        for (var i = 0; i < 30; i++) await store.AddAuditLogAsync(null, "bulk@x", "BulkAct", "Thing", "t" + i, "{}");

        var page = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs?action=BulkAct&limit=20", analyst)))
            .Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(20, page.GetProperty("items").GetArrayLength());
        var next = page.GetProperty("nextBeforeId").GetInt64();
        var page2 = await (await client.SendAsync(Req(HttpMethod.Get, $"/api/admin/audit-logs?action=BulkAct&limit=20&beforeId={next}", analyst)))
            .Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(10, page2.GetProperty("items").GetArrayLength());
        Assert.Equal(JsonValueKind.Null, page2.GetProperty("nextBeforeId").ValueKind);
        Assert.Matches("^[0-9a-f]{64}$", page.GetProperty("items")[0].GetProperty("entryHash").GetString());

        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs", member))).StatusCode);

        var verify = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs/verify", analyst))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(verify.GetProperty("valid").GetBoolean());

        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/audit-logs/checkpoint", analyst))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/audit-logs/checkpoint", admin))).StatusCode);

        var csv = await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs/export?format=csv&action=BulkAct", admin));
        var text = await csv.Content.ReadAsStringAsync();
        Assert.StartsWith("id,created_at,actor_email", text);
        Assert.Equal(31, text.Trim().Split('\n').Length);
        var jsonl = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs/export?format=jsonl&action=BulkAct", admin))).Content.ReadAsStringAsync();
        Assert.Equal(30, jsonl.Trim().Split('\n').Length);
        // The export itself is audited.
        Assert.Contains((await store.SearchAuditLogsAsync(new AuditLogQuery(Action: "AuditLogExported"))), e => e.ActorEmail == "adm@x");
    }

    // ---------------- 2. SIEM ----------------

    [Fact]
    public void SiemPayloads_SentinelSplunkWebhook_CarryHashesAndParseDetails()
    {
        var e = new AuditLogRecord(42, null, "a@x", "FindingTriaged", "Finding", "f1", "{\"to\":\"Resolved\"}",
            new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero), "aa", "bb");
        using var sentinel = JsonDocument.Parse(SiemPayloads.SentinelBody([e]));
        var row = sentinel.RootElement[0];
        Assert.Equal(42, row.GetProperty("EventId").GetInt64());
        Assert.Equal("Resolved", row.GetProperty("Details").GetProperty("to").GetString());
        Assert.Equal("bb", row.GetProperty("EntryHash").GetString());
        Assert.Equal("aa", row.GetProperty("PrevHash").GetString());
        Assert.StartsWith("2026-12-20T00:00:00", row.GetProperty("TimeGenerated").GetString());

        var hec = SiemPayloads.SplunkBody([e, e with { Id = 43 }], "security", null).Trim().Split('\n');
        Assert.Equal(2, hec.Length);
        using var h0 = JsonDocument.Parse(hec[0]);
        Assert.Equal("security", h0.RootElement.GetProperty("index").GetString());
        Assert.Equal("muster:audit", h0.RootElement.GetProperty("sourcetype").GetString());
        Assert.Equal("FindingTriaged", h0.RootElement.GetProperty("event").GetProperty("action").GetString());

        var body = SiemPayloads.WebhookBody([e]);
        var sig = SiemPayloads.Sign("0123456789abcdef", "1700000000", body);
        Assert.Equal(sig, SiemPayloads.Sign("0123456789abcdef", "1700000000", body));
        Assert.NotEqual(sig, SiemPayloads.Sign("0123456789abcdef", "1700000001", body));
    }

    [Fact]
    public void SiemErrors_NeverContainTokens()
    {
        var msg = SiemForwarder.Redact("401 Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij and Splunk 12345678-aaaa-bbbb-cccc-1234567890ab https://user:pw@host/x");
        Assert.DoesNotContain("eyJ", msg);
        Assert.DoesNotContain("12345678-aaaa", msg);
        Assert.DoesNotContain("user:pw", msg);
    }

    [Theory]
    [InlineData("Sentinel", "https://muster-abc.australiaeast-1.ingest.monitor.azure.com", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, true)]
    [InlineData("Sentinel", "http://insecure.example", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, false)]
    [InlineData("Sentinel", "https://x.ingest.monitor.azure.com", "ManagedIdentity", "not-a-dcr", "Custom-MusterAudit", null, false)]
    [InlineData("Sentinel", "https://x.ingest.monitor.azure.com", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "MusterAudit", null, false)]
    [InlineData("Sentinel", "https://x.ingest.monitor.azure.com", "ClientSecret", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, false)]
    [InlineData("Sentinel", "https://x.ingest.monitor.azure.us", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, false)]
    [InlineData("Splunk", "https://splunk.example:8088/services/collector/event", "HecToken", null, null, "hec-token-value", true)]
    [InlineData("Splunk", "https://splunk.example:8088/", "HecToken", null, null, "hec-token-value", false)]
    [InlineData("Splunk", "https://splunk.example:8088/services/collector/event", "HecToken", null, null, null, false)]
    [InlineData("Webhook", "https://hooks.example/muster", "HmacSecret", null, null, "short", false)]
    [InlineData("Webhook", "https://u:p@hooks.example/muster", "HmacSecret", null, null, "0123456789abcdef", false)]
    [InlineData("Webhook", "https://hooks.example/muster", "HmacSecret", null, null, "0123456789abcdef", true)]
    [InlineData("Webhook", "https://127.0.0.1/hook", "HmacSecret", null, null, "0123456789abcdef", false)]
    [InlineData("Webhook", "https://169.254.169.254/metadata", "HmacSecret", null, null, "0123456789abcdef", false)]
    [InlineData("Webhook", "https://[::1]/hook", "HmacSecret", null, null, "0123456789abcdef", false)]
    [InlineData("Webhook", "https://intranet/hook", "HmacSecret", null, null, "0123456789abcdef", false)]
    [InlineData("Splunk", "https://10.1.2.3:8088/services/collector/event", "HecToken", null, null, "hec-token-value", false)]
    [InlineData("Sentinel", "https://attacker.example", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, false)]
    [InlineData("Sentinel", "https://evil.ingest.monitor.azure.com.attacker.example", "ManagedIdentity", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, false)]
    public void SiemValidation(string kind, string url, string auth, string? dcr, string? stream, string? secret, bool valid)
    {
        var req = new UpsertSiemDestinationRequest("Dest", kind, url, auth, "Public", null, null, dcr, stream, null, null, secret, true);
        var err = SbomTracker.Api.Endpoints.EnterpriseEndpoints.ValidateSiem(req, null);
        if (valid) Assert.Null(err); else Assert.NotNull(err);
    }

    [Fact]
    public void SiemValidation_ChangingTheEndpoint_RequiresTheSecretAgain()
    {
        var existing = new SiemDestinationRecord(Guid.NewGuid(), "D", "Splunk", "https://splunk.example:8088/services/collector/event", "HecToken",
            "Public", null, null, null, null, null, null, "encrypted", true, 0, 0, null, null, "a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        var same = new UpsertSiemDestinationRequest("D", "Splunk", existing.EndpointUrl, "HecToken", null, null, null, null, null, null, null, null, true);
        Assert.Null(SbomTracker.Api.Endpoints.EnterpriseEndpoints.ValidateSiem(same, existing));
        var moved = same with { EndpointUrl = "https://attacker.example:8088/services/collector/event" };
        Assert.Contains("again", SbomTracker.Api.Endpoints.EnterpriseEndpoints.ValidateSiem(moved, existing));
    }

    [Theory]
    [InlineData("127.0.0.1", "203.0.113.9", null, "203.0.113.9")]                  // bundled nginx sets X-Real-IP
    [InlineData("127.0.0.1", null, "10.9.9.9, 198.51.100.7", "198.51.100.7")]       // spoofed leftmost entry ignored
    [InlineData("127.0.0.1", null, "198.51.100.7, 172.18.0.5", "198.51.100.7")]     // skip our own proxy hops
    [InlineData("198.51.100.20", "1.1.1.1", "1.1.1.1", "198.51.100.20")]            // untrusted peer: headers ignored
    public void ClientIp_IsNotSpoofable(string peer, string? realIp, string? xff, string expected)
    {
        var ctx = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(peer);
        if (realIp is not null) ctx.Request.Headers["X-Real-IP"] = realIp;
        if (xff is not null) ctx.Request.Headers["X-Forwarded-For"] = xff;
        Assert.Equal(expected, AuthSessionService.ClientIp(ctx));
    }

    [Fact]
    public void ManagedIdentity_UsesTheRightAudiencePerCloud()
    {
        Assert.Equal("https://monitor.azure.com", AzureMonitorTokenProvider.Audience("Public"));
        Assert.Equal("https://monitor.azure.us", AzureMonitorTokenProvider.Audience("USGovernment"));
        Assert.Equal("https://monitor.azure.cn", AzureMonitorTokenProvider.Audience("China"));
    }

    [Fact]
    public async Task ManagedIdentity_OnAzureVm_GetsTokenFromImds_ThenSentinelReceivesChainedEvents()
    {
        var handler = new FakeAzure();
        var factory = new FakeHttpClientFactory(handler);
        var tokens = new AzureMonitorTokenProvider(factory, NullLogger<AzureMonitorTokenProvider>.Instance);
        var store = new InMemorySbomStore();
        for (var i = 0; i < 3; i++) await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x" + i, "{}");
        var dest = await store.UpsertSiemDestinationAsync(new SiemDestinationRecord(Guid.NewGuid(), "Sentinel", SiemKinds.Sentinel,
            "https://muster-abc.australiaeast-1.ingest.monitor.azure.com", SiemAuthModes.ManagedIdentity, "Public", null,
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, null, "", true, 0, 0,
            null, null, "a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        var forwarder = new SiemForwarder(store, new PassthroughProtector(), factory, tokens, NullLogger<SiemForwarder>.Instance);

        var (sent, error) = await forwarder.ForwardAsync(dest, CancellationToken.None);
        Assert.Null(error);
        Assert.Equal(3, sent);

        // IMDS call: Metadata header, monitor audience, user-assigned client id; never sent through a proxy-able absolute redirect.
        var imds = Assert.Single(handler.Requests, r => r.Uri.Host == "169.254.169.254");
        Assert.Equal("true", imds.Headers["Metadata"]);
        Assert.Contains("resource=https%3A%2F%2Fmonitor.azure.com%2F", imds.Uri.Query);
        Assert.Contains("client_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", imds.Uri.Query);

        var upload = Assert.Single(handler.Requests, r => r.Uri.Host.EndsWith("ingest.monitor.azure.com"));
        Assert.Equal("/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-MusterAudit", upload.Uri.AbsolutePath);
        Assert.Contains("api-version=2023-01-01", upload.Uri.Query);
        Assert.Equal("Bearer imds-token", upload.Headers["Authorization"]);
        using var rows = JsonDocument.Parse(upload.Body);
        Assert.Equal(3, rows.RootElement.GetArrayLength());

        // Cursor advanced; a second run sends nothing; the cached token is reused.
        var after = (await store.GetSiemDestinationAsync(dest.Id))!;
        Assert.Equal(3, after.CursorAuditId);
        Assert.Equal(0, (await forwarder.ForwardAsync(after, CancellationToken.None)).Sent);
        await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x4", "{}");
        Assert.Equal(1, (await forwarder.ForwardAsync((await store.GetSiemDestinationAsync(dest.Id))!, CancellationToken.None)).Sent);
        Assert.Single(handler.Requests, r => r.Uri.Host == "169.254.169.254");
    }

    [Fact]
    public async Task Webhook_IsSignedOverTimestampAndBody_AndCarriesTheChain()
    {
        var handler = new FakeAzure();
        var factory = new FakeHttpClientFactory(handler);
        var store = new InMemorySbomStore();
        for (var i = 0; i < 2; i++) await store.AddAuditLogAsync(null, "a@x", "Act" + i, "X", "x", "{}");
        var dest = await store.UpsertSiemDestinationAsync(new SiemDestinationRecord(Guid.NewGuid(), "Hook", SiemKinds.Webhook,
            "https://hooks.example/muster", SiemAuthModes.HmacSecret, "Public", null, null, null, null, null, null,
            "0123456789abcdef-secret", true, 0, 0, null, null, "a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        var forwarder = new SiemForwarder(store, new PassthroughProtector(), factory,
            new AzureMonitorTokenProvider(factory, NullLogger<AzureMonitorTokenProvider>.Instance), NullLogger<SiemForwarder>.Instance);
        Assert.Equal(2, (await forwarder.ForwardAsync(dest, CancellationToken.None)).Sent);
        var req = Assert.Single(handler.Requests);
        var ts = req.Headers["X-Muster-Timestamp"];
        Assert.Equal("sha256=" + SiemPayloads.Sign("0123456789abcdef-secret", ts, req.Body), req.Headers["X-Muster-Signature"]);
        using var doc = JsonDocument.Parse(req.Body);
        var events = doc.RootElement.GetProperty("events");
        Assert.Equal(events[0].GetProperty("entryHash").GetString(), events[1].GetProperty("prevHash").GetString());
    }

    [Fact]
    public async Task SiemFailure_KeepsTheCursor_AndRecordsARedactedError()
    {
        var handler = new FakeAzure { UploadStatus = HttpStatusCode.Forbidden };
        var factory = new FakeHttpClientFactory(handler);
        var store = new InMemorySbomStore();
        await store.AddAuditLogAsync(null, "a@x", "Act", "X", "x", "{}");
        var dest = await store.UpsertSiemDestinationAsync(new SiemDestinationRecord(Guid.NewGuid(), "Sentinel", SiemKinds.Sentinel,
            "https://muster-abc.australiaeast-1.ingest.monitor.azure.com", SiemAuthModes.ManagedIdentity, "Public", null, null,
            "dcr-0123456789abcdef0123456789abcdef", "Custom-MusterAudit", null, null, "", true, 0, 0, null, null, "a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow));
        var forwarder = new SiemForwarder(store, new PassthroughProtector(), factory,
            new AzureMonitorTokenProvider(factory, NullLogger<AzureMonitorTokenProvider>.Instance), NullLogger<SiemForwarder>.Instance);
        var (sent, error) = await forwarder.ForwardAsync(dest, CancellationToken.None);
        Assert.Equal(0, sent);
        Assert.Contains("Monitoring Metrics Publisher", error);
        var after = (await store.GetSiemDestinationAsync(dest.Id))!;
        Assert.Equal(0, after.CursorAuditId);
        Assert.DoesNotContain("imds-token", after.LastError);
    }

    [Fact]
    public async Task SiemApi_ManagedIdentityNeedsNoSecret_SecretsNeverReturned_AnalystReadOnly()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var admin = await Session(app, "adm", AdminGroup);
        var analyst = await Session(app, "ana", AnalystGroup);
        await store.AddAuditLogAsync(null, "history@x", "Old", "X", "x", "{}");

        var body = new
        {
            name = "Sentinel prod", kind = "Sentinel", endpointUrl = "https://muster-abc.australiaeast-1.ingest.monitor.azure.com",
            authMode = "ManagedIdentity", azureCloud = "Public", dcrImmutableId = "dcr-0123456789abcdef0123456789abcdef",
            streamName = "Custom-MusterAudit", isEnabled = true
        };
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/siem-destinations", analyst, body))).StatusCode);
        var created = await client.SendAsync(Req(HttpMethod.Post, "/api/admin/siem-destinations", admin, body));
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        var dto = await created.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(dto.GetProperty("hasSecret").GetBoolean());
        // "Now" by default: existing history isn't replayed.
        Assert.True(dto.GetProperty("cursorAuditId").GetInt64() > 0);

        var splunk = await client.SendAsync(Req(HttpMethod.Post, "/api/admin/siem-destinations", admin, new
        {
            name = "Splunk", kind = "Splunk", endpointUrl = "https://splunk.example:8088/services/collector/event", authMode = "HecToken",
            secret = "hec-0000-secret-value", isEnabled = true, startFrom = "Beginning"
        }));
        var sdto = await splunk.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(sdto.GetProperty("hasSecret").GetBoolean());
        Assert.Equal(0, sdto.GetProperty("cursorAuditId").GetInt64());

        var list = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/siem-destinations", analyst))).Content.ReadAsStringAsync();
        Assert.DoesNotContain("hec-0000-secret-value", list);
        Assert.DoesNotContain("secretEncrypted", list, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(await store.SearchAuditLogsAsync(new AuditLogQuery(Action: "SiemDestinationCreated")), e => e.ActorEmail == "adm@x");
    }

    // ---------------- 3. Sessions ----------------

    [Fact]
    public async Task IdleSessions_AreSignedOut_AndConcurrentCapEvictsOldest()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var admin = await Session(app, "adm", AdminGroup);

        var policy = await client.SendAsync(Req(HttpMethod.Put, "/api/admin/session-policy", admin, new { idleTimeoutMinutes = 15, maxConcurrentSessions = 2 }));
        Assert.Equal(HttpStatusCode.OK, policy.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest,
            (await client.SendAsync(Req(HttpMethod.Put, "/api/admin/session-policy", admin, new { idleTimeoutMinutes = 2 }))).StatusCode);

        // Idle: a session unused for longer than the timeout no longer authenticates and is deleted.
        var idle = await Session(app, "idle-user", AnalystGroup);
        var idleSession = (await store.ListActiveSessionsAsync()).Single(s => s.User.EntraOid == "idle-user").Session;
        store.SetSessionLastSeen(idleSession.Id, DateTimeOffset.UtcNow.AddMinutes(-16));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", idle))).StatusCode);
        Assert.Null(await store.GetSessionByIdAsync(idleSession.Id));

        // Cap of 2: a third sign-in signs out the oldest.
        var s1 = await Session(app, "busy", AnalystGroup);
        await Task.Delay(5);
        var s2 = await Session(app, "busy", AnalystGroup);
        await Task.Delay(5);
        var s3 = await Session(app, "busy", AnalystGroup);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", s1))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", s2))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", s3))).StatusCode);
        Assert.Contains(await store.SearchAuditLogsAsync(new AuditLogQuery(Action: "SessionsEvicted")), e => e.ActorEmail == "busy@x");
    }

    [Fact]
    public async Task AdminCanListAndRevokeSessions_AndSignAUserOutEverywhere()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var admin = await Session(app, "adm", AdminGroup);
        var victimA = await Session(app, "victim", AnalystGroup);
        var victimB = await Session(app, "victim", AnalystGroup);

        var list = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/sessions", admin))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains(list.EnumerateArray(), s => s.GetProperty("isCurrent").GetBoolean() && s.GetProperty("email").GetString() == "adm@x");
        var victimRows = list.EnumerateArray().Where(s => s.GetProperty("email").GetString() == "victim@x").ToList();
        Assert.Equal(2, victimRows.Count);

        var revoke = await client.SendAsync(Req(HttpMethod.Delete, $"/api/admin/sessions/{victimRows[0].GetProperty("id").GetString()}", admin));
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        var userId = victimRows[0].GetProperty("userId").GetString();
        var all = await client.SendAsync(Req(HttpMethod.Post, $"/api/admin/users/{userId}/revoke-sessions", admin));
        Assert.Equal(HttpStatusCode.OK, all.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", victimA))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/dashboard", victimB))).StatusCode);
        Assert.Contains(await store.SearchAuditLogsAsync(new AuditLogQuery(Action: "UserSessionsRevoked")), e => e.ActorEmail == "adm@x");

        // Offboarding an admin revokes the API tokens they created.
        var adminRow = list.EnumerateArray().First(s => s.GetProperty("email").GetString() == "adm@x");
        var tok = await (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "offboard", role = "SecurityAnalyst", teamIds = Array.Empty<Guid>(), expiresInDays = 7 }))).Content.ReadFromJsonAsync<JsonElement>();
        var secret = tok.GetProperty("secret").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", secret))).StatusCode);
        await client.SendAsync(Req(HttpMethod.Post, $"/api/admin/users/{adminRow.GetProperty("userId").GetString()}/revoke-sessions", admin));
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", secret))).StatusCode);

        var analyst = await Session(app, "ana", AnalystGroup);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/sessions", analyst))).StatusCode);
    }

    // ---------------- 4. API tokens ----------------

    [Fact]
    public async Task ApiTokens_AreScoped_HashedOnly_BlockedFromAdmin_AndRevocable()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var admin = await Session(app, "adm", AdminGroup);

        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "ci", role = "SecurityAdmin", teamIds = Array.Empty<Guid>(), expiresInDays = 30 }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "ci", role = "TeamMember", teamIds = Array.Empty<Guid>(), expiresInDays = 30 }))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "ci", role = "ReadOnly", teamIds = Array.Empty<Guid>(), expiresInDays = 400 }))).StatusCode);

        var payments = (await store.ListTeamsAsync()).First(t => t.Name.Contains("Payments"));
        var resp = await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "payments-ci", role = "TeamMember", teamIds = new[] { payments.Id }, expiresInDays = 30 }));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var created = await resp.Content.ReadFromJsonAsync<JsonElement>();
        var secret = created.GetProperty("secret").GetString()!;
        Assert.StartsWith("mst_", secret);
        var id = created.GetProperty("token").GetProperty("id").GetString();

        // Stored as a hash only; the list never shows the secret.
        var listed = await (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/api-tokens", admin))).Content.ReadAsStringAsync();
        Assert.DoesNotContain(secret, listed);
        Assert.Contains(secret[..12], listed);

        // The token sees only its team's findings, can't use admin routes, and can't escalate.
        var findings = await (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", secret))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.All(findings.EnumerateArray(), f => Assert.Equal(payments.Id.ToString(), f.GetProperty("assignedTeamId").GetString()));
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/audit-logs", secret))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Get, "/api/admin/schedules", secret))).StatusCode);

        // Audit entries made with a token name the token.
        await client.SendAsync(Req(HttpMethod.Get, "/api/findings", secret));
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Req(HttpMethod.Post, $"/api/admin/api-tokens/{id}/revoke", admin))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", secret))).StatusCode);
        Assert.Contains(await store.SearchAuditLogsAsync(new AuditLogQuery(Action: "ApiTokenRevoked")), e => e.ActorEmail == "adm@x");

        // A ReadOnly token with no teams sees nothing, even though its creator holds a personal Lead grant on a project.
        var adminUser = (await store.ListUsersAsync()).Single(u => u.EntraOid == "adm");
        var anyRepo = (await store.ListRepositoriesAsync()).First();
        await store.CreateProjectAccessGrantAsync(new ProjectAccessGrantRecord(Guid.NewGuid(), anyRepo.OrgId, anyRepo.ProjectName, "User",
            adminUser.Id.ToString(), "adm", "Lead", "adm@x", DateTimeOffset.UtcNow));
        var ro = await (await client.SendAsync(Req(HttpMethod.Post, "/api/admin/api-tokens", admin,
            new { name = "ro-none", role = "ReadOnly", teamIds = Array.Empty<Guid>(), expiresInDays = 7 }))).Content.ReadFromJsonAsync<JsonElement>();
        var roFindings = await (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", ro.GetProperty("secret").GetString()!))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, roFindings.GetArrayLength());

        // A token sent alongside an admin's session cookie still acts as the token, not the admin.
        var both = new HttpRequestMessage(HttpMethod.Get, "/api/admin/audit-logs");
        both.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ro.GetProperty("secret").GetString());
        both.Headers.Add("Cookie", $"sbom_session={admin}");
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(both)).StatusCode);

        // Unknown mst_ tokens are rejected without falling back to session lookup.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(Req(HttpMethod.Get, "/api/findings", "mst_nope"))).StatusCode);
    }

    // ---------------- 5. VEX ----------------

    [Fact]
    public void Vex_StatusMapping_FollowsTriageAndVerification()
    {
        var f = Finding(FindingStatuses.Assigned);
        Assert.Equal("affected", VexExporter.OpenVexStatement(new(f, null)).Status);
        Assert.Equal("under_investigation", VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.New }, null)).Status);
        // Claimed but unverified fixes are NOT published as fixed.
        Assert.Equal("affected", VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.Resolved, VerificationState = VerificationStates.Pending }, null)).Status);
        Assert.Equal("fixed", VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.Resolved, VerificationState = VerificationStates.Verified }, null)).Status);
        var vex = new FindingVexRecord(f.Id, VexJustifications.VulnerableCodeNotInExecutePath, "Only the parser is used.", "lead@x", DateTimeOffset.UtcNow);
        var na = VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.FalsePositive }, vex));
        Assert.Equal("not_affected", na.Status);
        Assert.Equal(VexJustifications.VulnerableCodeNotInExecutePath, na.Justification);
        var risk = VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.AcceptedRisk, RiskAcceptanceReason = "Legacy", RiskExpiresAt = DateTimeOffset.UtcNow.AddDays(30) }, null));
        Assert.Equal("affected", risk.Status);
        Assert.Contains("Risk accepted", risk.Action);
        Assert.Equal(["will_not_fix"], VexExporter.CycloneDxAnalysis(new(f with { Status = FindingStatuses.AcceptedRisk }, null)).Response);
        Assert.Equal("code_not_reachable", VexExporter.CycloneDxAnalysis(new(f with { Status = FindingStatuses.FalsePositive }, vex)).Justification);
        Assert.Equal("false_positive", VexExporter.CycloneDxAnalysis(new(f with { Status = FindingStatuses.FalsePositive }, null)).State);
        // Accepted risk needs a justification to be published as not_affected; an impact statement alone isn't enough.
        var impactOnly = new FindingVexRecord(f.Id, null, "We think it's fine.", "lead@x", DateTimeOffset.UtcNow);
        Assert.Equal("affected", VexExporter.OpenVexStatement(new(f with { Status = FindingStatuses.AcceptedRisk }, impactOnly)).Status);
    }

    [Fact]
    public async Task VexStatement_IsClearedWhenTheStatusChanges()
    {
        var store = new InMemorySbomStore();
        await DemoSeed(store);
        var f = (await store.ListFindingsAsync()).First();
        await store.UpsertFindingVexAsync(new FindingVexRecord(f.Id, VexJustifications.ComponentNotPresent, null, "lead@x", DateTimeOffset.UtcNow));
        await store.UpdateFindingAsync(f with { UpdatedAt = DateTimeOffset.UtcNow }); // same status: kept
        Assert.NotNull(await store.GetFindingVexAsync(f.Id));
        await store.UpdateFindingAsync(f with { Status = FindingStatuses.AcceptedRisk });
        Assert.Null(await store.GetFindingVexAsync(f.Id));
    }

    private static Task DemoSeed(InMemorySbomStore store) =>
        SbomTracker.Api.Database.DemoDataSeeder.SeedIfEmptyAsync(store, NullLogger.Instance);

    [Fact]
    public void Vex_DocumentsMatchTheSpecShapes()
    {
        var repo = new RepositoryRecord(Guid.NewGuid(), Guid.NewGuid(), "1", "Proj", "api", "main", "https://dev.azure.com/o/p/_git/api", [], null, null, null, "", true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        var f = Finding(FindingStatuses.Assigned);
        using var open = JsonDocument.Parse(VexExporter.BuildOpenVex(repo, null, [new(f, null)], "Muster", DateTimeOffset.UtcNow));
        Assert.Equal("https://openvex.dev/ns/v0.2.0", open.RootElement.GetProperty("@context").GetString());
        var st = open.RootElement.GetProperty("statements")[0];
        Assert.Equal("CVE-2024-0001", st.GetProperty("vulnerability").GetProperty("name").GetString());
        Assert.Equal(f.PackagePurl, st.GetProperty("products")[0].GetProperty("subcomponents")[0].GetProperty("@id").GetString());
        Assert.True(st.TryGetProperty("action_statement", out _)); // affected requires an action statement

        using var cdx = JsonDocument.Parse(VexExporter.BuildCycloneDxVex(repo, null, [new(f, null)], DateTimeOffset.UtcNow));
        Assert.Equal("1.6", cdx.RootElement.GetProperty("specVersion").GetString());
        var v = cdx.RootElement.GetProperty("vulnerabilities")[0];
        Assert.Equal("exploitable", v.GetProperty("analysis").GetProperty("state").GetString());
        Assert.Equal(f.PackagePurl, v.GetProperty("affects")[0].GetProperty("ref").GetString());
        Assert.Equal("high", v.GetProperty("ratings")[0].GetProperty("severity").GetString());
    }

    [Fact]
    public async Task VexApi_LeadsAndSecurityCanPublish_MembersCannot_ExportIsScoped()
    {
        var (app, client, store) = await Server();
        await using var _ = app;
        var analyst = await Session(app, "ana", AnalystGroup);
        var member = await Session(app, "mem", PaymentsMemberGroup);
        var finding = (await store.ListFindingsAsync()).First();

        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(Req(HttpMethod.Put, $"/api/findings/{finding.Id}/vex", analyst,
            new { justification = "because", impactStatement = "x" }))).StatusCode);
        var ok = await client.SendAsync(Req(HttpMethod.Put, $"/api/findings/{finding.Id}/vex", analyst,
            new { justification = "vulnerable_code_not_in_execute_path", impactStatement = "Not reachable." }));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Req(HttpMethod.Put, $"/api/findings/{finding.Id}/vex", member,
            new { justification = "component_not_present" }))).StatusCode);

        var detail = await (await client.SendAsync(Req(HttpMethod.Get, $"/api/findings/{finding.Id}", analyst))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("vulnerable_code_not_in_execute_path", detail.GetProperty("vex").GetProperty("justification").GetString());

        var doc = await client.SendAsync(Req(HttpMethod.Get, $"/api/repositories/{finding.RepositoryId}/vex?format=openvex", analyst));
        Assert.Equal(HttpStatusCode.OK, doc.StatusCode);
        Assert.Contains("openvex.dev/ns/v0.2.0", await doc.Content.ReadAsStringAsync());
        var cdx = await client.SendAsync(Req(HttpMethod.Get, $"/api/repositories/{finding.RepositoryId}/vex?format=cyclonedx", analyst));
        Assert.Contains("\"specVersion\": \"1.6\"", await cdx.Content.ReadAsStringAsync());
    }

    // ---------------- helpers ----------------

    private static VulnerabilityFindingRecord Finding(string status) => new(
        Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), null, "CVE-2024-0001", "GHSA-xxxx", "Title", "Desc", "pkg:npm/lodash@4.17.20",
        "lodash", "4.17.20", "npm", "4.17.21", true, "High", 7.5, 0.1, 0.5, false, null, null, false, false, null, false, null, 50,
        status, null, null, null, null, null, null, DateTimeOffset.UtcNow.AddDays(-5), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);

    private sealed class PassthroughProtector : ISecretProtector
    {
        public Task<string> ProtectAsync(string plaintext, CancellationToken ct = default) => Task.FromResult(plaintext);
        public Task<string> UnprotectAsync(string ciphertextEnvelope, CancellationToken ct = default) => Task.FromResult(ciphertextEnvelope);
    }

    private sealed record Captured(Uri Uri, Dictionary<string, string> Headers, string Body);

    private sealed class FakeAzure : HttpMessageHandler
    {
        public List<Captured> Requests { get; } = [];
        public HttpStatusCode UploadStatus { get; set; } = HttpStatusCode.NoContent;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value));
            if (request.Headers.Authorization is { } auth) headers["Authorization"] = $"{auth.Scheme} {auth.Parameter}";
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            lock (Requests) Requests.Add(new Captured(request.RequestUri!, headers, body));
            if (request.RequestUri!.Host == "169.254.169.254")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{{\"access_token\":\"imds-token\",\"expires_in\":\"3599\",\"expires_on\":\"{DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()}\",\"token_type\":\"Bearer\"}}")
                };
            return new HttpResponseMessage(UploadStatus) { Content = new StringContent(UploadStatus == HttpStatusCode.NoContent ? "" : "{\"error\":{\"code\":\"OperationFailed\"}}") };
        }
    }

    private sealed class FakeHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }
}
