using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Security.Saml;

namespace SbomTracker.Api.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        app.MapGet("/api/health", () => Results.Ok(new OperationStatusResponse("Healthy", "Muster API is running.")));

        var auth = app.MapGroup("/api/auth");

        auth.MapGet("/config", async (ISbomStore store, AuthSessionService sessionSvc, IOptions<AppOptions> appOpts, CancellationToken ct) =>
        {
            var saml = await store.GetSamlSettingsAsync(ct);
            var samlConfigured = !string.IsNullOrWhiteSpace(saml.IdpSsoUrl) && !string.IsNullOrWhiteSpace(saml.IdpSigningCertPem);
            var baseApi = appOpts.Value.ApiBaseUrl.TrimEnd('/');
            return Results.Ok(new AuthConfigResponse(
                samlConfigured,
                sessionSvc.IsDevModeActive,
                $"{baseApi}/api/auth/saml/login",
                $"{baseApi}/api/auth/saml/metadata",
                sessionSvc.IsDevModeActive ? AuthSessionService.GetDevPersonas() : []));
        });

        auth.MapGet("/me", (HttpContext ctx) =>
        {
            var user = ctx.GetCurrentUser();
            if (user is null)
                return ApiResults.Error(401, "Not authenticated.");

            return Results.Ok(new CurrentUserResponse(
                user.UserId, user.Email, user.DisplayName, user.Roles, user.TeamIds, user.EntraGroups));
        });

        auth.MapPost("/logout", async (HttpContext ctx, ISbomStore store, AuthSessionService sessionSvc, Saml2Service samlSvc, CancellationToken ct) =>
        {
            var user = ctx.GetCurrentUser();
            var token = sessionSvc.ExtractTokenFromRequest(ctx.Request);
            await sessionSvc.InvalidateSessionAsync(token, ct);
            sessionSvc.ClearSessionCookie(ctx.Response);

            string? sloUrl = null;
            if (user is not null && !string.IsNullOrWhiteSpace(user.SamlNameId))
            {
                var settings = await store.GetSamlSettingsAsync(ct);
                sloUrl = samlSvc.BuildLogoutRedirectUrl(settings, user.SamlNameId, user.SamlSessionIndex);
            }

            return Results.Ok(new OperationStatusResponse("SignedOut", sloUrl ?? "Local session terminated."));
        });

        // Gated Local Development Mode persona login — returns 404 when disabled or in Production
        auth.MapPost("/dev/login", async (DevLoginRequest req, HttpContext ctx, AuthSessionService sessionSvc, ISbomStore store, CancellationToken ct) =>
        {
            if (!sessionSvc.IsDevModeActive)
                return Results.NotFound(new ApiErrorResponse("Development login mode is disabled."));

            var persona = AuthSessionService.GetDevPersonas()
                .FirstOrDefault(p => p.Key.Equals(req.PersonaKey, StringComparison.OrdinalIgnoreCase));
            if (persona is null)
                return Results.BadRequest(new ApiErrorResponse("Unknown dev persona key."));

            var (rawToken, user) = await sessionSvc.CreateUserSessionAsync(
                $"dev-oid-{persona.Key}",
                persona.Email,
                persona.DisplayName,
                persona.EntraGroups,
                persona.Roles,
                ct: ct);

            sessionSvc.AppendSessionCookie(ctx.Response, rawToken);
            await store.AddAuditLogAsync(user.UserId, user.Email, "DevModeLogin", "User", user.UserId.ToString(), $"{{\"persona\":\"{persona.Key}\"}}", ct);

            return Results.Ok(new CurrentUserResponse(
                user.UserId, user.Email, user.DisplayName, user.Roles, user.TeamIds, user.EntraGroups));
        });

        // SAML 2.0 Service Provider Metadata XML
        auth.MapGet("/saml/metadata", async (ISbomStore store, Saml2Service samlSvc, CancellationToken ct) =>
        {
            var settings = await store.GetSamlSettingsAsync(ct);
            var xml = samlSvc.GenerateSpMetadataXml(settings);
            return Results.Content(xml, "application/samlmetadata+xml; charset=utf-8");
        });

        // SP-Initiated SAML 2.0 Login Redirect
        auth.MapGet("/saml/login", async (string? returnUrl, ISbomStore store, Saml2Service samlSvc, CancellationToken ct) =>
        {
            var settings = await store.GetSamlSettingsAsync(ct);
            if (string.IsNullOrWhiteSpace(settings.IdpSsoUrl))
                return Results.BadRequest(new ApiErrorResponse("Microsoft Entra ID SAML SSO is not configured yet."));

            var relay = string.IsNullOrWhiteSpace(returnUrl) ? "/" : returnUrl;
            var (requestId, redirectUrl) = await samlSvc.BuildAuthnRequestRedirectAsync(settings, relay, ct);
            await store.StoreSamlAuthnRequestAsync(requestId, relay, DateTimeOffset.UtcNow.AddMinutes(10), ct);
            return Results.Redirect(redirectUrl);
        });

        // SAML 2.0 Assertion Consumer Service (HTTP-POST binding — supports SP-initiated & IdP-initiated)
        auth.MapPost("/saml/acs", async (
            HttpContext ctx,
            ISbomStore store,
            Saml2Service samlSvc,
            IEntraGroupOverageClient overageClient,
            AuthSessionService sessionSvc,
            IOptions<AppOptions> appOpts,
            CancellationToken ct) =>
        {
            if (!ctx.Request.HasFormContentType)
                return Results.BadRequest(new ApiErrorResponse("Expected application/x-www-form-urlencoded SAMLResponse."));

            var form = await ctx.Request.ReadFormAsync(ct);
            var samlResponse = form["SAMLResponse"].ToString();
            var relayState = form["RelayState"].ToString();
            if (string.IsNullOrWhiteSpace(samlResponse))
                return Results.BadRequest(new ApiErrorResponse("Missing SAMLResponse parameter."));

            var settings = await store.GetSamlSettingsAsync(ct);

            // Pre-extract InResponseTo to consume stored AuthnRequest if SP-initiated
            var inResponseToValid = false;
            string? storedRelay = null;
            try
            {
                var rawXml = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(samlResponse));
                var match = System.Text.RegularExpressions.Regex.Match(rawXml, @"InResponseTo=""([^""]+)""");
                if (match.Success)
                {
                    var consumed = await store.ConsumeSamlAuthnRequestAsync(match.Groups[1].Value, ct);
                    inResponseToValid = consumed.Found;
                    storedRelay = consumed.RelayState;
                }
            }
            catch
            {
                return Results.BadRequest(new ApiErrorResponse("Invalid base64 SAMLResponse."));
            }

            try
            {
                var assertion = samlSvc.ValidateSamlResponse(samlResponse, settings, inResponseToValid);
                var groups = assertion.GroupObjectIds.ToList();
                if (assertion.HasGroupOverage)
                {
                    var graphGroups = await overageClient.ResolveUserGroupsAsync(settings, assertion.EntraOid, ct);
                    if (graphGroups.Count > 0)
                        groups = graphGroups.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                }

                var (rawToken, user) = await sessionSvc.CreateUserSessionAsync(
                    assertion.EntraOid,
                    assertion.Email,
                    assertion.DisplayName,
                    groups,
                    samlNameId: assertion.NameId,
                    samlSessionIndex: assertion.SessionIndex,
                    ct: ct);

                sessionSvc.AppendSessionCookie(ctx.Response, rawToken);
                await store.AddAuditLogAsync(user.UserId, user.Email, "SamlLogin", "User", user.UserId.ToString(),
                    $"{{\"groupsCount\":{groups.Count},\"overage\":{(assertion.HasGroupOverage ? "true" : "false")}}}", ct);

                var targetPath = !string.IsNullOrWhiteSpace(relayState) && relayState.StartsWith('/')
                    ? relayState
                    : !string.IsNullOrWhiteSpace(storedRelay) && storedRelay.StartsWith('/')
                        ? storedRelay
                        : "/";
                return Results.Redirect($"{appOpts.Value.PublicBaseUrl.TrimEnd('/')}{targetPath}");
            }
            catch (Exception ex)
            {
                return ApiResults.Error(401, "SAML assertion validation failed.", ex.Message);
            }
        });

        // SAML 2.0 Single Logout Service (SLS)
        auth.MapMethods("/saml/sls", ["GET", "POST"], async (HttpContext ctx, AuthSessionService sessionSvc, IOptions<AppOptions> appOpts, CancellationToken ct) =>
        {
            var token = sessionSvc.ExtractTokenFromRequest(ctx.Request);
            await sessionSvc.InvalidateSessionAsync(token, ct);
            sessionSvc.ClearSessionCookie(ctx.Response);
            return Results.Redirect($"{appOpts.Value.PublicBaseUrl.TrimEnd('/')}/login");
        });
    }
}
