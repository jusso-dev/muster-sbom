using System.Text;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;
using SbomTracker.Api.Security;
using SbomTracker.Api.Security.Saml;

namespace SbomTracker.Api.Endpoints;

public static class AuthEndpoints
{
    private const string SamlBindingCookie = "muster_saml_req";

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
            await store.AddAuditLogAsync(user.UserId, user.Email, "DevModeLogin", "User", user.UserId.ToString(), $"{{\"persona\":\"{AuditJson.S(persona.Key)}\"}}", ct);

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
        auth.MapGet("/saml/login", async (string? returnUrl, HttpContext ctx, ISbomStore store, Saml2Service samlSvc, CancellationToken ct) =>
        {
            var settings = await store.GetSamlSettingsAsync(ct);
            if (string.IsNullOrWhiteSpace(settings.IdpSsoUrl))
                return Results.BadRequest(new ApiErrorResponse("Microsoft Entra ID SAML SSO is not configured yet."));

            var relay = string.IsNullOrWhiteSpace(returnUrl) ? "/" : returnUrl;
            var (requestId, redirectUrl) = await samlSvc.BuildAuthnRequestRedirectAsync(settings, relay, ct);
            await store.StoreSamlAuthnRequestAsync(requestId, relay, DateTimeOffset.UtcNow.AddMinutes(10), ct);
            // Bind the pending request to THIS browser (login-CSRF protection). SameSite=None so the
            // cross-site form POST from the IdP to /saml/acs carries it; Secure is required for None.
            ctx.Response.Cookies.Append(SamlBindingCookie, AuthSessionService.HashToken(requestId), new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.None,
                Path = "/api/auth/saml",
                MaxAge = TimeSpan.FromMinutes(10)
            });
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

            string? storedRelay = null;
            SamlAssertionResult assertion;
            try
            {
                // Validate first; only the InResponseTo value covered by the signature is trusted.
                assertion = samlSvc.ValidateSamlResponse(samlResponse, settings);

                if (assertion.InResponseTo is not null)
                {
                    // SP-initiated: the request must have been started from this browser and is consumed once.
                    var binding = ctx.Request.Cookies[SamlBindingCookie];
                    if (string.IsNullOrEmpty(binding) ||
                        !CryptographicOperations.FixedTimeEquals(
                            Encoding.UTF8.GetBytes(binding),
                            Encoding.UTF8.GetBytes(AuthSessionService.HashToken(assertion.InResponseTo))))
                        throw new InvalidOperationException("SAML response was not started from this browser.");

                    var consumed = await store.ConsumeSamlAuthnRequestAsync(assertion.InResponseTo, ct);
                    if (!consumed.Found)
                        throw new InvalidOperationException("SAML InResponseTo does not match a pending AuthnRequest or has expired.");
                    storedRelay = consumed.RelayState;
                }

                if (!await store.TryConsumeSamlAssertionIdAsync(assertion.AssertionId, assertion.AssertionExpiresAt, ct))
                    throw new InvalidOperationException("SAML assertion has already been used.");
            }
            catch (Exception ex) when (ex is InvalidOperationException or FormatException or System.Xml.XmlException or CryptographicException)
            {
                // Details go to the server log only; the client gets a generic message.
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SamlAcs")
                    .LogWarning("SAML assertion rejected: {Reason}", ex.Message);
                return ApiResults.Error(401, "SAML assertion validation failed.");
            }
            finally
            {
                ctx.Response.Cookies.Delete(SamlBindingCookie, new CookieOptions { Path = "/api/auth/saml", Secure = true, SameSite = SameSiteMode.None });
            }

            try
            {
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
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SamlAcs")
                    .LogError(ex, "SAML session creation failed");
                return ApiResults.Error(401, "SAML assertion validation failed.");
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
