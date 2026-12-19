using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using SbomTracker.Api.Configuration;
using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;

using SbomTracker.Api.Serialization;

namespace SbomTracker.Api.Security;

public sealed class AuthSessionService(
    ISbomStore store,
    IOptions<AuthOptions> authOptions,
    IHostEnvironment environment)
{
    public const string HttpContextUserKey = "__SbomAuthenticatedUser";

    /// <summary>
    /// Dev Mode is strictly disabled in Production regardless of configuration.
    /// </summary>
    public bool IsDevModeActive =>
        authOptions.Value.EnableDevMode &&
        !environment.IsProduction() &&
        (environment.IsDevelopment() || environment.IsEnvironment("Testing"));

    public static IReadOnlyList<DevPersonaDto> GetDevPersonas() =>
    [
        new DevPersonaDto(
            "security-admin",
            "Alex Rivera (Security Admin)",
            "alex.rivera@contoso.dev",
            "Full system administration, SAML/connectors, role mappings & all team data.",
            [AppRoles.SecurityAdmin],
            ["00000000-0000-0000-0000-000000000001"]),
        new DevPersonaDto(
            "security-analyst",
            "Jordan Chen (Security Analyst)",
            "jordan.chen@contoso.dev",
            "Trigger scans, review all SBOMs/findings, assign reports, approve risk acceptances.",
            [AppRoles.SecurityAnalyst],
            ["00000000-0000-0000-0000-000000000002"]),
        new DevPersonaDto(
            "platform-lead",
            "Samira Patel (Platform Team Lead)",
            "samira.patel@contoso.dev",
            "Manage Platform Engineering SBOM reports, triage findings & raise tickets.",
            [AppRoles.TeamLead],
            ["00000000-0000-0000-0000-000000000010"]),
        new DevPersonaDto(
            "payments-member",
            "Liam O'Connor (Payments Team Member)",
            "liam.oconnor@contoso.dev",
            "View Payments Core reports, add comments & update remediation progress.",
            [AppRoles.TeamMember],
            ["00000000-0000-0000-0000-000000000020"]),
        new DevPersonaDto(
            "exec-readonly",
            "Morgan Blake (Platform Read-Only)",
            "morgan.blake@contoso.dev",
            "Read-only visibility into Platform Engineering dashboards and reports.",
            [AppRoles.ReadOnly],
            ["00000000-0000-0000-0000-000000000030"])
    ];

    public async Task<(IReadOnlyList<string> Roles, IReadOnlyList<Guid> TeamIds)> ResolveRolesAndTeamsAsync(
        IReadOnlyList<string> entraGroupIds,
        CancellationToken ct = default)
    {
        var (roles, teamIds, _) = await ResolveAccessAsync(entraGroupIds, ct);
        return (roles, teamIds);
    }

    private static int RoleRank(string role) => role switch
    {
        AppRoles.TeamLead => 3,
        AppRoles.TeamMember => 2,
        AppRoles.ReadOnly => 1,
        _ => 0
    };

    /// <summary>
    /// Resolves global roles, team membership, and the role held IN EACH TEAM from the user's Entra groups
    /// against the CURRENT group mappings. Called at login and on every request, so removing a mapping or
    /// a team takes effect immediately instead of when the session expires.
    /// </summary>
    public async Task<(IReadOnlyList<string> Roles, IReadOnlyList<Guid> TeamIds, IReadOnlyDictionary<Guid, string> TeamRoles)> ResolveAccessAsync(
        IReadOnlyList<string> entraGroupIds,
        CancellationToken ct = default)
    {
        var mappings = await store.ListGroupMappingsAsync(ct);
        var teams = await store.ListTeamsAsync(ct);
        var existingTeams = teams.Select(t => t.Id).ToHashSet();

        var groupSet = new HashSet<string>(entraGroupIds, StringComparer.OrdinalIgnoreCase);
        var roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var teamRoles = new Dictionary<Guid, string>();

        void Grant(Guid teamId, string role)
        {
            if (!existingTeams.Contains(teamId)) return;
            if (!teamRoles.TryGetValue(teamId, out var current) || RoleRank(role) > RoleRank(current))
                teamRoles[teamId] = role;
        }

        foreach (var mapping in mappings)
        {
            if (!groupSet.Contains(mapping.EntraGroupId)) continue;
            roles.Add(mapping.Role);
            if (mapping.TeamId.HasValue)
                Grant(mapping.TeamId.Value, RoleRank(mapping.Role) > 0 ? mapping.Role : AppRoles.ReadOnly);
        }

        // A team's own EntraGroupId gives membership (view) only, never the user's highest role.
        foreach (var team in teams)
        {
            if (!string.IsNullOrWhiteSpace(team.EntraGroupId) && groupSet.Contains(team.EntraGroupId))
                Grant(team.Id, AppRoles.ReadOnly);
        }

        // Default to ReadOnly if authenticated via SAML with no explicit mapping
        if (roles.Count == 0 && entraGroupIds.Count > 0)
            roles.Add(AppRoles.ReadOnly);

        return (roles.ToList(), teamRoles.Keys.ToList(), teamRoles);
    }

    public async Task<(string RawToken, AuthenticatedUser User)> CreateUserSessionAsync(
        string entraOid,
        string email,
        string displayName,
        IReadOnlyList<string> entraGroups,
        IReadOnlyList<string>? explicitRolesOverride = null,
        string? samlNameId = null,
        string? samlSessionIndex = null,
        CancellationToken ct = default)
    {
        var user = await store.UpsertUserAsync(entraOid, email, displayName, ct);
        var (mappedRoles, teamIds, teamRoles) = await ResolveAccessAsync(entraGroups, ct);
        var roles = explicitRolesOverride is { Count: > 0 } && mappedRoles.Count == 0
            ? explicitRolesOverride
            : mappedRoles.Count > 0 ? mappedRoles : [AppRoles.ReadOnly];

        var rawToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var tokenHash = HashToken(rawToken);
        var expiresAt = DateTimeOffset.UtcNow.AddHours(Math.Max(1, authOptions.Value.SessionLifetimeHours));

        var session = new UserSessionRecord(
            Guid.NewGuid(), user.Id, tokenHash, roles, teamIds, entraGroups,
            samlNameId, samlSessionIndex, expiresAt, DateTimeOffset.UtcNow);
        await store.CreateSessionAsync(session, ct);

        var authUser = new AuthenticatedUser(
            user.Id, user.EntraOid, user.Email, user.DisplayName,
            roles, teamIds, entraGroups, samlNameId, samlSessionIndex, teamRoles);
        return (rawToken, authUser);
    }

    public async Task<AuthenticatedUser?> ValidateSessionTokenAsync(string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken)) return null;
        var hash = HashToken(rawToken);
        var result = await store.GetSessionByTokenHashAsync(hash, ct);
        if (result is null) return null;

        var (session, user) = result.Value;

        // Dev-persona sessions die the moment dev mode is off (e.g. the same database moved to Production),
        // instead of living out their lifetime with credential-free admin rights (audit X-1416934743).
        if (user.EntraOid.StartsWith("dev-oid-", StringComparison.Ordinal) && !IsDevModeActive)
        {
            await store.DeleteSessionByTokenHashAsync(hash, ct);
            return null;
        }

        // Re-resolve against the current mappings on every request: a deleted group mapping, a removed
        // team, or a demotion applies immediately rather than after SessionLifetimeHours.
        var (roles, teamIds, teamRoles) = await ResolveAccessAsync(session.EntraGroups, ct);
        var mappedAny = roles.Any(r => !r.Equals(AppRoles.ReadOnly, StringComparison.OrdinalIgnoreCase)) || teamIds.Count > 0;
        if (!mappedAny && IsDevModeActive && session.Roles.Count > 0 &&
            user.EntraOid.StartsWith("dev-oid-", StringComparison.Ordinal))
        {
            // Dev persona sessions created with an explicit role override (no matching mapping).
            roles = session.Roles;
        }
        else if (roles.Count == 0)
        {
            roles = [AppRoles.ReadOnly];
        }

        return new AuthenticatedUser(
            user.Id, user.EntraOid, user.Email, user.DisplayName,
            roles, teamIds, session.EntraGroups,
            session.SamlNameId, session.SamlSessionIndex, teamRoles);
    }

    public async Task InvalidateSessionAsync(string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken)) return;
        await store.DeleteSessionByTokenHashAsync(HashToken(rawToken), ct);
    }

    public void AppendSessionCookie(HttpResponse response, string rawToken)
    {
        var opts = authOptions.Value;
        response.Cookies.Append(opts.SessionCookieName, rawToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireSecureCookie && !IsDevModeActive,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            Expires = DateTimeOffset.UtcNow.AddHours(Math.Max(1, opts.SessionLifetimeHours))
        });
    }

    public void ClearSessionCookie(HttpResponse response)
    {
        response.Cookies.Delete(authOptions.Value.SessionCookieName, new CookieOptions { Path = "/" });
    }

    public string? ExtractTokenFromRequest(HttpRequest request)
    {
        if (request.Cookies.TryGetValue(authOptions.Value.SessionCookieName, out var cookieToken) &&
            !string.IsNullOrWhiteSpace(cookieToken))
        {
            return cookieToken;
        }

        if (request.Headers.TryGetValue("Authorization", out var authHeader))
        {
            var val = authHeader.ToString();
            if (val.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return val["Bearer ".Length..].Trim();
        }
        return null;
    }

    public static string HashToken(string rawToken) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));
}

public static class ApiResults
{
    public static IResult Error(int statusCode, string error, string? details = null) =>
        Results.Json(new ApiErrorResponse(error, details), AppJsonSerializerContext.Default.ApiErrorResponse, statusCode: statusCode);
}

public static class RbacExtensions
{
    public static AuthenticatedUser? GetCurrentUser(this HttpContext ctx) =>
        ctx.Items.TryGetValue(AuthSessionService.HttpContextUserKey, out var u) ? u as AuthenticatedUser : null;

    public static bool HasAnyRole(this AuthenticatedUser user, params string[] allowedRoles) =>
        allowedRoles.Any(r => user.Roles.Contains(r, StringComparer.OrdinalIgnoreCase));

    public static RouteHandlerBuilder RequireRoles(this RouteHandlerBuilder builder, params string[] allowedRoles)
    {
        return builder.AddEndpointFilter(async (efiContext, next) =>
        {
            var user = efiContext.HttpContext.GetCurrentUser();
            if (user is null)
                return ApiResults.Error(401, "Authentication required.");

            if (allowedRoles.Length > 0 && !user.HasAnyRole(allowedRoles))
                return ApiResults.Error(403, "Insufficient role permissions for this operation.");

            return await next(efiContext);
        });
    }

    public static RouteGroupBuilder RequireAuthenticated(this RouteGroupBuilder group)
    {
        return group.AddEndpointFilter(async (efiContext, next) =>
        {
            var user = efiContext.HttpContext.GetCurrentUser();
            if (user is null)
                return ApiResults.Error(401, "Authentication required.");
            return await next(efiContext);
        });
    }
}
