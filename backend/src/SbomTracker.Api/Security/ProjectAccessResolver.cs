using SbomTracker.Api.Database.Repositories;
using SbomTracker.Api.Models;

namespace SbomTracker.Api.Security;

public sealed record ResolvedProjectAccess(
    bool HasGlobalVisibility,
    bool UserHasExplicitProjectGrants,
    HashSet<string> IsolatedProjectKeys,
    Dictionary<string, string> UserProjectAccessLevels)
{
    public static string ProjectKey(Guid orgId, string projectName) =>
        $"{orgId:N}::{projectName.Trim().ToLowerInvariant()}";

    public bool HasExplicitGrantForRepository(RepositoryRecord repo) =>
        UserProjectAccessLevels.ContainsKey(ProjectKey(repo.OrgId, repo.ProjectName));

    public bool CanViewRepository(RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;

        var key = ProjectKey(repo.OrgId, repo.ProjectName);

        // If this project has explicit project_access_grants, ONLY granted users/groups/teams may see it.
        if (IsolatedProjectKeys.Contains(key))
            return UserProjectAccessLevels.ContainsKey(key);

        // If the user has explicit project assignments, strictly isolate them to their assigned projects.
        if (UserHasExplicitProjectGrants)
            return UserProjectAccessLevels.ContainsKey(key);

        // Fallback when no project grants are configured yet: default team scope (fail-closed if unassigned).
        return repo.DefaultTeamId.HasValue && user.CanViewTeam(repo.DefaultTeamId.Value);
    }

    public bool CanManageRepository(RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;
        if (!CanViewRepository(repo, user)) return false;

        // Defense-in-depth: user's application role must also allow management (ReadOnly/TeamMember cannot escalate).
        var hasLeadRole = user.Roles.Contains(AppRoles.TeamLead, StringComparer.OrdinalIgnoreCase);
        if (!hasLeadRole) return false;

        var key = ProjectKey(repo.OrgId, repo.ProjectName);
        if (UserProjectAccessLevels.TryGetValue(key, out var level))
            return level.Equals("Lead", StringComparison.OrdinalIgnoreCase);

        return repo.DefaultTeamId.HasValue && user.CanManageTeam(repo.DefaultTeamId.Value);
    }

    public bool CanContributeToRepository(RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;
        if (!CanViewRepository(repo, user)) return false;

        // Defense-in-depth: ReadOnly application role can NEVER mutate even if a group grant is Contributor/Lead.
        var hasContributorRole =
            user.Roles.Contains(AppRoles.TeamLead, StringComparer.OrdinalIgnoreCase) ||
            user.Roles.Contains(AppRoles.TeamMember, StringComparer.OrdinalIgnoreCase);
        if (!hasContributorRole) return false;

        var key = ProjectKey(repo.OrgId, repo.ProjectName);
        if (UserProjectAccessLevels.TryGetValue(key, out var level))
            return level is "Lead" or "Contributor";

        return repo.DefaultTeamId.HasValue && user.CanContributeToTeam(repo.DefaultTeamId.Value);
    }

    public bool CanViewReport(SbomReportRecord report, RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;
        if (!CanViewRepository(repo, user)) return false;
        if (user.CanViewTeam(report.AssignedTeamId)) return true;
        // Explicit project Lead on this repo can also view reports for their project.
        var key = ProjectKey(repo.OrgId, repo.ProjectName);
        return UserProjectAccessLevels.TryGetValue(key, out var level) &&
               level.Equals("Lead", StringComparison.OrdinalIgnoreCase);
    }

    public bool CanManageReport(SbomReportRecord report, RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;
        if (!CanManageRepository(repo, user)) return false;
        return user.CanManageTeam(report.AssignedTeamId) ||
               (UserProjectAccessLevels.TryGetValue(ProjectKey(repo.OrgId, repo.ProjectName), out var level) &&
                level.Equals("Lead", StringComparison.OrdinalIgnoreCase));
    }

    public bool CanContributeToReport(SbomReportRecord report, RepositoryRecord repo, AuthenticatedUser user)
    {
        if (HasGlobalVisibility) return true;
        if (!CanContributeToRepository(repo, user)) return false;
        return user.CanContributeToTeam(report.AssignedTeamId) || HasExplicitGrantForRepository(repo);
    }
}

/// <summary>
/// Evaluates strict project-level isolation based on project_access_grants (User, EntraGroup, Team).
/// Ensures users/groups assigned to different Azure DevOps projects cannot see each other's projects.
/// </summary>
public sealed class ProjectAccessResolver(ISbomStore store)
{
    public async Task<ResolvedProjectAccess> ResolveForUserAsync(AuthenticatedUser user, CancellationToken ct = default)
    {
        if (user.HasGlobalVisibility)
            return new ResolvedProjectAccess(true, false, [], []);

        var grants = await store.ListProjectAccessGrantsAsync(ct);
        var isolatedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var userAccess = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var userGroups = new HashSet<string>(user.EntraGroups, StringComparer.OrdinalIgnoreCase);
        var userTeams = new HashSet<string>(user.TeamIds.Select(t => t.ToString()), StringComparer.OrdinalIgnoreCase);
        var userIdStr = user.UserId.ToString();

        foreach (var g in grants)
        {
            var key = ResolvedProjectAccess.ProjectKey(g.OrgId, g.ProjectName);
            isolatedKeys.Add(key);

            var matched = g.PrincipalType switch
            {
                "User" => g.PrincipalId.Equals(userIdStr, StringComparison.OrdinalIgnoreCase) ||
                          g.PrincipalId.Equals(user.Email, StringComparison.OrdinalIgnoreCase) ||
                          g.PrincipalId.Equals(user.EntraOid, StringComparison.OrdinalIgnoreCase),
                "EntraGroup" => userGroups.Contains(g.PrincipalId),
                "Team" => userTeams.Contains(g.PrincipalId),
                _ => false
            };

            if (!matched) continue;

            if (!userAccess.TryGetValue(key, out var existing) || LevelRank(g.AccessLevel) > LevelRank(existing))
                userAccess[key] = g.AccessLevel;
        }

        return new ResolvedProjectAccess(false, userAccess.Count > 0, isolatedKeys, userAccess);
    }

    private static int LevelRank(string level) => level switch
    {
        "Lead" => 3,
        "Contributor" => 2,
        "ReadOnly" => 1,
        _ => 0
    };
}
