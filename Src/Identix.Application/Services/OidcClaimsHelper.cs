using System.Security.Claims;

namespace Identix.Application.Services;

public sealed record OidcPermissionsResult(
    bool HasAccess,
    IReadOnlyList<Claim> AllowedPermissions,
    IReadOnlyList<string> DeniedResources,
    IReadOnlyList<string>? AllowedRoles = null)
{
    public IReadOnlyList<string> AllowedRoles { get; init; } = AllowedRoles ?? [];
}

public static class OidcClaimsHelper
{
    public static OidcPermissionsResult FilterAndValidatePermissions(
        IEnumerable<Claim> userClaims,
        IEnumerable<string> requestedResources) =>
        FilterAndValidateAccess(userClaims, [], requestedResources);

    public static OidcPermissionsResult FilterAndValidateAccess(
        IEnumerable<Claim> userClaims,
        IEnumerable<(string SystemName, string RoleName)> userRoles,
        IEnumerable<string> requestedResources)
    {
        var normalizedResources = requestedResources
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(NormalizeResource)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (normalizedResources.Count == 0)
            return new OidcPermissionsResult(true, [], [], []);

        var permissionClaims = userClaims
            .Where(c => string.Equals(c.Type, "permission", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(c.Value))
            .ToList();

        var normalizedRoles = userRoles
            .Where(r => !string.IsNullOrWhiteSpace(r.SystemName) && !string.IsNullOrWhiteSpace(r.RoleName))
            .Select(r => (SystemName: NormalizeResource(r.SystemName), RoleName: r.RoleName.Trim()))
            .ToList();

        var allowedPermissions = new List<Claim>();
        var allowedRoles = new List<string>();
        var deniedResources = new List<string>();

        foreach (var resource in normalizedResources)
        {
            var prefix = $"{resource}:";
            var matchingPermissions = permissionClaims
                .Where(c => c.Value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .ToList();

            var matchingRoles = normalizedRoles
                .Where(r => string.Equals(r.SystemName, resource, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.RoleName)
                .ToList();

            if (matchingPermissions.Count == 0 && matchingRoles.Count == 0)
            {
                deniedResources.Add(resource);
                continue;
            }

            allowedPermissions.AddRange(matchingPermissions);
            allowedRoles.AddRange(matchingRoles);
        }

        if (deniedResources.Count > 0)
            return new OidcPermissionsResult(false, [], deniedResources, []);

        var distinctPermissions = allowedPermissions
            .GroupBy(c => c.Value, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var distinctRoles = allowedRoles
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new OidcPermissionsResult(true, distinctPermissions, [], distinctRoles);
    }

    public static (bool ToAccessToken, bool ToIdentityToken) GetClaimDestinations(
        string claimType,
        IReadOnlyCollection<string> grantedScopes)
    {
        return claimType switch
        {
            "permission" => (true, false),
            "sub" => (true, true),
            "name" or "preferred_username" => (true, grantedScopes.Contains("profile", StringComparer.Ordinal)),
            "email" or "email_verified" => (true, grantedScopes.Contains("email", StringComparer.Ordinal)),
            "role" => (
                grantedScopes.Contains("roles", StringComparer.Ordinal),
                grantedScopes.Contains("roles", StringComparer.Ordinal)),
            _ => (true, false)
        };
    }

    private static string NormalizeResource(string name) =>
        name.Trim().TrimEnd(':').ToUpperInvariant();
}
