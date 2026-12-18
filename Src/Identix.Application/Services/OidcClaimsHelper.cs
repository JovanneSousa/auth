using System.Security.Claims;

namespace Identix.Application.Services;

public sealed record OidcPermissionsResult(
    bool HasAccess,
    IReadOnlyList<Claim> AllowedPermissions,
    IReadOnlyList<string> DeniedResources);

public static class OidcClaimsHelper
{
    public static OidcPermissionsResult FilterAndValidatePermissions(
        IEnumerable<Claim> userClaims,
        IEnumerable<string> requestedResources)
    {
        var normalizedResources = requestedResources
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => r.Trim().TrimEnd(':').ToUpperInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (normalizedResources.Count == 0)
            return new OidcPermissionsResult(true, [], []);

        var permissionClaims = userClaims
            .Where(c => string.Equals(c.Type, "permission", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(c.Value))
            .ToList();

        var allowedPermissions = new List<Claim>();
        var deniedResources = new List<string>();

        foreach (var resource in normalizedResources)
        {
            var prefix = $"{resource}:";
            var matching = permissionClaims
                .Where(c => c.Value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (matching.Count == 0)
            {
                deniedResources.Add(resource);
                continue;
            }

            allowedPermissions.AddRange(matching);
        }

        if (deniedResources.Count > 0)
            return new OidcPermissionsResult(false, [], deniedResources);

        var distinctPermissions = allowedPermissions
            .GroupBy(c => c.Value, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        return new OidcPermissionsResult(true, distinctPermissions, []);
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
            "role" => (true, grantedScopes.Contains("roles", StringComparer.Ordinal)),
            _ => (true, false)
        };
    }
}
