using System.Collections.Immutable;
using Identix.Infra.Data;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.API.Services;

public sealed record PublicProfileOption(string Value, string Label);

public sealed record OidcReturnUrlContext(
    bool HasOidcContext,
    string? ClientId,
    IReadOnlyCollection<string> Resources)
{
    public static OidcReturnUrlContext Empty { get; } = new(false, null, []);
}

public sealed class OidcReturnUrlContextResolver(
    IOpenIddictScopeManager scopeManager,
    IOpenIddictApplicationManager applicationManager,
    ApplicationDbContext dbContext)
{
    public async Task<OidcReturnUrlContext> ResolveAsync(string? returnUrl, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(returnUrl) ||
            !returnUrl.StartsWith('/') ||
            returnUrl.StartsWith("//", StringComparison.Ordinal) ||
            returnUrl.StartsWith("/\\", StringComparison.Ordinal))
        {
            return OidcReturnUrlContext.Empty;
        }

        if (!Uri.TryCreate($"https://local.invalid{returnUrl}", UriKind.Absolute, out var parsedUri))
            return OidcReturnUrlContext.Empty;

        if (!parsedUri.AbsolutePath.Equals("/connect/authorize", StringComparison.OrdinalIgnoreCase))
            return OidcReturnUrlContext.Empty;

        var query = QueryHelpers.ParseQuery(parsedUri.Query);
        var clientId = query.TryGetValue(Parameters.ClientId, out var clientIdValues)
            ? clientIdValues.FirstOrDefault()?.Trim()
            : null;

        var requestedScopes = query.TryGetValue(Parameters.Scope, out var scopeValues)
            ? scopeValues
                .SelectMany(v => (v ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                .Distinct(StringComparer.Ordinal)
                .ToList()
            : [];

        var resources = await ResolveResourcesFromScopesAsync(requestedScopes, ct);

        if (resources.Count == 0 && !string.IsNullOrWhiteSpace(clientId))
        {
            var app = await applicationManager.FindByClientIdAsync(clientId, ct);
            if (app is not null)
            {
                var permissions = await applicationManager.GetPermissionsAsync(app, ct);
                var clientScopes = permissions
                    .Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
                    .Select(p => p[Permissions.Prefixes.Scope.Length..])
                    .Distinct(StringComparer.Ordinal)
                    .ToList();

                resources = await ResolveResourcesFromScopesAsync(clientScopes, ct);
            }
        }

        return new OidcReturnUrlContext(true, clientId, resources);
    }

    public async Task<List<PublicProfileOption>> GetAllowedSelfRegistrationProfilesAsync(
        string? returnUrl,
        CancellationToken ct = default)
    {
        var oidcContext = await ResolveAsync(returnUrl, ct);

        var roles = await dbContext.Roles
            .AsNoTracking()
            .Include(r => r.System)
            .Where(r => r.AllowSelfRegistration && r.Name != null && r.System != null)
            .OrderBy(r => r.System.Name)
            .ThenBy(r => r.Name)
            .ToListAsync(ct);

        IEnumerable<Identix.Infra.Identity.ApplicationRole> filtered = roles
            .Where(r => !r.System.Name.Trim().Equals("AUTH", StringComparison.OrdinalIgnoreCase));

        if (oidcContext.HasOidcContext)
        {
            if (oidcContext.Resources.Count == 0)
                return [];

            var allowedResources = new HashSet<string>(oidcContext.Resources, StringComparer.OrdinalIgnoreCase);
            filtered = filtered.Where(r => allowedResources.Contains(r.System.Name.Trim()));
        }

        return filtered
            .Select(r => new PublicProfileOption(
                $"{r.System.Name}|{r.Name}",
                $"{r.System.Name} — {r.Name}"))
            .ToList();
    }

    private async Task<List<string>> ResolveResourcesFromScopesAsync(
        IReadOnlyCollection<string> scopes,
        CancellationToken ct)
    {
        if (scopes.Count == 0)
            return [];

        var resources = new List<string>();
        await foreach (var resource in scopeManager.ListResourcesAsync(scopes.ToImmutableArray(), ct))
        {
            if (!string.IsNullOrWhiteSpace(resource))
                resources.Add(resource.Trim());
        }

        return resources
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
