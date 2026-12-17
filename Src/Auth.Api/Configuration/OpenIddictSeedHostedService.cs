using Auth.Domain.Entities;
using Auth.Infra.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Auth.Api.Configuration;

public sealed class OpenIddictSeedHostedService(
    IServiceProvider serviceProvider,
    ILogger<OpenIddictSeedHostedService> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = serviceProvider.CreateAsyncScope();
            var dbContext = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var scopeManager = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
            var appManager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var frontEndSettings = scope.ServiceProvider.GetRequiredService<IOptions<FrontEndSettings>>().Value;

            await SeedScopesAsync(dbContext, scopeManager, cancellationToken);
            await SeedDefaultClientAsync(appManager, frontEndSettings, cancellationToken);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Não foi possível executar o seed inicial do OpenIddict no startup (verifique se as migrations já foram aplicadas).");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private static async Task SeedScopesAsync(
        ApplicationDbContext dbContext,
        IOpenIddictScopeManager scopeManager,
        CancellationToken ct)
    {
        await EnsureScopeAsync(scopeManager, "auth.api", "AUTH", "Acesso à API administrativa Auth", ct);

        var sistemas = await dbContext.SystemEntity.AsNoTracking().ToListAsync(ct);
        foreach (var sistema in sistemas)
        {
            var normalizedResource = sistema.Name.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(normalizedResource) || normalizedResource == "AUTH")
                continue;

            var scopeName = $"{normalizedResource.ToLowerInvariant()}.api";
            await EnsureScopeAsync(
                scopeManager,
                scopeName,
                normalizedResource,
                $"Acesso à API do sistema {normalizedResource}",
                ct);
        }
    }

    private static async Task EnsureScopeAsync(
        IOpenIddictScopeManager scopeManager,
        string scopeName,
        string resourceName,
        string displayName,
        CancellationToken ct)
    {
        if (await scopeManager.FindByNameAsync(scopeName, ct) is not null)
            return;

        await scopeManager.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = scopeName,
            DisplayName = displayName,
            Resources = { resourceName }
        }, ct);
    }

    private static async Task SeedDefaultClientAsync(
        IOpenIddictApplicationManager appManager,
        FrontEndSettings frontEndSettings,
        CancellationToken ct)
    {
        const string clientId = "auth-client";
        if (await appManager.FindByClientIdAsync(clientId, ct) is not null)
            return;

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            DisplayName = "Auth Manager (Blazor WASM)",
            ClientType = ClientTypes.Public,
            ConsentType = ConsentTypes.Implicit,
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.Endpoints.Revocation,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Scopes.Email,
                Permissions.Scopes.Profile,
                Permissions.Scopes.Roles,
                $"{Permissions.Prefixes.Scope}{Scopes.OfflineAccess}",
                $"{Permissions.Prefixes.Scope}auth.api"
            },
            Requirements =
            {
                Requirements.Features.ProofKeyForCodeExchange
            }
        };

        var origins = (frontEndSettings.AllowedApps ?? [])
            .Where(o => !string.IsNullOrWhiteSpace(o))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (var origin in origins)
        {
            if (Uri.TryCreate($"{origin}/authentication/login-callback", UriKind.Absolute, out var redirectUri))
                descriptor.RedirectUris.Add(redirectUri);

            if (Uri.TryCreate($"{origin}/authentication/logout-callback", UriKind.Absolute, out var logoutCallbackUri))
                descriptor.PostLogoutRedirectUris.Add(logoutCallbackUri);

            if (Uri.TryCreate($"{origin}/", UriKind.Absolute, out var rootUri))
                descriptor.PostLogoutRedirectUris.Add(rootUri);
        }

        await appManager.CreateAsync(descriptor, ct);
    }
}
