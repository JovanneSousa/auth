using System.Text.RegularExpressions;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.API.Configuration;

public sealed class OpenIddictSeedHostedService(
    IServiceProvider serviceProvider,
    IHostEnvironment hostEnvironment,
    IAppLogger<OpenIddictSeedHostedService> logger) : IHostedService
{
    private static readonly string[] DevOrigins =
    [
        "http://localhost:5059",
        "https://localhost:7082",
        "http://localhost:5071",
        "https://localhost:7146"
    ];

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using var scope = serviceProvider.CreateAsyncScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var scopeManager = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
        var appManager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var frontEndSettings = scope.ServiceProvider.GetRequiredService<IOptions<FrontEndSettings>>().Value;

        try
        {
            await SeedDefaultClientAsync(appManager, frontEndSettings, hostEnvironment.IsDevelopment(), cancellationToken);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Erro ao criar/atualizar o cliente padrão 'auth-client' no OpenIddict.");
        }

        try
        {
            await SeedScopesAsync(dbContext, scopeManager, cancellationToken);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Erro ao sincronizar scopes iniciais no OpenIddict.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task SeedScopesAsync(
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

            var sanitizedSlug = Regex.Replace(normalizedResource.ToLowerInvariant(), @"[^a-z0-9._-]+", "-").Trim('-');
            if (string.IsNullOrWhiteSpace(sanitizedSlug))
                continue;

            var scopeName = $"{sanitizedSlug}.api";
            try
            {
                await EnsureScopeAsync(
                    scopeManager,
                    scopeName,
                    normalizedResource,
                    $"Acesso à API do sistema {normalizedResource}",
                    ct);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Não foi possível criar o scope '{ScopeName}' para o sistema '{SystemName}'.", scopeName, sistema.Name);
            }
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
        bool isDevelopment,
        CancellationToken ct)
    {
        const string clientId = "auth-client";

        var origins = (frontEndSettings.AllowedApps ?? [])
            .Concat(isDevelopment ? DevOrigins : [])
            .Where(o => !string.IsNullOrWhiteSpace(o))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var existingDescriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(existingDescriptor, existing, ct);

            var changed = AddClientUris(existingDescriptor, origins);
            if (changed)
                await appManager.UpdateAsync(existing, existingDescriptor, ct);

            return;
        }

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

        AddClientUris(descriptor, origins);

        await appManager.CreateAsync(descriptor, ct);
    }

    private static bool AddClientUris(OpenIddictApplicationDescriptor descriptor, IEnumerable<string> origins)
    {
        var changed = false;
        foreach (var origin in origins)
        {
            if (Uri.TryCreate($"{origin}/authentication/login-callback", UriKind.Absolute, out var redirectUri) &&
                descriptor.RedirectUris.Add(redirectUri))
                changed = true;

            if (Uri.TryCreate($"{origin}/authentication/logout-callback", UriKind.Absolute, out var logoutCallbackUri) &&
                descriptor.PostLogoutRedirectUris.Add(logoutCallbackUri))
                changed = true;

            if (Uri.TryCreate($"{origin}/", UriKind.Absolute, out var rootUri) &&
                descriptor.PostLogoutRedirectUris.Add(rootUri))
                changed = true;
        }
        return changed;
    }
}
