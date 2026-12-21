using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Identix.Domain.Ports.Logging;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.API.Services;

public sealed class OAuthManagementService(
    IOpenIddictApplicationManager applicationManager,
    IOpenIddictScopeManager scopeManager,
    INotificador notificador,
    IAppLogger<OAuthManagementService> logger,
    IHostEnvironment? hostEnvironment = null) : IOAuthScopeSyncService
{
    private const string ReservedClientId = "auth-client";
    private const string ReservedScopeName = "auth.api";
    private static readonly HashSet<string> StandardOidcScopes = new(StringComparer.OrdinalIgnoreCase)
    {
        Scopes.OpenId,
        Scopes.Profile,
        Scopes.Email,
        Scopes.Roles,
        Scopes.OfflineAccess
    };

    // ── Sincronização SystemEntity ↔ OpenIddict Scope ────────────────────────

    public async Task EnsureSystemScopeAsync(string systemName, CancellationToken ct = default)
    {
        var normalizedResource = NormalizeResource(systemName);
        if (string.IsNullOrWhiteSpace(normalizedResource))
            return;

        var scopeName = ToScopeName(normalizedResource);
        if (string.IsNullOrWhiteSpace(scopeName) || await scopeManager.FindByNameAsync(scopeName, ct) is not null)
            return;

        await scopeManager.CreateAsync(new OpenIddictScopeDescriptor
        {
            Name = scopeName,
            DisplayName = $"Acesso à API do sistema {normalizedResource}",
            Resources = { normalizedResource }
        }, ct);

        logger.LogInformation(
            "Scope OAuth2 sincronizado automaticamente para o sistema. ScopeName: {ScopeName}, Resource: {Resource}",
            scopeName,
            normalizedResource);
    }

    public async Task RenameSystemScopeAsync(string oldSystemName, string newSystemName, CancellationToken ct = default)
    {
        var oldResource = NormalizeResource(oldSystemName);
        var newResource = NormalizeResource(newSystemName);

        if (string.IsNullOrWhiteSpace(oldResource) ||
            string.IsNullOrWhiteSpace(newResource) ||
            string.Equals(oldResource, "AUTH", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var oldScopeName = ToScopeName(oldResource);
        var newScopeName = ToScopeName(newResource);

        if (string.Equals(oldScopeName, newScopeName, StringComparison.OrdinalIgnoreCase))
        {
            await EnsureSystemScopeAsync(newSystemName, ct);
            return;
        }

        // 1. Garante que o novo scope existe com o novo Resource
        await EnsureSystemScopeAsync(newSystemName, ct);

        // 2. Migra permissões scp:<oldScopeName> -> scp:<newScopeName> nos Clients OAuth2 afetados
        var oldPermission = $"{Permissions.Prefixes.Scope}{oldScopeName}";
        var newPermission = $"{Permissions.Prefixes.Scope}{newScopeName}";
        var migratedClients = 0;

        await foreach (var app in applicationManager.ListAsync(cancellationToken: ct))
        {
            var permissions = await applicationManager.GetPermissionsAsync(app, ct);
            if (!permissions.Contains(oldPermission, StringComparer.OrdinalIgnoreCase))
                continue;

            var descriptor = new OpenIddictApplicationDescriptor();
            await applicationManager.PopulateAsync(descriptor, app, ct);

            descriptor.Permissions.RemoveWhere(p => string.Equals(p, oldPermission, StringComparison.OrdinalIgnoreCase));
            descriptor.Permissions.Add(newPermission);

            await applicationManager.UpdateAsync(app, descriptor, ct);
            migratedClients++;
        }

        // 3. Remove o scope antigo se existir e não for reservado
        if (!string.Equals(oldScopeName, ReservedScopeName, StringComparison.OrdinalIgnoreCase))
        {
            var oldScope = await scopeManager.FindByNameAsync(oldScopeName, ct);
            if (oldScope is not null)
                await scopeManager.DeleteAsync(oldScope, ct);
        }

        logger.LogInformation(
            "Scope OAuth2 renomeado com sucesso. OldScope: {OldScope}, NewScope: {NewScope}, NewResource: {NewResource}, MigratedClients: {MigratedClients}",
            oldScopeName,
            newScopeName,
            newResource,
            migratedClients);
    }

    public async Task<int> SyncAllSystemScopesAsync(IEnumerable<string> systemNames, CancellationToken ct = default)
    {
        var created = 0;
        foreach (var rawName in systemNames.Where(n => !string.IsNullOrWhiteSpace(n)))
        {
            var normalizedResource = NormalizeResource(rawName);
            var scopeName = ToScopeName(normalizedResource);
            if (string.IsNullOrWhiteSpace(scopeName))
                continue;

            if (await scopeManager.FindByNameAsync(scopeName, ct) is not null)
                continue;

            await EnsureSystemScopeAsync(rawName, ct);
            created++;
        }

        return created;
    }

    public async Task RemoveSystemScopeAsync(string systemName, CancellationToken ct = default)
    {
        var normalizedResource = NormalizeResource(systemName);
        if (string.IsNullOrWhiteSpace(normalizedResource) || normalizedResource == "AUTH")
            return;

        var scopeName = ToScopeName(normalizedResource);
        if (string.IsNullOrWhiteSpace(scopeName))
            return;

        var scope = await scopeManager.FindByNameAsync(scopeName, ct);
        if (scope is not null)
        {
            await scopeManager.DeleteAsync(scope, ct);
            logger.LogInformation(
                "Scope OAuth2 removido automaticamente na exclusão do sistema. ScopeName: {ScopeName}, Resource: {Resource}",
                scopeName,
                normalizedResource);
        }
    }

    // ── Clients OAuth 2.0 ────────────────────────────────────────────────────

    public async Task<List<OAuthClientViewModel>> ListarClientesAsync(CancellationToken ct = default)
    {
        var result = new List<OAuthClientViewModel>();
        await foreach (var app in applicationManager.ListAsync(cancellationToken: ct))
        {
            result.Add(await MapClientAsync(app, ct));
        }
        return result.OrderBy(c => c.ClientId, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<OAuthClientViewModel?> ObterClientePorClientIdAsync(string clientId, CancellationToken ct = default)
    {
        var app = await applicationManager.FindByClientIdAsync(clientId, ct);
        if (app is null)
        {
            notificador.Handle("Cliente OAuth2 não encontrado.");
            return null;
        }

        return await MapClientAsync(app, ct);
    }

    public async Task<OAuthClientSecretResultViewModel?> CriarClienteAsync(SaveOAuthClientViewModel model, CancellationToken ct = default)
    {
        var normalizedClientId = model.ClientId.Trim();
        if (await applicationManager.FindByClientIdAsync(normalizedClientId, ct) is not null)
        {
            notificador.Handle($"Já existe um cliente cadastrado com o ClientId '{normalizedClientId}'.");
            return null;
        }

        if (!await ValidateScopesExistAsync(model.Scopes, ct))
            return null;

        var descriptor = BuildDescriptor(normalizedClientId, model);
        if (descriptor is null)
            return null;

        string? generatedSecret = null;
        if (descriptor.ClientType == ClientTypes.Confidential)
        {
            generatedSecret = GenerateClientSecret();
            descriptor.ClientSecret = generatedSecret;
        }

        await applicationManager.CreateAsync(descriptor, ct);

        logger.LogInformation(
            "Cliente OAuth2 criado. ClientId: {ClientId}, ClientType: {ClientType}, GrantTypes: {GrantTypes}, Scopes: {Scopes}",
            normalizedClientId,
            descriptor.ClientType,
            string.Join(" ", model.GrantTypes),
            string.Join(" ", model.Scopes));

        return new OAuthClientSecretResultViewModel
        {
            ClientId = normalizedClientId,
            ClientSecret = generatedSecret
        };
    }

    public async Task<bool> AtualizarClienteAsync(string clientId, SaveOAuthClientViewModel model, CancellationToken ct = default)
    {
        var app = await applicationManager.FindByClientIdAsync(clientId, ct);
        if (app is null)
        {
            notificador.Handle("Cliente OAuth2 não encontrado.");
            return false;
        }

        if (!await ValidateScopesExistAsync(model.Scopes, ct))
            return false;

        var descriptor = new OpenIddictApplicationDescriptor();
        await applicationManager.PopulateAsync(descriptor, app, ct);

        var updated = BuildDescriptor(clientId, model, existingSecret: descriptor.ClientSecret);
        if (updated is null)
            return false;

        if (updated.ClientType == ClientTypes.Public)
            updated.ClientSecret = null;

        await applicationManager.UpdateAsync(app, updated, ct);

        logger.LogInformation(
            "Cliente OAuth2 atualizado. ClientId: {ClientId}, ClientType: {ClientType}, GrantTypes: {GrantTypes}, Scopes: {Scopes}",
            clientId,
            updated.ClientType,
            string.Join(" ", model.GrantTypes),
            string.Join(" ", model.Scopes));

        return true;
    }

    public async Task<OAuthClientSecretResultViewModel?> RotacionarSecretAsync(string clientId, CancellationToken ct = default)
    {
        var app = await applicationManager.FindByClientIdAsync(clientId, ct);
        if (app is null)
        {
            notificador.Handle("Cliente OAuth2 não encontrado.");
            return null;
        }

        var clientType = await applicationManager.GetClientTypeAsync(app, ct);
        if (!string.Equals(clientType, ClientTypes.Confidential, StringComparison.OrdinalIgnoreCase))
        {
            notificador.Handle("Apenas clientes confidenciais possuem ClientSecret.");
            return null;
        }

        var descriptor = new OpenIddictApplicationDescriptor();
        await applicationManager.PopulateAsync(descriptor, app, ct);

        var newSecret = GenerateClientSecret();
        descriptor.ClientSecret = newSecret;

        await applicationManager.UpdateAsync(app, descriptor, ct);

        logger.LogWarning(
            "ClientSecret rotacionado para cliente OAuth2 confidencial. ClientId: {ClientId}",
            clientId);

        return new OAuthClientSecretResultViewModel
        {
            ClientId = clientId,
            ClientSecret = newSecret
        };
    }

    public async Task<bool> RemoverClienteAsync(string clientId, CancellationToken ct = default)
    {
        if (string.Equals(clientId.Trim(), ReservedClientId, StringComparison.OrdinalIgnoreCase))
        {
            logger.LogWarning("Tentativa bloqueada de remover cliente OAuth2 reservado. ClientId: {ClientId}", clientId);
            notificador.Handle($"O cliente padrão '{ReservedClientId}' não pode ser removido.");
            return false;
        }

        var app = await applicationManager.FindByClientIdAsync(clientId, ct);
        if (app is null)
        {
            notificador.Handle("Cliente OAuth2 não encontrado.");
            return false;
        }

        await applicationManager.DeleteAsync(app, ct);
        logger.LogWarning("Cliente OAuth2 removido. ClientId: {ClientId}", clientId);
        return true;
    }

    // ── Scopes OAuth 2.0 ─────────────────────────────────────────────────────

    public async Task<List<OAuthScopeViewModel>> ListarScopesAsync(CancellationToken ct = default)
    {
        var result = new List<OAuthScopeViewModel>();
        await foreach (var scope in scopeManager.ListAsync(cancellationToken: ct))
        {
            var resources = await scopeManager.GetResourcesAsync(scope, ct);
            result.Add(new OAuthScopeViewModel
            {
                Id = await scopeManager.GetIdAsync(scope, ct) ?? string.Empty,
                Name = await scopeManager.GetNameAsync(scope, ct) ?? string.Empty,
                DisplayName = await scopeManager.GetDisplayNameAsync(scope, ct) ?? string.Empty,
                Resources = resources.ToList()
            });
        }

        return result.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<bool> CriarScopeAsync(OAuthScopeViewModel model, CancellationToken ct = default)
    {
        var scopeName = model.Name.Trim().ToLowerInvariant();
        if (await scopeManager.FindByNameAsync(scopeName, ct) is not null)
        {
            notificador.Handle($"O scope '{scopeName}' já existe.");
            return false;
        }

        var descriptor = new OpenIddictScopeDescriptor
        {
            Name = scopeName,
            DisplayName = string.IsNullOrWhiteSpace(model.DisplayName) ? scopeName : model.DisplayName.Trim()
        };

        foreach (var resource in model.Resources
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(NormalizeResource)
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            descriptor.Resources.Add(resource);
        }

        await scopeManager.CreateAsync(descriptor, ct);
        logger.LogInformation(
            "Scope OAuth2 criado. ScopeName: {ScopeName}, Resources: {Resources}",
            scopeName,
            string.Join(" ", descriptor.Resources));
        return true;
    }

    public async Task<bool> AtualizarScopeAsync(string name, OAuthScopeViewModel model, CancellationToken ct = default)
    {
        var scopeName = name.Trim().ToLowerInvariant();
        var scope = await scopeManager.FindByNameAsync(scopeName, ct);
        if (scope is null)
        {
            notificador.Handle("Scope OAuth2 não encontrado.");
            return false;
        }

        var descriptor = new OpenIddictScopeDescriptor();
        await scopeManager.PopulateAsync(descriptor, scope, ct);

        descriptor.DisplayName = string.IsNullOrWhiteSpace(model.DisplayName)
            ? scopeName
            : model.DisplayName.Trim();

        descriptor.Resources.Clear();
        foreach (var resource in model.Resources
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(NormalizeResource)
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            descriptor.Resources.Add(resource);
        }

        if (string.Equals(scopeName, ReservedScopeName, StringComparison.OrdinalIgnoreCase) &&
            !descriptor.Resources.Contains("AUTH", StringComparer.OrdinalIgnoreCase))
        {
            descriptor.Resources.Add("AUTH");
        }

        await scopeManager.UpdateAsync(scope, descriptor, ct);
        logger.LogInformation(
            "Scope OAuth2 atualizado. ScopeName: {ScopeName}, Resources: {Resources}",
            scopeName,
            string.Join(" ", descriptor.Resources));
        return true;
    }

    private async Task<bool> ValidateScopesExistAsync(IEnumerable<string> requestedScopes, CancellationToken ct)
    {
        var unknown = new List<string>();

        foreach (var rawScope in requestedScopes
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim().ToLowerInvariant())
            .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (StandardOidcScopes.Contains(rawScope))
                continue;

            if (await scopeManager.FindByNameAsync(rawScope, ct) is null)
                unknown.Add(rawScope);
        }

        if (unknown.Count > 0)
        {
            notificador.Handle(
                $"Scope(s) não cadastrado(s) na Identix: {string.Join(", ", unknown)}. Cadastre o scope antes de vinculá-lo ao cliente.");
            return false;
        }

        return true;
    }

    public async Task<bool> RemoverScopeAsync(string name, CancellationToken ct = default)
    {
        var normalized = name.Trim().ToLowerInvariant();
        if (normalized == ReservedScopeName)
        {
            logger.LogWarning("Tentativa bloqueada de remover scope OAuth2 reservado. ScopeName: {ScopeName}", normalized);
            notificador.Handle($"O scope padrão '{ReservedScopeName}' não pode ser removido.");
            return false;
        }

        var scope = await scopeManager.FindByNameAsync(normalized, ct);
        if (scope is null)
        {
            notificador.Handle("Scope OAuth2 não encontrado.");
            return false;
        }

        await scopeManager.DeleteAsync(scope, ct);
        logger.LogWarning("Scope OAuth2 removido. ScopeName: {ScopeName}", normalized);
        return true;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private OpenIddictApplicationDescriptor? BuildDescriptor(
        string clientId,
        SaveOAuthClientViewModel model,
        string? existingSecret = null)
    {
        var normalizedType = model.ClientType.Trim().ToLowerInvariant();
        if (normalizedType is not (ClientTypes.Public or ClientTypes.Confidential))
        {
            notificador.Handle("ClientType deve ser 'public' ou 'confidential'.");
            return null;
        }

        var grants = model.GrantTypes
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(g => g.Trim().ToLowerInvariant())
            .Distinct()
            .ToList();

        if (grants.Count == 0)
        {
            notificador.Handle("Informe ao menos um Grant Type.");
            return null;
        }

        if (normalizedType == ClientTypes.Public && grants.Contains(GrantTypes.ClientCredentials))
        {
            notificador.Handle("Clientes públicos não podem utilizar o fluxo 'client_credentials'.");
            return null;
        }

        if (normalizedType == ClientTypes.Public && model.AllowIntrospection)
        {
            notificador.Handle("Apenas clientes confidenciais podem habilitar Token Introspection.");
            return null;
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            DisplayName = model.DisplayName.Trim(),
            ClientType = normalizedType,
            ConsentType = ConsentTypes.Implicit,
            ClientSecret = existingSecret
        };

        descriptor.Permissions.Add(Permissions.Endpoints.Token);
        descriptor.Permissions.Add(Permissions.Endpoints.Revocation);

        if (model.AllowIntrospection && normalizedType == ClientTypes.Confidential)
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);

        if (grants.Contains(GrantTypes.AuthorizationCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
            descriptor.Permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);

            if (model.RequirePkce || normalizedType == ClientTypes.Public)
                descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (grants.Contains(GrantTypes.RefreshToken))
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);

        if (grants.Contains(GrantTypes.ClientCredentials))
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);

        foreach (var scope in model.Scopes
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim().ToLowerInvariant())
            .Distinct())
        {
            descriptor.Permissions.Add($"{Permissions.Prefixes.Scope}{scope}");
        }

        foreach (var rawUri in model.RedirectUris.Where(u => !string.IsNullOrWhiteSpace(u)))
        {
            if (!TryParseStrictUri(rawUri, out var uri))
            {
                notificador.Handle($"RedirectUri inválida: '{rawUri}'.");
                return null;
            }
            descriptor.RedirectUris.Add(uri);
        }

        if (grants.Contains(GrantTypes.AuthorizationCode) && descriptor.RedirectUris.Count == 0)
        {
            notificador.Handle("Clientes com 'authorization_code' exigem ao menos uma RedirectUri válida.");
            return null;
        }

        foreach (var rawUri in model.PostLogoutRedirectUris.Where(u => !string.IsNullOrWhiteSpace(u)))
        {
            if (!TryParseStrictUri(rawUri, out var uri))
            {
                notificador.Handle($"PostLogoutRedirectUri inválida: '{rawUri}'.");
                return null;
            }
            descriptor.PostLogoutRedirectUris.Add(uri);
        }

        return descriptor;
    }

    private async Task<OAuthClientViewModel> MapClientAsync(object app, CancellationToken ct)
    {
        var permissions = await applicationManager.GetPermissionsAsync(app, ct);
        var requirements = await applicationManager.GetRequirementsAsync(app, ct);
        var redirectUris = await applicationManager.GetRedirectUrisAsync(app, ct);
        var postLogoutUris = await applicationManager.GetPostLogoutRedirectUrisAsync(app, ct);

        return new OAuthClientViewModel
        {
            Id = await applicationManager.GetIdAsync(app, ct) ?? string.Empty,
            ClientId = await applicationManager.GetClientIdAsync(app, ct) ?? string.Empty,
            DisplayName = await applicationManager.GetDisplayNameAsync(app, ct) ?? string.Empty,
            ClientType = await applicationManager.GetClientTypeAsync(app, ct) ?? ClientTypes.Public,
            RequirePkce = requirements.Contains(Requirements.Features.ProofKeyForCodeExchange),
            AllowIntrospection = permissions.Contains(Permissions.Endpoints.Introspection),
            RedirectUris = redirectUris.ToList(),
            PostLogoutRedirectUris = postLogoutUris.ToList(),
            GrantTypes = permissions
                .Where(p => p.StartsWith(Permissions.Prefixes.GrantType, StringComparison.Ordinal))
                .Select(p => p[Permissions.Prefixes.GrantType.Length..])
                .ToList(),
            Scopes = permissions
                .Where(p => p.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
                .Select(p => p[Permissions.Prefixes.Scope.Length..])
                .ToList()
        };
    }

    private bool TryParseStrictUri(string rawUri, out Uri uri)
    {
        var trimmed = rawUri.Trim();
        if (trimmed.Contains('*') ||
            !Uri.TryCreate(trimmed, UriKind.Absolute, out uri!) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            uri = null!;
            return false;
        }

        // Em produção exige HTTPS (permite HTTP apenas em loopback conforme RFC 8252 para apps nativos/dev)
        var isDevelopment = hostEnvironment?.IsDevelopment() ?? false;
        if (!isDevelopment && uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
        {
            uri = null!;
            return false;
        }

        return true;
    }

    private static string GenerateClientSecret() =>
        Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    private static string NormalizeResource(string name) =>
        name.Trim().TrimEnd(':').ToUpperInvariant();

    private static string ToScopeName(string normalizedResource)
    {
        var slug = Regex.Replace(normalizedResource.ToLowerInvariant(), @"[^a-z0-9._-]+", "-").Trim('-');
        return string.IsNullOrWhiteSpace(slug) ? string.Empty : $"{slug}.api";
    }
}
