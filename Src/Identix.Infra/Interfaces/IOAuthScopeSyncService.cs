namespace Identix.Infra.Interfaces;

/// <summary>
/// Sincroniza sistemas cadastrados com scopes OAuth 2.0 no OpenIddict.
/// </summary>
public interface IOAuthScopeSyncService
{
    Task EnsureSystemScopeAsync(string systemName, CancellationToken ct = default);
    Task RenameSystemScopeAsync(string oldSystemName, string newSystemName, CancellationToken ct = default);
    Task RemoveSystemScopeAsync(string systemName, CancellationToken ct = default);
    Task<int> SyncAllSystemScopesAsync(IEnumerable<string> systemNames, CancellationToken ct = default);
}
