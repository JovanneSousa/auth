using Asp.Versioning;
using Identix.API.Services;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Jovanne.Jwks.Client.Extensions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Identix.API.Controllers.V2;

/// <summary>
/// Controller v2 responsável pela gestão administrativa de Clients e Scopes OAuth 2.0 / OIDC.
/// </summary>
[ApiController]
[ApiVersion("2.0")]
[Route("api/v{version:apiVersion}/oauth")]
[Authorize]
public sealed class OAuthClientsController(
    INotificador notificador,
    OAuthManagementService oauthService,
    ISystemService systemService) : ApiController(notificador)
{
    [HttpGet("clients")]
    [ClaimsAuthorize("AUTH:LER")]
    public async Task<ActionResult<List<OAuthClientViewModel>>> ListarClientes(CancellationToken ct) =>
        CustomResponse(await oauthService.ListarClientesAsync(ct));

    [HttpGet("clients/{clientId}")]
    [ClaimsAuthorize("AUTH:LER")]
    public async Task<ActionResult<OAuthClientViewModel>> ObterCliente(string clientId, CancellationToken ct) =>
        CustomResponse(await oauthService.ObterClientePorClientIdAsync(clientId, ct));

    [HttpPost("clients")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<OAuthClientSecretResultViewModel>> CriarCliente(
        SaveOAuthClientViewModel model,
        CancellationToken ct) =>
        CustomResponse(await oauthService.CriarClienteAsync(model, ct));

    [HttpPut("clients/{clientId}")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<bool>> AtualizarCliente(
        string clientId,
        SaveOAuthClientViewModel model,
        CancellationToken ct) =>
        CustomResponse(await oauthService.AtualizarClienteAsync(clientId, model, ct));

    [HttpPost("clients/{clientId}/rotate-secret")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<OAuthClientSecretResultViewModel>> RotacionarSecret(
        string clientId,
        CancellationToken ct) =>
        CustomResponse(await oauthService.RotacionarSecretAsync(clientId, ct));

    [HttpDelete("clients/{clientId}")]
    [ClaimsAuthorize("AUTH:EXCLUIR")]
    public async Task<ActionResult<bool>> RemoverCliente(string clientId, CancellationToken ct) =>
        CustomResponse(await oauthService.RemoverClienteAsync(clientId, ct));

    [HttpGet("scopes")]
    [ClaimsAuthorize("AUTH:LER")]
    public async Task<ActionResult<List<OAuthScopeViewModel>>> ListarScopes(CancellationToken ct) =>
        CustomResponse(await oauthService.ListarScopesAsync(ct));

    [HttpPost("scopes")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<bool>> CriarScope(OAuthScopeViewModel model, CancellationToken ct) =>
        CustomResponse(await oauthService.CriarScopeAsync(model, ct));

    [HttpPut("scopes/{name}")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<bool>> AtualizarScope(string name, OAuthScopeViewModel model, CancellationToken ct) =>
        CustomResponse(await oauthService.AtualizarScopeAsync(name, model, ct));

    [HttpPost("scopes/sync-systems")]
    [ClaimsAuthorize("AUTH:ESCREVER")]
    public async Task<ActionResult<int>> SincronizarScopesSistemas(CancellationToken ct)
    {
        var sistemas = await systemService.ObterTodosSistemasAsync();
        var syncedCount = await oauthService.SyncAllSystemScopesAsync(sistemas.Select(s => s.Name), ct);
        return CustomResponse(syncedCount);
    }

    [HttpDelete("scopes/{name}")]
    [ClaimsAuthorize("AUTH:EXCLUIR")]
    public async Task<ActionResult<bool>> RemoverScope(string name, CancellationToken ct) =>
        CustomResponse(await oauthService.RemoverScopeAsync(name, ct));
}
