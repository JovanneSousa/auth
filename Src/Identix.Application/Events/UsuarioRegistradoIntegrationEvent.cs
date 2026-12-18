using Wolverine.Attributes;

namespace Identix.Application.Events;

/// <summary>
/// Contrato de integração enviado via RPC para registrar usuário em sistemas dependentes (ex.: Fin-API).
/// </summary>
[MessageIdentity("usuario.registrado")]
public sealed class UsuarioRegistradoIntegrationEvent
{
    public string Id { get; set; } = string.Empty;
    public string Nome { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
}
