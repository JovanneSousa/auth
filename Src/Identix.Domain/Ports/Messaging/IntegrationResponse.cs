namespace Identix.Domain.Ports.Messaging;

/// <summary>
/// Contrato de resposta padronizado para operações de integração síncrona (RPC).
/// </summary>
public sealed class IntegrationResponse
{
    public bool IsValid { get; init; }
    public IReadOnlyList<string> Errors { get; init; } = [];

    public static IntegrationResponse Success() => new()
    {
        IsValid = true,
        Errors = []
    };

    public static IntegrationResponse Failure(params string[] errors) => new()
    {
        IsValid = false,
        Errors = errors is { Length: > 0 }
            ? errors
            : ["Erro de integração"]
    };
}
