namespace Identix.Domain.Ports.Messaging;

/// <summary>
/// Porta de mensageria para publicação de eventos e requisições RPC entre serviços.
/// </summary>
public interface IIntegrationMessageBus
{
    /// <summary>
    /// Publica um evento de integração de forma assíncrona (fire-and-forget).
    /// </summary>
    Task PublishAsync<TMessage>(
        TMessage message,
        CancellationToken ct = default)
        where TMessage : class;

    /// <summary>
    /// Envia uma requisição e aguarda resposta de outro serviço (padrão RPC).
    /// </summary>
    Task<TResponse> RequestAsync<TRequest, TResponse>(
        TRequest request,
        CancellationToken ct = default)
        where TRequest : class
        where TResponse : class;
}
