namespace Identix.Domain.Ports.Messaging;

/// <summary>
/// Porta de mensageria para publicação de eventos de integração entre serviços.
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
}
