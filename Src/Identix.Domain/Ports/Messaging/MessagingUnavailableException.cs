namespace Identix.Domain.Ports.Messaging;

/// <summary>
/// Exceção lançada quando o broker de mensageria está offline ou desabilitado
/// e não é possível enviar mensagens no momento.
/// </summary>
public sealed class MessagingUnavailableException : InvalidOperationException
{
    public const string DefaultMessage =
        "O serviço de mensageria (RabbitMQ) está offline. Não é possível enviar mensagens no momento.";

    public MessagingUnavailableException(string? message = null, Exception? innerException = null)
        : base(string.IsNullOrWhiteSpace(message) ? DefaultMessage : message, innerException)
    {
    }
}
