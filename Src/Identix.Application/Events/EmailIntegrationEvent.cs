using Messages;

namespace Identix.Application.Events;

/// <summary>
/// Contrato de integração para publicação de e-mails no RabbitMQ.
/// Mantém o nome de tipo <c>EmailIntegrationEvent</c> para preservar o roteamento configurado no MessageBus.
/// </summary>
public class EmailIntegrationEvent : IntegrationEvent
{
    public required string EventId { get; init; }
    public required string SchemaVersion { get; init; }
    public required string SourceService { get; init; }
    public required string To { get; init; }
    public required string Subject { get; init; }
    public required string HtmlBody { get; init; }
    public required string TextBody { get; init; }
    public required string FromName { get; init; }
    public string? ReplyTo { get; init; }
    public bool Sensitive { get; init; }
    public Dictionary<string, string> Metadata { get; init; } = new();
}
