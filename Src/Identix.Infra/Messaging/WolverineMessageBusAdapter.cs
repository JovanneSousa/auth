using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using RabbitMQ.Client.Exceptions;
using Wolverine;

namespace Identix.Infra.Messaging;

public sealed class WolverineMessageBusAdapter : IIntegrationMessageBus
{
    private readonly IMessageBus _wolverineBus;
    private readonly ICorrelationIdAccessor _correlationIdAccessor;
    private readonly MessagingSettings _settings;
    private readonly MessagingAvailabilityState? _availability;
    private readonly ILogger<WolverineMessageBusAdapter>? _logger;

    public WolverineMessageBusAdapter(
        IMessageBus wolverineBus,
        ICorrelationIdAccessor correlationIdAccessor,
        IOptions<MessagingSettings> settings,
        MessagingAvailabilityState? availability = null,
        ILogger<WolverineMessageBusAdapter>? logger = null)
    {
        _wolverineBus = wolverineBus ?? throw new ArgumentNullException(nameof(wolverineBus));
        _correlationIdAccessor = correlationIdAccessor ?? throw new ArgumentNullException(nameof(correlationIdAccessor));
        _settings = settings?.Value ?? new MessagingSettings();
        _availability = availability;
        _logger = logger;
    }

    public async Task PublishAsync<TMessage>(
        TMessage message,
        CancellationToken ct = default)
        where TMessage : class
    {
        ArgumentNullException.ThrowIfNull(message);
        ct.ThrowIfCancellationRequested();

        EnsureOnline(typeof(TMessage).Name);

        var options = BuildDeliveryOptions();
        try
        {
            await _wolverineBus.PublishAsync(message, options).ConfigureAwait(false);
        }
        catch (BrokerUnreachableException ex)
        {
            _logger?.LogWarning(
                ex,
                "RabbitMQ indisponível ao publicar {MessageType}.",
                typeof(TMessage).Name);
            throw new MessagingUnavailableException(innerException: ex);
        }
    }

    public async Task<TResponse> RequestAsync<TRequest, TResponse>(
        TRequest request,
        CancellationToken ct = default)
        where TRequest : class
        where TResponse : class
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        EnsureOnline(typeof(TRequest).Name);

        var options = BuildDeliveryOptions();
        var timeoutSeconds = _settings.RequestTimeoutSeconds > 0
            ? _settings.RequestTimeoutSeconds
            : 30;
        var timeout = TimeSpan.FromSeconds(timeoutSeconds);

        try
        {
            return await _wolverineBus
                .InvokeAsync<TResponse>(request, options, ct, timeout)
                .ConfigureAwait(false);
        }
        catch (BrokerUnreachableException ex)
        {
            _logger?.LogWarning(
                ex,
                "RabbitMQ indisponível ao enviar requisição {RequestType}.",
                typeof(TRequest).Name);
            throw new MessagingUnavailableException(innerException: ex);
        }
    }

    private void EnsureOnline(string messageType)
    {
        if (_availability is { IsOnline: false })
        {
            _logger?.LogWarning(
                "Mensageria offline: não foi possível enviar {MessageType}. Motivo: {Reason}",
                messageType,
                _availability.OfflineReason ?? MessagingUnavailableException.DefaultMessage);
            throw new MessagingUnavailableException();
        }
    }

    private DeliveryOptions BuildDeliveryOptions()
    {
        var options = new DeliveryOptions();
        var correlationId = _correlationIdAccessor.GetCorrelationId();

        if (!string.IsNullOrWhiteSpace(correlationId))
        {
            options.CorrelationId = correlationId;
            options.WithHeader("X-Correlation-Id", correlationId);
        }

        return options;
    }
}
