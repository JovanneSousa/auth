using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Options;
using Wolverine;

namespace Identix.Infra.Messaging;

public sealed class WolverineMessageBusAdapter : IIntegrationMessageBus
{
    private readonly IMessageBus _wolverineBus;
    private readonly ICorrelationIdAccessor _correlationIdAccessor;
    private readonly MessagingSettings _settings;

    public WolverineMessageBusAdapter(
        IMessageBus wolverineBus,
        ICorrelationIdAccessor correlationIdAccessor,
        IOptions<MessagingSettings> settings)
    {
        _wolverineBus = wolverineBus ?? throw new ArgumentNullException(nameof(wolverineBus));
        _correlationIdAccessor = correlationIdAccessor ?? throw new ArgumentNullException(nameof(correlationIdAccessor));
        _settings = settings?.Value ?? new MessagingSettings();
    }

    public async Task PublishAsync<TMessage>(
        TMessage message,
        CancellationToken ct = default)
        where TMessage : class
    {
        ArgumentNullException.ThrowIfNull(message);
        ct.ThrowIfCancellationRequested();

        var options = BuildDeliveryOptions();
        await _wolverineBus.PublishAsync(message, options).ConfigureAwait(false);
    }

    public async Task<TResponse> RequestAsync<TRequest, TResponse>(
        TRequest request,
        CancellationToken ct = default)
        where TRequest : class
        where TResponse : class
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        var options = BuildDeliveryOptions();
        var timeoutSeconds = _settings.RequestTimeoutSeconds > 0
            ? _settings.RequestTimeoutSeconds
            : 30;
        var timeout = TimeSpan.FromSeconds(timeoutSeconds);

        return await _wolverineBus
            .InvokeAsync<TResponse>(request, options, ct, timeout)
            .ConfigureAwait(false);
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
