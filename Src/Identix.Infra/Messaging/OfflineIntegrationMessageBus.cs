using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identix.Infra.Messaging;

public sealed class MessagingAvailabilityState
{
    public bool IsOnline { get; private set; } = true;
    public string? OfflineReason { get; private set; }

    public void MarkOffline(string reason)
    {
        IsOnline = false;
        OfflineReason = string.IsNullOrWhiteSpace(reason)
            ? MessagingUnavailableException.DefaultMessage
            : reason;
    }

    public static MessagingAvailabilityState Offline(string reason)
    {
        var state = new MessagingAvailabilityState();
        state.MarkOffline(reason);
        return state;
    }
}

public sealed class OfflineIntegrationMessageBus : IIntegrationMessageBus
{
    private readonly MessagingAvailabilityState _availability;
    private readonly ILogger<OfflineIntegrationMessageBus> _logger;

    public OfflineIntegrationMessageBus(
        MessagingAvailabilityState availability,
        ILogger<OfflineIntegrationMessageBus> logger)
    {
        _availability = availability ?? throw new ArgumentNullException(nameof(availability));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public Task PublishAsync<TMessage>(
        TMessage message,
        CancellationToken ct = default)
        where TMessage : class
    {
        ArgumentNullException.ThrowIfNull(message);
        ct.ThrowIfCancellationRequested();

        _logger.LogWarning(
            "Mensageria offline: não foi possível publicar {MessageType}. Motivo: {Reason}",
            typeof(TMessage).Name,
            _availability.OfflineReason ?? MessagingUnavailableException.DefaultMessage);

        throw new MessagingUnavailableException();
    }

    public Task<TResponse> RequestAsync<TRequest, TResponse>(
        TRequest request,
        CancellationToken ct = default)
        where TRequest : class
        where TResponse : class
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();

        _logger.LogWarning(
            "Mensageria offline: não foi possível enviar requisição {RequestType}. Motivo: {Reason}",
            typeof(TRequest).Name,
            _availability.OfflineReason ?? MessagingUnavailableException.DefaultMessage);

        throw new MessagingUnavailableException();
    }
}

internal sealed class MessagingOfflineNoticeHostedService(
    MessagingAvailabilityState availability,
    ILogger<MessagingOfflineNoticeHostedService> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        logger.LogWarning(
            "Mensageria (RabbitMQ) está OFFLINE. A API foi iniciada normalmente, mas não será possível enviar mensagens. Motivo: {Reason}",
            availability.OfflineReason ?? MessagingUnavailableException.DefaultMessage);

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

internal sealed class ResilientWolverineHostedService(
    IHostedService inner,
    MessagingAvailabilityState availability,
    ILogger<ResilientWolverineHostedService> logger) : IHostedService
{
    private bool _started;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await inner.StartAsync(cancellationToken).ConfigureAwait(false);
            _started = true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            availability.MarkOffline(ex.Message);
            logger.LogWarning(
                ex,
                "Falha ao conectar ao RabbitMQ durante a inicialização. A API continuará em execução em modo offline de mensageria e não será possível enviar mensagens.");
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (!_started)
            return;

        try
        {
            await inner.StopAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Erro ao encerrar o serviço de mensageria.");
        }
    }
}
