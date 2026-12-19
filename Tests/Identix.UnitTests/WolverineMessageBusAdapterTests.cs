using Identix.Application.Events;
using Identix.Domain.Ports.Messaging;
using Identix.Infra.Messaging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Wolverine;
using Xunit;

namespace Identix.UnitTests;

public class WolverineMessageBusAdapterTests
{
    private readonly Mock<IMessageBus> _wolverineBusMock = new();
    private readonly Mock<ICorrelationIdAccessor> _correlationIdAccessorMock = new();

    public WolverineMessageBusAdapterTests()
    {
        _correlationIdAccessorMock
            .Setup(x => x.GetCorrelationId())
            .Returns("corr-adapter-001");
    }

    [Fact]
    public async Task PublishAsync_DeveDelegarParaWolverinePropagandoCorrelationId()
    {
        DeliveryOptions? capturedOptions = null;
        var evento = new EmailIntegrationEvent
        {
            EventId = "evt-1",
            SchemaVersion = "1.0",
            SourceService = "identix-api",
            To = "user@teste.com",
            Subject = "Assunto",
            HtmlBody = "<p>Oi</p>",
            TextBody = "Oi",
            FromName = "Identix"
        };

        _wolverineBusMock
            .Setup(x => x.PublishAsync(evento, It.IsAny<DeliveryOptions?>()))
            .Callback<EmailIntegrationEvent, DeliveryOptions?>((_, opts) => capturedOptions = opts)
            .Returns(ValueTask.CompletedTask);

        var sut = CreateSut(timeoutSeconds: 15);

        await sut.PublishAsync(evento);

        _wolverineBusMock.Verify(x => x.PublishAsync(evento, It.IsAny<DeliveryOptions?>()), Times.Once);
        Assert.NotNull(capturedOptions);
        Assert.Equal("corr-adapter-001", capturedOptions!.CorrelationId);
        Assert.Equal("corr-adapter-001", capturedOptions.Headers["X-Correlation-Id"]);
    }

    [Fact]
    public async Task RequestAsync_DeveDelegarParaInvokeAsyncComTimeoutECorrelationId()
    {
        DeliveryOptions? capturedOptions = null;
        TimeSpan? capturedTimeout = null;
        var request = new UsuarioRegistradoIntegrationEvent
        {
            Id = "u1",
            Nome = "User",
            Email = "user@teste.com"
        };
        var expectedResponse = IntegrationResponse.Success();

        _wolverineBusMock
            .Setup(x => x.InvokeAsync<IntegrationResponse>(
                request,
                It.IsAny<DeliveryOptions>(),
                It.IsAny<CancellationToken>(),
                It.IsAny<TimeSpan?>()))
            .Callback<object, DeliveryOptions, CancellationToken, TimeSpan?>((_, opts, _, timeout) =>
            {
                capturedOptions = opts;
                capturedTimeout = timeout;
            })
            .ReturnsAsync(expectedResponse);

        var sut = CreateSut(timeoutSeconds: 45);

        var response = await sut.RequestAsync<UsuarioRegistradoIntegrationEvent, IntegrationResponse>(request);

        Assert.Same(expectedResponse, response);
        Assert.NotNull(capturedOptions);
        Assert.Equal("corr-adapter-001", capturedOptions!.CorrelationId);
        Assert.Equal(TimeSpan.FromSeconds(45), capturedTimeout);
    }

    [Fact]
    public async Task PublishAsync_ComCancellationTokenCancelado_DeveLancarOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var sut = CreateSut();

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            sut.PublishAsync(new UsuarioRegistradoIntegrationEvent(), cts.Token));

        _wolverineBusMock.Verify(
            x => x.PublishAsync(It.IsAny<UsuarioRegistradoIntegrationEvent>(), It.IsAny<DeliveryOptions?>()),
            Times.Never);
    }

    [Fact]
    public void MessagingSettings_Validate_SemUriValida_DeveLancarInvalidOperationException()
    {
        var settings = new MessagingSettings
        {
            RabbitMq = new RabbitMqSettings { Uri = "" },
            RequestTimeoutSeconds = 30
        };

        var ex = Assert.Throws<InvalidOperationException>(() =>
            settings.Validate(nameof(EmailIntegrationEvent)));

        Assert.Contains("Messaging:RabbitMq:Uri", ex.Message);
    }

    [Fact]
    public void MessagingSettings_Validate_SemRotaObrigatoria_DeveLancarInvalidOperationException()
    {
        var settings = new MessagingSettings
        {
            RabbitMq = new RabbitMqSettings { Uri = "amqp://guest:guest@localhost:5672" },
            RequestTimeoutSeconds = 30
        };

        var ex = Assert.Throws<InvalidOperationException>(() =>
            settings.Validate(nameof(EmailIntegrationEvent)));

        Assert.Contains(nameof(EmailIntegrationEvent), ex.Message);
    }

    [Fact]
    public void MessagingSettings_Validate_ConfiguracaoCompleta_NaoDeveLancarExcecao()
    {
        var settings = new MessagingSettings
        {
            RabbitMq = new RabbitMqSettings { Uri = "amqp://guest:guest@localhost:5672" },
            RequestTimeoutSeconds = 30,
            Routes = new Dictionary<string, MessagingRouteSettings>
            {
                [nameof(EmailIntegrationEvent)] = new()
                {
                    Exchange = "notification-service-exchange",
                    RoutingKey = "email.prioridade.alta"
                }
            }
        };

        var exception = Record.Exception(() => settings.Validate(nameof(EmailIntegrationEvent)));

        Assert.Null(exception);
    }

    [Fact]
    public void MessagingSettings_Validate_QuandoDesabilitado_NaoDeveExigirUriOuRotas()
    {
        var settings = new MessagingSettings
        {
            Enabled = false,
            RabbitMq = new RabbitMqSettings { Uri = "" }
        };

        var exception = Record.Exception(() => settings.Validate(nameof(EmailIntegrationEvent)));

        Assert.Null(exception);
    }

    [Fact]
    public async Task OfflineIntegrationMessageBus_PublishAsync_DeveLancarMessagingUnavailableException()
    {
        var sut = new OfflineIntegrationMessageBus(
            MessagingAvailabilityState.Offline("Broker indisponível"),
            NullLogger<OfflineIntegrationMessageBus>.Instance);

        await Assert.ThrowsAsync<MessagingUnavailableException>(() =>
            sut.PublishAsync(new UsuarioRegistradoIntegrationEvent()));
    }

    [Fact]
    public async Task OfflineIntegrationMessageBus_RequestAsync_DeveLancarMessagingUnavailableException()
    {
        var sut = new OfflineIntegrationMessageBus(
            MessagingAvailabilityState.Offline("Broker indisponível"),
            NullLogger<OfflineIntegrationMessageBus>.Instance);

        await Assert.ThrowsAsync<MessagingUnavailableException>(() =>
            sut.RequestAsync<UsuarioRegistradoIntegrationEvent, IntegrationResponse>(
                new UsuarioRegistradoIntegrationEvent()));
    }

    [Fact]
    public async Task WolverineMessageBusAdapter_QuandoOffline_DeveLancarMessagingUnavailableExceptionSemChamarWolverine()
    {
        var sut = new WolverineMessageBusAdapter(
            _wolverineBusMock.Object,
            _correlationIdAccessorMock.Object,
            Options.Create(new MessagingSettings()),
            MessagingAvailabilityState.Offline("RabbitMQ offline"));

        await Assert.ThrowsAsync<MessagingUnavailableException>(() =>
            sut.PublishAsync(new UsuarioRegistradoIntegrationEvent()));

        _wolverineBusMock.Verify(
            x => x.PublishAsync(It.IsAny<UsuarioRegistradoIntegrationEvent>(), It.IsAny<DeliveryOptions?>()),
            Times.Never);
    }

    private WolverineMessageBusAdapter CreateSut(int timeoutSeconds = 30) =>
        new(
            _wolverineBusMock.Object,
            _correlationIdAccessorMock.Object,
            Options.Create(new MessagingSettings { RequestTimeoutSeconds = timeoutSeconds }));
}
