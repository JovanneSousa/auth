using System.Net.Sockets;
using System.Text.Json;
using Identix.Domain.Ports.Messaging;
using JasperFx.CodeGeneration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Wolverine;
using Wolverine.ErrorHandling;
using Wolverine.RabbitMQ;

namespace Identix.Infra.Messaging;

public static class WolverineMessagingExtensions
{
    public static IHostBuilder AddWolverineMessaging(
        this IHostBuilder host,
        IServiceCollection services,
        IConfiguration configuration,
        Type emailEventType,
        Type userRegisteredEventType)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(emailEventType);
        ArgumentNullException.ThrowIfNull(userRegisteredEventType);

        var section = configuration.GetSection(MessagingSettings.SectionName);
        var settings = section.Get<MessagingSettings>() ?? new MessagingSettings();

        services.Configure<MessagingSettings>(section);

        if (!settings.Enabled)
        {
            RegisterOfflineMessaging(
                services,
                "Mensageria desabilitada via configuração (Messaging:Enabled=false).");
            return host;
        }

        settings.Validate(emailEventType.Name, userRegisteredEventType.Name);

        var rabbitUri = new Uri(settings.RabbitMq.Uri);
        var timeoutSeconds = settings.StartupConnectionTimeoutSeconds > 0
            ? settings.StartupConnectionTimeoutSeconds
            : 5;

        if (!TryProbeBrokerConnectivity(rabbitUri, TimeSpan.FromSeconds(timeoutSeconds), out var failureReason))
        {
            RegisterOfflineMessaging(
                services,
                $"Não foi possível conectar ao RabbitMQ em {rabbitUri.Host}:{GetPort(rabbitUri)} ({failureReason}).");
            return host;
        }

        var emailRoute = settings.GetRequiredRoute(emailEventType.Name);
        var userRoute = settings.GetRequiredRoute(userRegisteredEventType.Name);

        var availability = new MessagingAvailabilityState();
        services.AddSingleton(availability);
        services.AddScoped<IIntegrationMessageBus, WolverineMessageBusAdapter>();

        host.UseWolverine(opts =>
        {
            opts.CodeGeneration.TypeLoadMode = TypeLoadMode.Static;

            opts.UseSystemTextJsonForSerialization(json =>
            {
                json.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            });

            opts.RegisterMessageType(typeof(IntegrationResponse));

            opts.Policies.OnAnyException()
                .RetryWithCooldown(
                    TimeSpan.FromMilliseconds(200),
                    TimeSpan.FromMilliseconds(500),
                    TimeSpan.FromSeconds(1));

            var rabbit = opts
                .UseRabbitMq(rabbitUri)
                .AutoProvision();

            rabbit.DeclareExchange(emailRoute.Exchange, ex =>
            {
                ex.ExchangeType = ExchangeType.Topic;
                ex.IsDurable = true;
                ex.AutoDelete = false;
            });

            rabbit.DeclareExchange(userRoute.Exchange, ex =>
            {
                ex.ExchangeType = ExchangeType.Topic;
                ex.IsDurable = true;
                ex.AutoDelete = false;
            });

            opts.PublishMessage(emailEventType)
                .ToRabbitRoutingKey(emailRoute.Exchange, emailRoute.RoutingKey, ex =>
                {
                    ex.ExchangeType = ExchangeType.Topic;
                    ex.IsDurable = true;
                    ex.AutoDelete = false;
                });

            opts.PublishMessage(userRegisteredEventType)
                .ToRabbitRoutingKey(userRoute.Exchange, userRoute.RoutingKey, ex =>
                {
                    ex.ExchangeType = ExchangeType.Topic;
                    ex.IsDurable = true;
                    ex.AutoDelete = false;
                });
        });

        host.ConfigureServices((_, svc) =>
        {
            WrapWolverineHostedServices(svc);
        });

        return host;
    }

    private static void RegisterOfflineMessaging(IServiceCollection services, string reason)
    {
        var state = MessagingAvailabilityState.Offline(reason);
        services.AddSingleton(state);
        services.AddScoped<IIntegrationMessageBus, OfflineIntegrationMessageBus>();
        services.AddHostedService<MessagingOfflineNoticeHostedService>();
    }

    private static int GetPort(Uri uri) =>
        uri.Port > 0
            ? uri.Port
            : uri.Scheme.Equals("amqps", StringComparison.OrdinalIgnoreCase) ? 5671 : 5672;

    private static bool TryProbeBrokerConnectivity(Uri rabbitUri, TimeSpan timeout, out string failureReason)
    {
        try
        {
            using var tcpClient = new TcpClient();
            using var cts = new CancellationTokenSource(timeout);
            tcpClient.ConnectAsync(rabbitUri.Host, GetPort(rabbitUri), cts.Token)
                .AsTask()
                .GetAwaiter()
                .GetResult();

            failureReason = string.Empty;
            return true;
        }
        catch (OperationCanceledException)
        {
            failureReason = $"tempo limite de conexão ({timeout.TotalSeconds:0.#}s) excedido";
            return false;
        }
        catch (Exception ex)
        {
            failureReason = ex.Message;
            return false;
        }
    }

    private static void WrapWolverineHostedServices(IServiceCollection services)
    {
        for (var i = 0; i < services.Count; i++)
        {
            var descriptor = services[i];
            if (descriptor.ServiceType != typeof(IHostedService))
                continue;

            var isWolverineService =
                descriptor.ImplementationType?.Assembly.GetName().Name?.StartsWith("Wolverine", StringComparison.OrdinalIgnoreCase) == true ||
                descriptor.ImplementationInstance?.GetType().Assembly.GetName().Name?.StartsWith("Wolverine", StringComparison.OrdinalIgnoreCase) == true ||
                descriptor.ImplementationFactory?.Method.DeclaringType?.Assembly.GetName().Name?.StartsWith("Wolverine", StringComparison.OrdinalIgnoreCase) == true;

            if (!isWolverineService)
                continue;

            var original = descriptor;
            services[i] = ServiceDescriptor.Singleton<IHostedService>(sp =>
            {
                IHostedService inner;
                if (original.ImplementationInstance is IHostedService instance)
                    inner = instance;
                else if (original.ImplementationFactory is not null)
                    inner = (IHostedService)original.ImplementationFactory(sp);
                else
                    inner = (IHostedService)ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);

                var availability = sp.GetRequiredService<MessagingAvailabilityState>();
                var logger = sp.GetRequiredService<ILogger<ResilientWolverineHostedService>>();
                return new ResilientWolverineHostedService(inner, availability, logger);
            });
        }
    }
}
