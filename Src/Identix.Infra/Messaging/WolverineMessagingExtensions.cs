using System.Text.Json;
using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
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

        settings.Validate(emailEventType.Name, userRegisteredEventType.Name);

        var emailRoute = settings.GetRequiredRoute(emailEventType.Name);
        var userRoute = settings.GetRequiredRoute(userRegisteredEventType.Name);

        services.Configure<MessagingSettings>(section);
        services.AddScoped<IIntegrationMessageBus, WolverineMessageBusAdapter>();

        host.UseWolverine(opts =>
        {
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
                .UseRabbitMq(new Uri(settings.RabbitMq.Uri))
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

                if (!string.IsNullOrWhiteSpace(userRoute.Queue))
                    ex.BindQueue(userRoute.Queue, userRoute.RoutingKey);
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

        return host;
    }
}
