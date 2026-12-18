using Identix.Application.Events;
using Identix.Infra.Messaging;

namespace Identix.API.Configuration;

public static class MessageBusConfig
{
    public static WebApplicationBuilder AddMessageBus(this WebApplicationBuilder builder)
    {
        builder.Host.AddWolverineMessaging(
            builder.Services,
            builder.Configuration,
            typeof(EmailIntegrationEvent),
            typeof(UsuarioRegistradoIntegrationEvent));

        return builder;
    }
}
