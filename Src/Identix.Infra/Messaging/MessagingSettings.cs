namespace Identix.Infra.Messaging;

public sealed class MessagingSettings
{
    public const string SectionName = "Messaging";

    public bool Enabled { get; set; } = true;
    public int StartupConnectionTimeoutSeconds { get; set; } = 5;
    public RabbitMqSettings RabbitMq { get; set; } = new();
    public int RequestTimeoutSeconds { get; set; } = 30;
    public Dictionary<string, MessagingRouteSettings> Routes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public MessagingRouteSettings GetRequiredRoute(string eventName)
    {
        if (!Routes.TryGetValue(eventName, out var route) || route is null)
            throw new InvalidOperationException(
                $"Rota de mensageria não configurada para '{eventName}' em '{SectionName}:Routes:{eventName}'.");

        if (string.IsNullOrWhiteSpace(route.Exchange))
            throw new InvalidOperationException(
                $"Exchange não configurada para '{eventName}' em '{SectionName}:Routes:{eventName}:Exchange'.");

        if (string.IsNullOrWhiteSpace(route.RoutingKey))
            throw new InvalidOperationException(
                $"RoutingKey não configurada para '{eventName}' em '{SectionName}:Routes:{eventName}:RoutingKey'.");

        return route;
    }

    public void Validate(params string[] requiredRoutes)
    {
        if (!Enabled)
            return;

        if (string.IsNullOrWhiteSpace(RabbitMq?.Uri) ||
            !Uri.TryCreate(RabbitMq.Uri, UriKind.Absolute, out var parsedUri) ||
            (parsedUri.Scheme != "amqp" && parsedUri.Scheme != "amqps"))
        {
            throw new InvalidOperationException(
                $"Configuração obrigatória '{SectionName}:RabbitMq:Uri' ausente ou inválida. Informe uma URI amqp:// ou amqps://.");
        }

        if (RequestTimeoutSeconds <= 0)
            throw new InvalidOperationException(
                $"Configuração '{SectionName}:RequestTimeoutSeconds' deve ser maior que zero.");

        foreach (var routeName in requiredRoutes)
            GetRequiredRoute(routeName);
    }
}

public sealed class RabbitMqSettings
{
    public string Uri { get; set; } = string.Empty;
}

public sealed class MessagingRouteSettings
{
    public string Exchange { get; set; } = string.Empty;
    public string RoutingKey { get; set; } = string.Empty;
}
