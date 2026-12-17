using Auth.Domain.Ports.Logging;

namespace Auth.Api.Middlewares;

/// <summary>
/// Garante um identificador de correlação (X-Correlation-Id) em todas as requisições HTTP
/// e injeta CorrelationId + RemoteIp no escopo estruturado de log via porta IAppLogger.
/// </summary>
public sealed class CorrelationIdMiddleware(RequestDelegate next, IAppLogger<CorrelationIdMiddleware> logger)
{
    public const string HeaderName = "X-Correlation-Id";
    public const string ItemKey = "CorrelationId";

    public async Task InvokeAsync(HttpContext context)
    {
        var correlationId = ResolveCorrelationId(context);
        context.Items[ItemKey] = correlationId;

        context.Response.OnStarting(() =>
        {
            context.Response.Headers[HeaderName] = correlationId;
            return Task.CompletedTask;
        });

        var remoteIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        using (logger.BeginScope(new Dictionary<string, object?>
        {
            ["CorrelationId"] = correlationId,
            ["RemoteIp"] = remoteIp
        }))
        {
            await next(context);
        }
    }

    private static string ResolveCorrelationId(HttpContext context)
    {
        if (context.Request.Headers.TryGetValue(HeaderName, out var incoming) &&
            !string.IsNullOrWhiteSpace(incoming.ToString()))
        {
            var value = incoming.ToString().Trim();
            if (value.Length <= 128)
                return value;
        }

        return context.TraceIdentifier ?? Guid.NewGuid().ToString("N");
    }
}
