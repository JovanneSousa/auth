using System.Text.RegularExpressions;
using Identix.Domain.Ports.Logging;

namespace Identix.API.Middlewares;

/// <summary>
/// Garante um identificador de correlação válido (X-Correlation-Id) em todas as requisições HTTP,
/// protege contra log injection via regex e injeta TraceId + CorrelationId + RemoteIp no escopo de log.
/// </summary>
public sealed partial class CorrelationIdMiddleware(RequestDelegate next, IAppLogger<CorrelationIdMiddleware> logger)
{
    public const string HeaderName = "X-Correlation-Id";
    public const string ItemKey = "CorrelationId";

    [GeneratedRegex("^[a-zA-Z0-9._-]{1,64}$", RegexOptions.Compiled)]
    private static partial Regex ValidCorrelationIdRegex();

    public async Task InvokeAsync(HttpContext context)
    {
        var correlationId = ResolveCorrelationId(context);
        context.TraceIdentifier = correlationId;
        context.Items[ItemKey] = correlationId;

        context.Response.OnStarting(() =>
        {
            context.Response.Headers[HeaderName] = correlationId;
            return Task.CompletedTask;
        });

        var remoteIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        using (logger.BeginScope(new Dictionary<string, object?>
        {
            ["TraceId"] = correlationId,
            ["CorrelationId"] = correlationId,
            ["RemoteIp"] = remoteIp
        }))
        {
            await next(context);
        }
    }

    public static string ResolveCorrelationId(HttpContext context)
    {
        var incoming = context.Request.Headers[HeaderName].FirstOrDefault()?.Trim();
        if (!string.IsNullOrEmpty(incoming) && ValidCorrelationIdRegex().IsMatch(incoming))
            return incoming;

        return string.IsNullOrWhiteSpace(context.TraceIdentifier)
            ? Guid.NewGuid().ToString("N")
            : context.TraceIdentifier;
    }
}
