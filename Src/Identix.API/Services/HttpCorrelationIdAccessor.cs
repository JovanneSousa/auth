using Identix.API.Middlewares;
using Identix.Domain.Ports.Messaging;

namespace Identix.API.Services;

public sealed class HttpCorrelationIdAccessor(IHttpContextAccessor httpContextAccessor) : ICorrelationIdAccessor
{
    public string GetCorrelationId()
    {
        var httpContext = httpContextAccessor.HttpContext;
        if (httpContext is null)
            return Guid.NewGuid().ToString("N");

        if (httpContext.Items.TryGetValue(CorrelationIdMiddleware.ItemKey, out var value) &&
            value is string correlationId &&
            !string.IsNullOrWhiteSpace(correlationId))
        {
            return correlationId;
        }

        return string.IsNullOrWhiteSpace(httpContext.TraceIdentifier)
            ? Guid.NewGuid().ToString("N")
            : httpContext.TraceIdentifier;
    }
}
