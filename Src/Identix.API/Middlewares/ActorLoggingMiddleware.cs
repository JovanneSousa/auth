using System.Security.Claims;
using Identix.Domain.Ports.Logging;

namespace Identix.API.Middlewares;

/// <summary>
/// Executa após UseAuthentication para enriquecer o escopo de log com o identificador do ator autenticado
/// (ActorUserId / ActorClientId), permitindo auditoria completa ("quem fez o quê") nos serviços de aplicação.
/// </summary>
public sealed class ActorLoggingMiddleware(RequestDelegate next, IAppLogger<ActorLoggingMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.User?.Identity?.IsAuthenticated != true)
        {
            await next(context);
            return;
        }

        var scopeProps = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        var actorUserId = context.User.FindFirstValue(ClaimTypes.NameIdentifier)
                          ?? context.User.FindFirstValue("sub");
        if (!string.IsNullOrWhiteSpace(actorUserId))
            scopeProps["ActorUserId"] = actorUserId;

        var actorClientId = context.User.FindFirstValue("azp")
                            ?? context.User.FindFirstValue("client_id");
        if (!string.IsNullOrWhiteSpace(actorClientId))
            scopeProps["ActorClientId"] = actorClientId;

        if (scopeProps.Count == 0)
        {
            await next(context);
            return;
        }

        using (logger.BeginScope(scopeProps))
        {
            await next(context);
        }
    }
}
