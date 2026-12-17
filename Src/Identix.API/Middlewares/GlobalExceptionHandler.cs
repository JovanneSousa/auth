using Identix.Domain.Ports.Logging;
using Microsoft.AspNetCore.Diagnostics;

namespace Identix.API.Middlewares;

/// <summary>
/// Manipulador global de exceções não tratadas.
/// Registra o erro estruturado via porta IAppLogger e retorna o contrato padronizado esperado pelo Identix.Client.
/// </summary>
public sealed class GlobalExceptionHandler(
    IAppLogger<GlobalExceptionHandler> logger,
    IHostEnvironment environment) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(
        HttpContext httpContext,
        Exception exception,
        CancellationToken cancellationToken)
    {
        var correlationId = httpContext.Items.TryGetValue(CorrelationIdMiddleware.ItemKey, out var value)
            ? value?.ToString()
            : httpContext.TraceIdentifier;

        var remoteIp = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        logger.LogError(
            exception,
            "Exceção não tratada em {HttpMethod} {RequestPath}. CorrelationId: {CorrelationId}, RemoteIp: {RemoteIp}",
            httpContext.Request.Method,
            httpContext.Request.Path.Value,
            correlationId,
            remoteIp);

        httpContext.Response.StatusCode = StatusCodes.Status500InternalServerError;
        httpContext.Response.ContentType = "application/json";

        var errorMessage = environment.IsDevelopment()
            ? $"Erro interno: {exception.Message}"
            : "Ocorreu um erro interno inesperado. Consulte o suporte informando o CorrelationId.";

        await httpContext.Response.WriteAsJsonAsync(new
        {
            success = false,
            errors = new[] { errorMessage },
            correlationId
        }, cancellationToken);

        return true;
    }
}
