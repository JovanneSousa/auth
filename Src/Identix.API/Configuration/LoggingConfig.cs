using System.Security.Claims;
using Identix.API.Middlewares;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Logging;
using Serilog;
using Serilog.Events;

namespace Identix.API.Configuration;

public static class LoggingConfig
{
    public static WebApplicationBuilder AddLoggingConfig(this WebApplicationBuilder builder)
    {
        var observabilitySettings = builder.Configuration
            .GetSection(ObservabilitySettings.SectionName)
            .Get<ObservabilitySettings>() ?? new ObservabilitySettings();

        builder.Host.UseSerilog((context, _, loggerConfiguration) =>
        {
            SerilogLokiConfigurator.Configure(
                loggerConfiguration,
                observabilitySettings,
                context.HostingEnvironment.EnvironmentName,
                context.HostingEnvironment.IsDevelopment());
        });

        builder.Services.AddSingleton(typeof(IAppLogger<>), typeof(StructuredAppLoggerAdapter<>));
        builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
        builder.Services.AddProblemDetails();

        return builder;
    }

    public static WebApplication UseObservabilityPipeline(this WebApplication app)
    {
        app.UseMiddleware<CorrelationIdMiddleware>();
        app.UseExceptionHandler();

        app.UseSerilogRequestLogging(options =>
        {
            options.MessageTemplate = "HTTP {RequestMethod} {RequestPath} respondeu {StatusCode} em {Elapsed:0.0000} ms";

            options.GetLevel = (httpContext, elapsed, ex) =>
            {
                if (ex is not null || httpContext.Response.StatusCode >= StatusCodes.Status500InternalServerError)
                    return LogEventLevel.Error;

                if (httpContext.Response.StatusCode >= StatusCodes.Status400BadRequest)
                    return LogEventLevel.Warning;

                var path = httpContext.Request.Path.Value ?? string.Empty;
                if (IsNoisyStaticOrSwaggerPath(path))
                    return LogEventLevel.Debug;

                return LogEventLevel.Information;
            };

            options.EnrichDiagnosticContext = (diagnosticContext, httpContext) =>
            {
                // Nunca incluir QueryString (pode conter code/token/state OAuth2), headers Authorization ou Cookies, nem Email.
                diagnosticContext.Set("RemoteIp", httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
                diagnosticContext.Set("Protocol", httpContext.Request.Protocol);

                if (httpContext.Items.TryGetValue(CorrelationIdMiddleware.ItemKey, out var correlationId) &&
                    correlationId is string cid)
                {
                    diagnosticContext.Set("TraceId", cid);
                    diagnosticContext.Set("CorrelationId", cid);
                }
                else
                {
                    diagnosticContext.Set("TraceId", httpContext.TraceIdentifier);
                }

                var userId = httpContext.User?.FindFirstValue(ClaimTypes.NameIdentifier)
                             ?? httpContext.User?.FindFirstValue("sub");
                if (!string.IsNullOrWhiteSpace(userId))
                {
                    diagnosticContext.Set("UserId", userId);
                }
            };
        });

        return app;
    }

    private static bool IsNoisyStaticOrSwaggerPath(string path)
    {
        return path.StartsWith("/swagger", StringComparison.OrdinalIgnoreCase)
               || path.StartsWith("/_framework", StringComparison.OrdinalIgnoreCase)
               || path.StartsWith("/_content", StringComparison.OrdinalIgnoreCase)
               || path.StartsWith("/css", StringComparison.OrdinalIgnoreCase)
               || path.StartsWith("/js", StringComparison.OrdinalIgnoreCase)
               || path.StartsWith("/images", StringComparison.OrdinalIgnoreCase)
               || path.EndsWith(".ico", StringComparison.OrdinalIgnoreCase)
               || path.EndsWith("/health", StringComparison.OrdinalIgnoreCase);
    }
}
