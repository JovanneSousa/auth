using Identix.Domain.Entities;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Json;
using Serilog.Sinks.Grafana.Loki;

namespace Identix.Infra.Logging;

/// <summary>
/// Centraliza a configuração do provedor Serilog + Grafana Loki na camada de Infraestrutura.
/// Isola os detalhes de sinks, labels, redação de dados sensíveis e batching fora da API e do Domínio.
/// </summary>
public static class SerilogLokiConfigurator
{
    public static void Configure(
        LoggerConfiguration loggerConfiguration,
        ObservabilitySettings settings,
        string environmentName,
        bool isDevelopment)
    {
        var minLevel = ParseLogLevel(settings.MinimumLevel, LogEventLevel.Information);
        var serviceName = string.IsNullOrWhiteSpace(settings.ServiceName) ? "identix-api" : settings.ServiceName.Trim();
        var env = ResolveEnvironment(settings.Loki.Env, environmentName);

        loggerConfiguration
            .MinimumLevel.Is(minLevel)
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .MinimumLevel.Override("Microsoft.AspNetCore", LogEventLevel.Warning)
            .MinimumLevel.Override("Microsoft.EntityFrameworkCore", LogEventLevel.Warning)
            .MinimumLevel.Override("System.Net.Http.HttpClient", LogEventLevel.Warning)
            .Enrich.FromLogContext()
            .Enrich.WithProperty("Service", serviceName)
            .Enrich.WithProperty("Environment", env)
            .Enrich.With<SensitiveDataEnricher>()
            .Destructure.With<SensitiveDataDestructuringPolicy>();

        if (isDevelopment)
        {
            loggerConfiguration.WriteTo.Console(
                outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] [{TraceId}] {SourceContext} {Message:lj}{NewLine}{Exception}");
        }
        else
        {
            loggerConfiguration.WriteTo.Console(new JsonFormatter(renderMessage: true));
        }

        ConfigureLokiSink(loggerConfiguration, settings.Loki, serviceName, env);
    }

    private static void ConfigureLokiSink(
        LoggerConfiguration loggerConfiguration,
        LokiSettings loki,
        string serviceName,
        string environmentName)
    {
        if (!loki.Enabled)
            return;

        if (string.IsNullOrWhiteSpace(loki.Uri) ||
            !Uri.TryCreate(loki.Uri, UriKind.Absolute, out var parsedUri) ||
            (parsedUri.Scheme != Uri.UriSchemeHttp && parsedUri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException(
                "Configuração inválida: 'Observability:Loki:Uri' deve ser uma URL HTTP/HTTPS válida quando 'Observability:Loki:Enabled' está ativo.");
        }

        // Apenas labels de baixa cardinalidade são indexadas no Loki.
        // Campos de alta cardinalidade (CorrelationId, UserId, ClientId, RequestPath, RemoteIp) permanecem no corpo JSON.
        var staticLabels = new[]
        {
            new LokiLabel { Key = "app", Value = serviceName },
            new LokiLabel { Key = "env", Value = environmentName }
        };

        LokiCredentials? credentials = null;
        if (!string.IsNullOrWhiteSpace(loki.Username) || !string.IsNullOrWhiteSpace(loki.Password))
        {
            credentials = new LokiCredentials
            {
                Login = loki.Username ?? string.Empty,
                Password = loki.Password ?? string.Empty
            };
        }

        var tenant = string.IsNullOrWhiteSpace(loki.TenantId) ? null : loki.TenantId.Trim();
        var batchSizeLimit = loki.BatchPostingLimit > 0 ? loki.BatchPostingLimit : 100;
        var queueLimit = loki.QueueLimit > 0 ? loki.QueueLimit : 10_000;
        var period = TimeSpan.FromSeconds(loki.PeriodSeconds > 0 ? loki.PeriodSeconds : 2);

        loggerConfiguration.WriteTo.GrafanaLoki(
            uri: parsedUri.ToString().TrimEnd('/'),
            labels: staticLabels,
            propertiesAsLabels: Array.Empty<string>(),
            handleLogLevelAsLabel: true,
            credentials: credentials,
            tenant: tenant,
            traceIdMode: LokiFieldDestination.Body,
            spanIdMode: LokiFieldDestination.Body,
            batchSizeLimit: batchSizeLimit,
            queueLimit: queueLimit,
            period: period);
    }

    public static string ResolveEnvironment(string? configuredEnv, string? hostEnvironmentName)
    {
        if (!string.IsNullOrWhiteSpace(configuredEnv))
            return NormalizeEnvironment(configuredEnv);

        return NormalizeEnvironment(hostEnvironmentName);
    }

    public static string NormalizeEnvironment(string? environmentName)
    {
        if (string.IsNullOrWhiteSpace(environmentName))
            return "prd";

        return environmentName.Trim().ToLowerInvariant() switch
        {
            "production" or "prod" or "prd" => "prd",
            "staging" or "homolog" or "homologation" or "hml" or "preview" => "hml",
            "development" or "dev" => "dev",
            var other => other
        };
    }

    public static void FlushAndClose() => Log.CloseAndFlush();

    private static LogEventLevel ParseLogLevel(string? level, LogEventLevel fallback)
    {
        if (string.IsNullOrWhiteSpace(level))
            return fallback;

        return Enum.TryParse<LogEventLevel>(level.Trim(), ignoreCase: true, out var parsed)
            ? parsed
            : fallback;
    }
}
