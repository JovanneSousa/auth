using Identix.Domain.Ports.Logging;
using Microsoft.Extensions.Logging;

namespace Identix.Infra.Logging;

/// <summary>
/// Adaptador que implementa a porta <see cref="IAppLogger{TCategory}"/> sobre o pipeline de logging do .NET
/// (conectado ao Serilog + Grafana Loki na composição da aplicação).
/// </summary>
public sealed class StructuredAppLoggerAdapter<TCategory>(ILogger<TCategory> logger) : IAppLogger<TCategory>
{
    private sealed class NoOpDisposable : IDisposable
    {
        public static readonly NoOpDisposable Instance = new();
        public void Dispose() { }
    }

    public void LogDebug(string messageTemplate, params object?[] args)
        => logger.LogDebug(messageTemplate, args);

    public void LogInformation(string messageTemplate, params object?[] args)
        => logger.LogInformation(messageTemplate, args);

    public void LogWarning(string messageTemplate, params object?[] args)
        => logger.LogWarning(messageTemplate, args);

    public void LogWarning(Exception exception, string messageTemplate, params object?[] args)
        => logger.LogWarning(exception, messageTemplate, args);

    public void LogError(string messageTemplate, params object?[] args)
        => logger.LogError(messageTemplate, args);

    public void LogError(Exception exception, string messageTemplate, params object?[] args)
        => logger.LogError(exception, messageTemplate, args);

    public void LogCritical(Exception exception, string messageTemplate, params object?[] args)
        => logger.LogCritical(exception, messageTemplate, args);

    public IDisposable BeginScope(IReadOnlyDictionary<string, object?> properties)
    {
        if (properties is null || properties.Count == 0)
            return NoOpDisposable.Instance;

        var sanitized = new Dictionary<string, object?>(properties.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in properties)
        {
            sanitized[kvp.Key] = SensitiveDataSanitizer.SanitizeValue(kvp.Key, kvp.Value);
        }

        return logger.BeginScope(sanitized) ?? NoOpDisposable.Instance;
    }
}
