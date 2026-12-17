using Serilog.Core;
using Serilog.Events;

namespace Identix.Infra.Logging;

/// <summary>
/// Enricher do Serilog que garante redação de propriedades escalares sensíveis
/// (ex.: {Email}, {Password}, {AccessToken}, {ClientSecret}) em qualquer evento de log.
/// </summary>
public sealed class SensitiveDataEnricher : ILogEventEnricher
{
    public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
    {
        var sensitiveKeys = logEvent.Properties.Keys
            .Where(SensitiveDataSanitizer.IsSensitiveKey)
            .ToArray();

        foreach (var key in sensitiveKeys)
        {
            logEvent.AddOrUpdateProperty(
                propertyFactory.CreateProperty(key, SensitiveDataSanitizer.RedactedValue));
        }
    }
}
