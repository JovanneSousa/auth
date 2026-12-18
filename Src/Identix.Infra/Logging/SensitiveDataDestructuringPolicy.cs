using System.Reflection;
using Serilog.Core;
using Serilog.Events;

namespace Identix.Infra.Logging;

/// <summary>
/// Política de desestruturação do Serilog que redige automaticamente propriedades sensíveis
/// (senhas, tokens, secrets, cookies, certificados e e-mails) antes de serializar objetos para o Loki.
/// </summary>
public sealed class SensitiveDataDestructuringPolicy : IDestructuringPolicy
{
    public bool TryDestructure(
        object value,
        ILogEventPropertyValueFactory propertyValueFactory,
        out LogEventPropertyValue result)
    {
        if (value is null)
        {
            result = new ScalarValue(null);
            return false;
        }

        var type = value.GetType();
        if (type.IsPrimitive || type.IsEnum || value is string or decimal or DateTime or DateTimeOffset or Guid or TimeSpan or Uri)
        {
            result = null!;
            return false;
        }

        if (value is System.Collections.IEnumerable)
        {
            result = null!;
            return false;
        }

        var properties = type.GetProperties(BindingFlags.Instance | BindingFlags.Public)
            .Where(p => p.CanRead && p.GetIndexParameters().Length == 0)
            .ToArray();

        if (!properties.Any(p => SensitiveDataSanitizer.IsSensitiveKey(p.Name)))
        {
            result = null!;
            return false;
        }

        var logProperties = new List<LogEventProperty>(properties.Length);
        foreach (var prop in properties)
        {
            if (SensitiveDataSanitizer.IsSensitiveKey(prop.Name))
            {
                logProperties.Add(new LogEventProperty(prop.Name, new ScalarValue(SensitiveDataSanitizer.RedactedValue)));
                continue;
            }

            object? propValue;
            try
            {
                propValue = prop.GetValue(value);
            }
            catch
            {
                propValue = "[UNREADABLE]";
            }

            logProperties.Add(new LogEventProperty(
                prop.Name,
                propertyValueFactory.CreatePropertyValue(propValue, destructureObjects: true)));
        }

        result = new StructureValue(logProperties, type.Name);
        return true;
    }
}
