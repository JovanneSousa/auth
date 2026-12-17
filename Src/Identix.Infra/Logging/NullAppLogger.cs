using Identix.Domain.Ports.Logging;

namespace Identix.Infra.Logging;

/// <summary>
/// Implementação no-op de <see cref="IAppLogger{TCategory}"/> útil para testes unitários ou fallback.
/// </summary>
public sealed class NullAppLogger<TCategory> : IAppLogger<TCategory>
{
    public static readonly NullAppLogger<TCategory> Instance = new();

    private sealed class NoOpDisposable : IDisposable
    {
        public static readonly NoOpDisposable Instance = new();
        public void Dispose() { }
    }

    public void LogDebug(string messageTemplate, params object?[] args) { }
    public void LogInformation(string messageTemplate, params object?[] args) { }
    public void LogWarning(string messageTemplate, params object?[] args) { }
    public void LogWarning(Exception exception, string messageTemplate, params object?[] args) { }
    public void LogError(string messageTemplate, params object?[] args) { }
    public void LogError(Exception exception, string messageTemplate, params object?[] args) { }
    public void LogCritical(Exception exception, string messageTemplate, params object?[] args) { }
    public IDisposable BeginScope(IReadOnlyDictionary<string, object?> properties) => NoOpDisposable.Instance;
}
