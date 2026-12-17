namespace Identix.Domain.Ports.Logging;

/// <summary>
/// Porta de logging estruturado da aplicação (Arquitetura Hexagonal / Ports & Adapters).
/// Mantém o núcleo (Domain e Application) desacoplado de qualquer provedor concreto (Serilog, Loki, OTel, etc.).
/// </summary>
/// <typeparam name="TCategory">Tipo utilizado como categoria/contexto de origem do log.</typeparam>
public interface IAppLogger<out TCategory>
{
    void LogDebug(string messageTemplate, params object?[] args);
    void LogInformation(string messageTemplate, params object?[] args);
    void LogWarning(string messageTemplate, params object?[] args);
    void LogWarning(Exception exception, string messageTemplate, params object?[] args);
    void LogError(string messageTemplate, params object?[] args);
    void LogError(Exception exception, string messageTemplate, params object?[] args);
    void LogCritical(Exception exception, string messageTemplate, params object?[] args);

    /// <summary>
    /// Abre um escopo estruturado que enriquece todos os logs emitidos dentro do bloco.
    /// </summary>
    IDisposable BeginScope(IReadOnlyDictionary<string, object?> properties);
}
