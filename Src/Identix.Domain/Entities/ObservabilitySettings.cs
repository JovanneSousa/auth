namespace Identix.Domain.Entities;

/// <summary>
/// Configurações de observabilidade e envio de logs estruturados (ex.: Grafana Loki).
/// </summary>
public sealed class ObservabilitySettings
{
    public const string SectionName = "Observability";

    /// <summary>
    /// Nome lógico do serviço usado como label de baixa cardinalidade (app).
    /// </summary>
    public string ServiceName { get; set; } = "identix-api";

    /// <summary>
    /// Nível mínimo padrão de log (Debug, Information, Warning, Error, Fatal).
    /// </summary>
    public string MinimumLevel { get; set; } = "Information";

    public LokiSettings Loki { get; set; } = new();
}

/// <summary>
/// Configurações do sink Grafana Loki.
/// </summary>
public sealed class LokiSettings
{
    /// <summary>
    /// Habilita ou desabilita o envio assíncrono de logs para o Loki.
    /// </summary>
    public bool Enabled { get; set; } = false;

    /// <summary>
    /// URL base do Loki (ex.: http://localhost:3100 ou http://loki:3100).
    /// Obrigatória quando Enabled = true.
    /// </summary>
    public string? Uri { get; set; }

    /// <summary>
    /// Override manual opcional para a label 'env' no Loki (ex.: dev, hml, prd).
    /// Quando vazio, o ambiente é normalizado automaticamente a partir de ASPNETCORE_ENVIRONMENT.
    /// </summary>
    public string? Env { get; set; }

    /// <summary>
    /// Usuário opcional para Basic Auth (preparado para autenticação futura).
    /// </summary>
    public string? Username { get; set; }

    /// <summary>
    /// Senha opcional para Basic Auth (preparado para autenticação futura).
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    /// Identificador opcional de tenant (header X-Scope-OrgID) para ambientes multi-tenant.
    /// </summary>
    public string? TenantId { get; set; }

    /// <summary>
    /// Quantidade máxima de eventos por lote HTTP enviado ao Loki.
    /// </summary>
    public int BatchPostingLimit { get; set; } = 100;

    /// <summary>
    /// Intervalo (em segundos) entre envios de lotes ao Loki.
    /// </summary>
    public int PeriodSeconds { get; set; } = 2;

    /// <summary>
    /// Limite máximo da fila em memória para garantir comportamento não-bloqueante caso o Loki fique indisponível.
    /// </summary>
    public int QueueLimit { get; set; } = 10_000;
}
