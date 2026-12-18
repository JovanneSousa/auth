namespace Identix.Domain.Entities;

public sealed class SecuritySettings
{
    public const string SectionName = "SecuritySettings";

    /// <summary>
    /// Endereços IP individuais de reverse proxies confiáveis (ex: "127.0.0.1", "172.18.0.2").
    /// </summary>
    public string[] TrustedProxies { get; set; } = [];

    /// <summary>
    /// Sub-redes CIDR de reverse proxies confiáveis (ex: "172.16.0.0/12", "10.0.0.0/8").
    /// </summary>
    public string[] TrustedNetworks { get; set; } = [];

    /// <summary>
    /// Limite máximo de saltos X-Forwarded-For confiáveis (padrão: 1).
    /// </summary>
    public int ForwardLimit { get; set; } = 1;

    /// <summary>
    /// Permite ou desabilita os endpoints legados v1 (/api/auth/login e /api/auth/refresh-token).
    /// </summary>
    public bool EnableLegacyV1Auth { get; set; } = true;

    public RateLimitingSettings RateLimiting { get; set; } = new();
}

public sealed class RateLimitingSettings
{
    public bool Enabled { get; set; } = true;
    public int LoginPermitLimit { get; set; } = 10;
    public int LoginWindowSeconds { get; set; } = 60;
    public int RegisterPermitLimit { get; set; } = 5;
    public int RegisterWindowSeconds { get; set; } = 900;
    public int RecoveryPermitLimit { get; set; } = 5;
    public int RecoveryWindowSeconds { get; set; } = 900;
    public int TokenPermitLimit { get; set; } = 30;
    public int TokenWindowSeconds { get; set; } = 60;
    public int GlobalPermitLimit { get; set; } = 120;
    public int GlobalWindowSeconds { get; set; } = 60;
}
