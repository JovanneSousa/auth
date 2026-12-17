using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Security;
using Microsoft.Extensions.Options;

namespace Identix.API.Configuration;

/// <summary>
/// Serviço em segundo plano que verifica a expiração dos certificados X.509 do OpenIddict
/// na inicialização e a cada 24 horas, emitindo logs estruturados para alertas no Grafana/Loki.
/// </summary>
public sealed class OAuthCertificateHealthHostedService(
    IOptions<OAuthSettings> oauthSettings,
    IHostEnvironment hostEnvironment,
    IAppLogger<OAuthCertificateHealthHostedService> logger) : BackgroundService
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        RunCheck();

        using var timer = new PeriodicTimer(CheckInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                RunCheck();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Encerramento normal da aplicação
        }
    }

    private void RunCheck()
    {
        OAuthCertificateExpirationEvaluator.EvaluateAndLog(
            oauthSettings.Value,
            hostEnvironment.IsDevelopment(),
            logger);
    }
}
