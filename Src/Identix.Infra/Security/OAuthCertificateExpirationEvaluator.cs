using System.Security.Cryptography.X509Certificates;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;

namespace Identix.Infra.Security;

public enum CertificateExpirationStatus
{
    NotConfigured,
    Valid,
    ExpiringSoon,
    Expired,
    Invalid
}

public sealed record CertificateHealthReport(
    string Role,
    CertificateExpirationStatus Status,
    string? Subject,
    string? Thumbprint,
    DateTimeOffset? ExpiresAtUtc,
    int? DaysUntilExpiration);

/// <summary>
/// Avalia a validade dos certificados X.509 do OpenIddict (Signing e Encryption)
/// e emite telemetria estruturada via porta IAppLogger para alertas no Grafana/Loki.
/// </summary>
public static class OAuthCertificateExpirationEvaluator
{
    public const int DefaultWarningThresholdDays = 30;
    public const string EventName = "OAuthCertificateExpirationCheck";

    public static IReadOnlyList<CertificateHealthReport> EvaluateAndLog(
        OAuthSettings settings,
        bool isDevelopment,
        IAppLogger<object> logger,
        DateTimeOffset? utcNow = null,
        int warningThresholdDays = DefaultWarningThresholdDays)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;

        if (isDevelopment &&
            string.IsNullOrWhiteSpace(settings.SigningCertificateBase64) &&
            string.IsNullOrWhiteSpace(settings.EncryptionCertificateBase64))
        {
            logger.LogDebug(
                "{EventName}: Certificados efêmeros de desenvolvimento em uso; verificação de expiração ignorada.",
                EventName);

            return
            [
                new CertificateHealthReport("Signing", CertificateExpirationStatus.NotConfigured, null, null, null, null),
                new CertificateHealthReport("Encryption", CertificateExpirationStatus.NotConfigured, null, null, null, null)
            ];
        }

        var signing = EvaluateSingle("Signing", settings.SigningCertificateBase64, settings.SigningCertificatePassword, now, warningThresholdDays, logger);
        var encryption = EvaluateSingle("Encryption", settings.EncryptionCertificateBase64, settings.EncryptionCertificatePassword, now, warningThresholdDays, logger);

        return [signing, encryption];
    }

    private static CertificateHealthReport EvaluateSingle(
        string role,
        string? base64,
        string? password,
        DateTimeOffset now,
        int warningThresholdDays,
        IAppLogger<object> logger)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            logger.LogWarning(
                "{EventName}: Certificado OAuth2 não configurado. CertificateRole: {CertificateRole}",
                EventName,
                role);
            return new CertificateHealthReport(role, CertificateExpirationStatus.NotConfigured, null, null, null, null);
        }

        try
        {
            using var cert = X509CertificateLoader.LoadPkcs12(
                Convert.FromBase64String(base64),
                password,
                X509KeyStorageFlags.EphemeralKeySet);

            var expiresAtUtc = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var daysUntilExpiration = (int)Math.Floor((expiresAtUtc - now).TotalDays);

            if (daysUntilExpiration <= 0)
            {
                logger.LogError(
                    "{EventName}: Certificado OAuth2 EXPIRADO! CertificateRole: {CertificateRole}, Subject: {Subject}, Thumbprint: {Thumbprint}, ExpiresAtUtc: {ExpiresAtUtc}, DaysUntilExpiration: {DaysUntilExpiration}",
                    EventName,
                    role,
                    cert.Subject,
                    cert.Thumbprint,
                    expiresAtUtc,
                    daysUntilExpiration);

                return new CertificateHealthReport(role, CertificateExpirationStatus.Expired, cert.Subject, cert.Thumbprint, expiresAtUtc, daysUntilExpiration);
            }

            if (daysUntilExpiration <= warningThresholdDays)
            {
                logger.LogWarning(
                    "{EventName}: Certificado OAuth2 próximo do vencimento (renove antes de expirar). CertificateRole: {CertificateRole}, Subject: {Subject}, Thumbprint: {Thumbprint}, ExpiresAtUtc: {ExpiresAtUtc}, DaysUntilExpiration: {DaysUntilExpiration}",
                    EventName,
                    role,
                    cert.Subject,
                    cert.Thumbprint,
                    expiresAtUtc,
                    daysUntilExpiration);

                return new CertificateHealthReport(role, CertificateExpirationStatus.ExpiringSoon, cert.Subject, cert.Thumbprint, expiresAtUtc, daysUntilExpiration);
            }

            logger.LogInformation(
                "{EventName}: Certificado OAuth2 válido. CertificateRole: {CertificateRole}, Subject: {Subject}, Thumbprint: {Thumbprint}, ExpiresAtUtc: {ExpiresAtUtc}, DaysUntilExpiration: {DaysUntilExpiration}",
                EventName,
                role,
                cert.Subject,
                cert.Thumbprint,
                expiresAtUtc,
                daysUntilExpiration);

            return new CertificateHealthReport(role, CertificateExpirationStatus.Valid, cert.Subject, cert.Thumbprint, expiresAtUtc, daysUntilExpiration);
        }
        catch (Exception ex)
        {
            logger.LogError(
                ex,
                "{EventName}: Falha ao carregar certificado OAuth2 para verificação de expiração. CertificateRole: {CertificateRole}",
                EventName,
                role);

            return new CertificateHealthReport(role, CertificateExpirationStatus.Invalid, null, null, null, null);
        }
    }
}
