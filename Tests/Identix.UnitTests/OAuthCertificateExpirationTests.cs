using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Security;
using Moq;
using Xunit;

namespace Identix.UnitTests;

public class OAuthCertificateExpirationTests
{
    private static string CreateSelfSignedPkcs12Base64(
        string subject,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter,
        string password)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={subject}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(notBefore, notAfter);
        var pfxBytes = cert.Export(X509ContentType.Pkcs12, password);
        return Convert.ToBase64String(pfxBytes);
    }

    [Fact]
    public void EvaluateAndLog_WhenValidOver30Days_ShouldLogInformationAndReturnValid()
    {
        var now = DateTimeOffset.UtcNow;
        const string pass = "StrongTestPass123";
        var settings = new OAuthSettings
        {
            SigningCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Signing", now.AddDays(-1), now.AddDays(365), pass),
            SigningCertificatePassword = pass,
            EncryptionCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Encryption", now.AddDays(-1), now.AddDays(365), pass),
            EncryptionCertificatePassword = pass
        };

        var loggerMock = new Mock<IAppLogger<object>>();

        var reports = OAuthCertificateExpirationEvaluator.EvaluateAndLog(settings, isDevelopment: false, loggerMock.Object, now);

        Assert.Equal(2, reports.Count);
        Assert.All(reports, r =>
        {
            Assert.Equal(CertificateExpirationStatus.Valid, r.Status);
            Assert.True(r.DaysUntilExpiration >= 364);
            Assert.False(string.IsNullOrWhiteSpace(r.Thumbprint));
        });

        loggerMock.Verify(
            l => l.LogInformation(It.IsAny<string>(), It.IsAny<object?[]>()),
            Times.Exactly(2));
    }

    [Fact]
    public void EvaluateAndLog_WhenExpiringWithin30Days_ShouldLogWarning()
    {
        var now = DateTimeOffset.UtcNow;
        const string pass = "StrongTestPass123";
        var settings = new OAuthSettings
        {
            SigningCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Signing", now.AddDays(-100), now.AddDays(15), pass),
            SigningCertificatePassword = pass,
            EncryptionCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Encryption", now.AddDays(-100), now.AddDays(200), pass),
            EncryptionCertificatePassword = pass
        };

        var loggerMock = new Mock<IAppLogger<object>>();

        var reports = OAuthCertificateExpirationEvaluator.EvaluateAndLog(settings, isDevelopment: false, loggerMock.Object, now);

        Assert.Equal(CertificateExpirationStatus.ExpiringSoon, reports[0].Status);
        Assert.Equal(CertificateExpirationStatus.Valid, reports[1].Status);

        loggerMock.Verify(
            l => l.LogWarning(It.IsAny<string>(), It.IsAny<object?[]>()),
            Times.Once);
        loggerMock.Verify(
            l => l.LogInformation(It.IsAny<string>(), It.IsAny<object?[]>()),
            Times.Once);
    }

    [Fact]
    public void EvaluateAndLog_WhenExpired_ShouldLogError()
    {
        var now = DateTimeOffset.UtcNow;
        const string pass = "StrongTestPass123";
        var settings = new OAuthSettings
        {
            SigningCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Signing", now.AddDays(-100), now.AddDays(-2), pass),
            SigningCertificatePassword = pass,
            EncryptionCertificateBase64 = CreateSelfSignedPkcs12Base64("Identix Encryption", now.AddDays(-100), now.AddDays(100), pass),
            EncryptionCertificatePassword = pass
        };

        var loggerMock = new Mock<IAppLogger<object>>();

        var reports = OAuthCertificateExpirationEvaluator.EvaluateAndLog(settings, isDevelopment: false, loggerMock.Object, now);

        Assert.Equal(CertificateExpirationStatus.Expired, reports[0].Status);
        Assert.True(reports[0].DaysUntilExpiration <= 0);

        loggerMock.Verify(
            l => l.LogError(It.IsAny<string>(), It.IsAny<object?[]>()),
            Times.Once);
    }

    [Fact]
    public void EvaluateAndLog_WhenDevelopmentWithoutCertificates_ShouldSkipWithDebugLog()
    {
        var loggerMock = new Mock<IAppLogger<object>>();

        var reports = OAuthCertificateExpirationEvaluator.EvaluateAndLog(new OAuthSettings(), isDevelopment: true, loggerMock.Object);

        Assert.All(reports, r => Assert.Equal(CertificateExpirationStatus.NotConfigured, r.Status));
        loggerMock.Verify(l => l.LogDebug(It.IsAny<string>(), It.IsAny<object?[]>()), Times.Once);
        loggerMock.Verify(l => l.LogError(It.IsAny<string>(), It.IsAny<object?[]>()), Times.Never);
    }
}
