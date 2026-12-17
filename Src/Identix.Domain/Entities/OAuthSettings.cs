namespace Identix.Domain.Entities;

public class OAuthSettings
{
    public string? SigningCertificateBase64 { get; set; }
    public string? SigningCertificatePassword { get; set; }
    public string? EncryptionCertificateBase64 { get; set; }
    public string? EncryptionCertificatePassword { get; set; }
}
