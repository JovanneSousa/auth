namespace Identix.Infra.Logging;

/// <summary>
/// Centraliza a identificação e redação de campos sensíveis (segredos OAuth2/OIDC e PII como e-mail).
/// </summary>
public static class SensitiveDataSanitizer
{
    public const string RedactedValue = "[REDACTED]";

    private static readonly string[] SensitiveKeyFragments =
    [
        "password",
        "senha",
        "secret",
        "token",
        "authorization",
        "cookie",
        "apikey",
        "api_key",
        "privatekey",
        "private_key",
        "certificate",
        "certbase64",
        "connectionstring",
        "email",
        "e_mail",
        "mail",
        "code_verifier",
        "code_challenge"
    ];

    public static bool IsSensitiveKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return false;

        foreach (var fragment in SensitiveKeyFragments)
        {
            if (key.Contains(fragment, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public static object? SanitizeValue(string? key, object? value)
    {
        if (IsSensitiveKey(key))
            return RedactedValue;

        return value;
    }
}
