using System.Security.Cryptography.X509Certificates;
using Identix.Domain.Entities;
using Identix.Domain.Extensions;
using Identix.Infra.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.API.Configuration;

public static class OpenIddictConfig
{
    public static WebApplicationBuilder AddOpenIddictConfig(
        this WebApplicationBuilder builder,
        string configuredIssuer)
    {
        var isDevelopment = builder.Environment.IsDevelopment();
        var tokenSettings = builder.Configuration
            .GetSection("AppTokenSettings")
            .Get<AppTokenSettings>() ?? new AppTokenSettings();

        builder.Services.ConfigureApplicationCookie(options =>
        {
            options.LoginPath = "/Account/Login";
            options.LogoutPath = "/connect/endsession";
            options.ExpireTimeSpan = TimeSpan.FromDays(Math.Max(1, tokenSettings.RefreshTokenExpiration));
            options.SlidingExpiration = true;
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = isDevelopment
                ? CookieSecurePolicy.SameAsRequest
                : CookieSecurePolicy.Always;
        });

        X509Certificate2? signingCert = null;
        X509Certificate2? encryptionCert = null;

        if (!isDevelopment)
        {
            var oauthSettings = builder.Configuration
                .GetSection("OAuthSettings")
                .Get<OAuthSettings>();

            if (oauthSettings is null ||
                string.IsNullOrWhiteSpace(oauthSettings.SigningCertificateBase64) ||
                string.IsNullOrWhiteSpace(oauthSettings.EncryptionCertificateBase64))
            {
                throw new InvalidOperationException(
                    "Certificados X.509 obrigatórios em produção não configurados em 'OAuthSettings' " +
                    "(SigningCertificateBase64 e EncryptionCertificateBase64).");
            }

            signingCert = X509CertificateLoader.LoadPkcs12(
                Convert.FromBase64String(oauthSettings.SigningCertificateBase64),
                oauthSettings.SigningCertificatePassword,
                X509KeyStorageFlags.EphemeralKeySet);

            encryptionCert = X509CertificateLoader.LoadPkcs12(
                Convert.FromBase64String(oauthSettings.EncryptionCertificateBase64),
                oauthSettings.EncryptionCertificatePassword,
                X509KeyStorageFlags.EphemeralKeySet);
        }

        var dataProtectionBuilder = builder.Services.AddDataProtection()
            .SetApplicationName("Identix")
            .PersistKeysToDbContext<ApplicationDbContext>();

        if (!isDevelopment && encryptionCert is not null)
        {
            dataProtectionBuilder.ProtectKeysWithCertificate(encryptionCert);
        }

        builder.Services.AddOpenIddict()
            .AddCore(options =>
            {
                options.UseEntityFrameworkCore()
                       .UseDbContext<ApplicationDbContext>();
            })
            .AddServer(options =>
            {
                options.SetIssuer(new Uri(configuredIssuer));

                options.SetAuthorizationEndpointUris("/connect/authorize")
                       .SetTokenEndpointUris("/connect/token")
                       .SetUserInfoEndpointUris("/connect/userinfo")
                       .SetEndSessionEndpointUris("/connect/endsession")
                       .SetRevocationEndpointUris("/connect/revoke")
                       .SetIntrospectionEndpointUris("/connect/introspect");

                options.AllowAuthorizationCodeFlow()
                       .RequireProofKeyForCodeExchange();

                options.AllowRefreshTokenFlow();
                options.AllowClientCredentialsFlow();

                options.SetAccessTokenLifetime(TimeSpan.FromMinutes(Math.Max(1, tokenSettings.AccessTokenExpirationMinutes)))
                       .SetIdentityTokenLifetime(TimeSpan.FromMinutes(Math.Max(1, tokenSettings.IdentityTokenExpirationMinutes)))
                       .SetRefreshTokenLifetime(TimeSpan.FromDays(Math.Max(1, tokenSettings.RefreshTokenExpiration)));

                options.RegisterScopes(
                    Scopes.OpenId,
                    Scopes.Profile,
                    Scopes.Email,
                    Scopes.Roles,
                    Scopes.OfflineAccess,
                    "auth.api");

                // Emite access_token como JWT assinado padrão (JWS / RFC 9068)
                // validável localmente via /.well-known/jwks.json por APIs satélites.
                options.DisableAccessTokenEncryption();

                if (isDevelopment)
                {
                    options.AddDevelopmentEncryptionCertificate()
                           .AddDevelopmentSigningCertificate();
                }
                else
                {
                    options.AddSigningCertificate(signingCert!)
                           .AddEncryptionCertificate(encryptionCert!);
                }

                var aspNetCoreBuilder = options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough();

                if (isDevelopment)
                {
                    aspNetCoreBuilder.DisableTransportSecurityRequirement();
                }
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
            });

        // Rotas privadas da Identix.API passam a aceitar exclusivamente tokens emitidos pelo OpenIddict.
        builder.Services.PostConfigure<AuthenticationOptions>(options =>
        {
            options.DefaultAuthenticateScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
            options.DefaultChallengeScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
            options.DefaultForbidScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
        });

        builder.Services.AddHostedService<OpenIddictSeedHostedService>();
        builder.Services.AddHostedService<OAuthCertificateHealthHostedService>();

        return builder;
    }
}
