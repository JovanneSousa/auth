namespace Identix.API.Configuration;

public static class CorsConfig
{
    public const string OidcDiscoveryPolicy = "OidcDiscovery";

    public static WebApplicationBuilder AddCorsConfig(this WebApplicationBuilder builder)
    {
        var allowedOrigin = builder.Configuration
            .GetSection("FrontEndSettings:AllowedApps")
            .Get<string[]>();

        if (allowedOrigin is null || allowedOrigin.Length == 0)
            throw new InvalidOperationException("nenhuma origem configurada em 'MEU_APP'.");

        builder.Services.AddCors(options =>
        {
            options.AddPolicy("Total",
                policy => policy
                    .AllowAnyOrigin()
                    .AllowAnyMethod()
                    .AllowAnyHeader());
            options.AddPolicy("Production",
                policy => policy
                .WithOrigins(allowedOrigin)
                      .AllowAnyMethod()
                      .AllowCredentials()
                      .AllowAnyHeader());
            options.AddPolicy(OidcDiscoveryPolicy,
                policy => policy
                    .AllowAnyOrigin()
                    .WithMethods("GET", "HEAD", "OPTIONS")
                    .AllowAnyHeader());
        });
        return builder;
    }

    public static bool IsOidcDiscoveryPath(PathString path) =>
        path.Equals("/.well-known/openid-configuration", StringComparison.OrdinalIgnoreCase) ||
        path.Equals("/.well-known/jwks", StringComparison.OrdinalIgnoreCase);
}
