using System.Net;
using System.Threading.RateLimiting;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;

namespace Identix.API.Configuration;

public static class SecurityConfig
{
    public const string LoginPolicy = "auth-login";
    public const string RegisterPolicy = "auth-register";
    public const string RecoveryPolicy = "auth-recovery";
    public const string TokenPolicy = "oauth-token";

    public static WebApplicationBuilder AddSecurityConfig(this WebApplicationBuilder builder)
    {
        var securitySettings = builder.Configuration
            .GetSection(SecuritySettings.SectionName)
            .Get<SecuritySettings>() ?? new SecuritySettings();

        builder.Services.Configure<SecuritySettings>(
            builder.Configuration.GetSection(SecuritySettings.SectionName));

        // Remove o header "Server: Kestrel" para reduzir fingerprinting
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = 1 * 1024 * 1024; // 1 MB
        });

        // Restringe ForwardedHeaders apenas a proxies/redes confiáveis (evita IP spoofing e bypass de rate limit)
        builder.Services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            options.ForwardLimit = Math.Max(1, securitySettings.ForwardLimit);

            foreach (var proxy in securitySettings.TrustedProxies.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                if (IPAddress.TryParse(proxy.Trim(), out var ip))
                    options.KnownProxies.Add(ip);
            }

            foreach (var cidr in securitySettings.TrustedNetworks.Where(n => !string.IsNullOrWhiteSpace(n)))
            {
                if (System.Net.IPNetwork.TryParse(cidr.Trim(), out var network))
                    options.KnownIPNetworks.Add(network);
            }
        });

        var rl = securitySettings.RateLimiting;

        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

            options.OnRejected = async (context, cancellationToken) =>
            {
                var logger = context.HttpContext.RequestServices.GetService<IAppLogger<Program>>();
                var remoteIp = context.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

                logger?.LogWarning(
                    "Requisição bloqueada por Rate Limiting (429). Path: {RequestPath}, Method: {HttpMethod}, RemoteIp: {RemoteIp}",
                    context.HttpContext.Request.Path.Value,
                    context.HttpContext.Request.Method,
                    remoteIp);

                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter =
                        ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
                }

                context.HttpContext.Response.ContentType = "application/json";
                await context.HttpContext.Response.WriteAsJsonAsync(new
                {
                    success = false,
                    errors = new[] { "Muitas requisições. Tente novamente em alguns instantes." }
                }, cancellationToken);
            };

            if (!rl.Enabled)
                return;

            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
            {
                var path = httpContext.Request.Path.Value ?? string.Empty;
                if (IsStaticOrHealthPath(path))
                    return RateLimitPartition.GetNoLimiter("static");

                var clientIp = GetClientIpKey(httpContext);
                return RateLimitPartition.GetSlidingWindowLimiter(
                    partitionKey: $"global:{clientIp}",
                    factory: _ => new SlidingWindowRateLimiterOptions
                    {
                        PermitLimit = Math.Max(1, rl.GlobalPermitLimit),
                        Window = TimeSpan.FromSeconds(Math.Max(1, rl.GlobalWindowSeconds)),
                        SegmentsPerWindow = 4,
                        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                        QueueLimit = 0
                    });
            });

            options.AddPolicy(LoginPolicy, httpContext =>
                CreateFixedWindowPartition("login", httpContext, rl.LoginPermitLimit, rl.LoginWindowSeconds));

            options.AddPolicy(RegisterPolicy, httpContext =>
                CreateFixedWindowPartition("register", httpContext, rl.RegisterPermitLimit, rl.RegisterWindowSeconds));

            options.AddPolicy(RecoveryPolicy, httpContext =>
                CreateFixedWindowPartition("recovery", httpContext, rl.RecoveryPermitLimit, rl.RecoveryWindowSeconds));

            options.AddPolicy(TokenPolicy, httpContext =>
                CreateFixedWindowPartition("token", httpContext, rl.TokenPermitLimit, rl.TokenWindowSeconds));
        });

        return builder;
    }

    public static WebApplication UseSecurityHeaders(this WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path.Value ?? string.Empty;
            var headers = context.Response.Headers;

            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
            headers.Remove("X-Powered-By");

            // Em ResetPassword, token trafega na query string; no-referrer evita vazamento via header Referer
            headers["Referrer-Policy"] = path.StartsWith("/Account/ResetPassword", StringComparison.OrdinalIgnoreCase)
                ? "no-referrer"
                : "strict-origin-when-cross-origin";

            if (path.StartsWith("/Account", StringComparison.OrdinalIgnoreCase))
            {
                // /Account/Login participa da cadeia de redirect OIDC (POST /Account/Login -> 302 /connect/authorize -> 302 redirect_uri externo).
                // Navegadores Chromium aplicam form-action 'self' em toda a cadeia de redirect, bloqueando o retorno ao cliente externo.
                var isLoginPage = path.StartsWith("/Account/Login", StringComparison.OrdinalIgnoreCase);
                var formActionDirective = isLoginPage ? string.Empty : "form-action 'self'; ";

                headers["Content-Security-Policy"] =
                    "default-src 'self'; " +
                    "script-src 'self'; " +
                    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
                    "font-src 'self' https://fonts.gstatic.com; " +
                    "img-src 'self' data:; " +
                    "object-src 'none'; " +
                    "base-uri 'self'; " +
                    formActionDirective +
                    "frame-ancestors 'none';";
            }
            else if (!path.StartsWith("/swagger", StringComparison.OrdinalIgnoreCase))
            {
                headers["Content-Security-Policy"] =
                    "default-src 'self'; " +
                    "script-src 'self' 'wasm-unsafe-eval'; " +
                    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
                    "font-src 'self' https://fonts.gstatic.com; " +
                    "img-src 'self' data:; " +
                    "connect-src 'self'; " +
                    "object-src 'none'; " +
                    "base-uri 'self'; " +
                    "frame-ancestors 'none';";
            }

            if (IsSensitiveAuthPath(path))
            {
                headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
                headers["Pragma"] = "no-cache";
            }

            await next();
        });

        return app;
    }

    private static RateLimitPartition<string> CreateFixedWindowPartition(
        string prefix,
        HttpContext httpContext,
        int permitLimit,
        int windowSeconds)
    {
        var clientIp = GetClientIpKey(httpContext);
        return RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: $"{prefix}:{clientIp}",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = Math.Max(1, permitLimit),
                Window = TimeSpan.FromSeconds(Math.Max(1, windowSeconds)),
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0
            });
    }

    private static string GetClientIpKey(HttpContext context) =>
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static bool IsStaticOrHealthPath(string path) =>
        path.StartsWith("/_framework", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/_content", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/css", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/js", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/images", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".ico", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith("/health", StringComparison.OrdinalIgnoreCase);

    private static bool IsSensitiveAuthPath(string path) =>
        path.StartsWith("/connect/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/Account/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/api/v1/auth/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/api/v2/oauth/", StringComparison.OrdinalIgnoreCase);
}
