using System.Net;
using Identix.API.Configuration;
using Identix.API.Controllers;
using Identix.API.Services;
using Identix.Domain.Entities;
using Identix.Domain.Models;
using Identix.Domain.Ports.Logging;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Identix.Infra.Notifications;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Moq;
using OpenIddict.Abstractions;
using Xunit;

namespace Identix.UnitTests;

public class SecurityRegressionTests
{
    private static async Task<WebApplication> CreateSecurityPipelineAppAsync(
        Dictionary<string, string?>? configOverrides = null,
        IPAddress? simulatedRemoteIp = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production
        });

        builder.WebHost.UseTestServer();

        var config = new Dictionary<string, string?>
        {
            ["SecuritySettings:RateLimiting:Enabled"] = "true",
            ["SecuritySettings:RateLimiting:LoginPermitLimit"] = "2",
            ["SecuritySettings:RateLimiting:LoginWindowSeconds"] = "60",
            ["SecuritySettings:RateLimiting:GlobalPermitLimit"] = "50",
            ["SecuritySettings:RateLimiting:GlobalWindowSeconds"] = "60",
            ["SecuritySettings:ForwardLimit"] = "1"
        };

        if (configOverrides is not null)
        {
            foreach (var (key, value) in configOverrides)
                config[key] = value;
        }

        builder.Configuration.AddInMemoryCollection(config);
        builder.AddSecurityConfig();
        builder.Configuration["FrontEndSettings:AllowedApps:0"] = "https://admin.example.com";
        builder.AddCorsConfig();

        var app = builder.Build();
        if (simulatedRemoteIp is not null)
        {
            app.Use(async (ctx, next) =>
            {
                ctx.Connection.RemoteIpAddress = simulatedRemoteIp;
                await next();
            });
        }
        app.UseForwardedHeaders();
        app.UseSecurityHeaders();
        app.UseWhen(
            ctx => CorsConfig.IsOidcDiscoveryPath(ctx.Request.Path),
            branch => branch.UseCors(CorsConfig.OidcDiscoveryPolicy));
        app.UseWhen(
            ctx => !CorsConfig.IsOidcDiscoveryPath(ctx.Request.Path),
            branch => branch.UseCors("Production"));
        app.UseRouting();
        app.UseRateLimiter();

        app.MapGet("/api/auth/ping", () => Results.Ok(new { ok = true }))
            .RequireRateLimiting(SecurityConfig.LoginPolicy);

        app.MapGet("/Account/Login", () => Results.Ok(new { ok = true }));
        app.MapGet("/Account/ResetPassword", () => Results.Ok(new { ok = true }));
        app.MapGet("/.well-known/openid-configuration", () => Results.Ok(new { issuer = "https://auth.example.com/" }));
        app.MapGet("/.well-known/jwks", () => Results.Ok(new { keys = Array.Empty<object>() }));
        app.MapGet("/connect/token", () => Results.Ok(new { ok = true }));
        app.MapGet("/public", () => Results.Ok(new { ok = true }));
        app.MapGet("/client-ip", (HttpContext ctx) => Results.Text(ctx.Connection.RemoteIpAddress?.ToString() ?? "null"));

        await app.StartAsync();
        return app;
    }

    [Fact]
    public async Task SecurityHeaders_RotasSensiveis_DevemIncluirHeadersDeSegurancaENoStore()
    {
        await using var app = await CreateSecurityPipelineAppAsync();
        using var client = app.GetTestClient();

        var response = await client.GetAsync("/connect/token");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("strict-origin-when-cross-origin", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.True(response.Headers.Contains("Content-Security-Policy"));
        Assert.True(response.Headers.Contains("Permissions-Policy"));
        Assert.False(response.Headers.Contains("Server"));
        Assert.False(response.Headers.Contains("X-Powered-By"));
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty);
    }

    [Fact]
    public async Task SecurityHeaders_ResetPassword_DeveUsarReferrerPolicyNoReferrer()
    {
        await using var app = await CreateSecurityPipelineAppAsync();
        using var client = app.GetTestClient();

        var response = await client.GetAsync("/Account/ResetPassword?email=a@b.com&token=secret");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty);
        Assert.Contains("form-action 'self'", response.Headers.GetValues("Content-Security-Policy").Single());
    }

    [Fact]
    public async Task SecurityHeaders_AccountLogin_DeveOmitirFormActionSelfParaPermitirRedirectOidcExterno()
    {
        await using var app = await CreateSecurityPipelineAppAsync();
        using var client = app.GetTestClient();

        var response = await client.GetAsync("/Account/Login");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var csp = response.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Contains("object-src 'none'", csp);
        Assert.Contains("script-src 'self';", csp);
        Assert.DoesNotContain("script-src 'self' 'unsafe-inline'", csp);
        Assert.DoesNotContain("form-action", csp);
    }

    [Fact]
    public async Task Cors_OidcDiscoveryEJwks_DevePermitirQualquerOrigemSemLiberarDemaisRotas()
    {
        await using var app = await CreateSecurityPipelineAppAsync();
        using var client = app.GetTestClient();

        using var discoveryReq = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        discoveryReq.Headers.Add("Origin", "https://grafana.outro-dominio.com");
        var discoveryRes = await client.SendAsync(discoveryReq);

        Assert.Equal(HttpStatusCode.OK, discoveryRes.StatusCode);
        Assert.Equal("*", discoveryRes.Headers.GetValues("Access-Control-Allow-Origin").Single());

        using var jwksReq = new HttpRequestMessage(HttpMethod.Get, "/.well-known/jwks");
        jwksReq.Headers.Add("Origin", "https://grafana.outro-dominio.com");
        var jwksRes = await client.SendAsync(jwksReq);

        Assert.Equal(HttpStatusCode.OK, jwksRes.StatusCode);
        Assert.Equal("*", jwksRes.Headers.GetValues("Access-Control-Allow-Origin").Single());

        using var privateReq = new HttpRequestMessage(HttpMethod.Get, "/public");
        privateReq.Headers.Add("Origin", "https://grafana.outro-dominio.com");
        var privateRes = await client.SendAsync(privateReq);

        Assert.Equal(HttpStatusCode.OK, privateRes.StatusCode);
        Assert.False(privateRes.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task RateLimiting_AposExcederLimiteDeLogin_DeveRetornar429TooManyRequests()
    {
        await using var app = await CreateSecurityPipelineAppAsync();
        using var client = app.GetTestClient();

        var r1 = await client.GetAsync("/api/auth/ping");
        var r2 = await client.GetAsync("/api/auth/ping");
        var r3 = await client.GetAsync("/api/auth/ping");

        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, r3.StatusCode);
    }

    [Fact]
    public async Task ForwardedHeaders_ProxyNaoConfiavel_NaoDevePermitirSpoofingDeIpParaBurlarRateLimit()
    {
        // Simula scanner acessando diretamente de um IP público não confiável
        await using var app = await CreateSecurityPipelineAppAsync(
            simulatedRemoteIp: IPAddress.Parse("203.0.113.10"));
        using var client = app.GetTestClient();

        // Envia X-Forwarded-For rotativo sem ser proxy confiável — deve ser ignorado e ainda bloquear na 3ª tentativa
        using var req1 = new HttpRequestMessage(HttpMethod.Get, "/api/auth/ping");
        req1.Headers.Add("X-Forwarded-For", "198.51.100.1");
        var r1 = await client.SendAsync(req1);

        using var req2 = new HttpRequestMessage(HttpMethod.Get, "/api/auth/ping");
        req2.Headers.Add("X-Forwarded-For", "198.51.100.2");
        var r2 = await client.SendAsync(req2);

        using var req3 = new HttpRequestMessage(HttpMethod.Get, "/api/auth/ping");
        req3.Headers.Add("X-Forwarded-For", "198.51.100.3");
        var r3 = await client.SendAsync(req3);

        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, r3.StatusCode);
    }

    [Fact]
    public async Task AuthController_QuandoLegacyV1Desabilitado_LoginERefreshDevemRetornar410Gone()
    {
        var notificador = new Notificador();
        var authServiceMock = new Mock<IAuthService>();
        var settings = Options.Create(new SecuritySettings { EnableLegacyV1Auth = false });
        var controller = new AuthController(notificador, authServiceMock.Object, settings)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

#pragma warning disable CS0618
        var loginResult = await controller.Login(new LoginUserViewModel
        {
            Email = "user@test.com",
            Password = "Password123!",
            System = "AUTH"
        });

        var refreshResult = await controller.RefreshToken(new RefreshTokenRequestViewModel
        {
            RefreshToken = Guid.NewGuid().ToString(),
            System = "AUTH"
        });
#pragma warning restore CS0618

        var loginStatus = Assert.IsType<ObjectResult>(loginResult);
        var refreshStatus = Assert.IsType<ObjectResult>(refreshResult);
        Assert.Equal(StatusCodes.Status410Gone, loginStatus.StatusCode);
        Assert.Equal(StatusCodes.Status410Gone, refreshStatus.StatusCode);
    }

    [Fact]
    public async Task OAuthManagementService_EmProducao_DeveRejeitarRedirectUriHttpExternoEAceitarHttpsELoopback()
    {
        var appManagerMock = new Mock<IOpenIddictApplicationManager>();
        var scopeManagerMock = new Mock<IOpenIddictScopeManager>();
        var loggerMock = new Mock<IAppLogger<OAuthManagementService>>();
        var prodEnvMock = new Mock<IHostEnvironment>();
        prodEnvMock.Setup(e => e.EnvironmentName).Returns(Environments.Production);

        var notificador = new Notificador();
        var sut = new OAuthManagementService(
            appManagerMock.Object,
            scopeManagerMock.Object,
            notificador,
            loggerMock.Object,
            prodEnvMock.Object);

        // HTTP externo em produção deve ser bloqueado
        var blocked = await sut.CriarClienteAsync(new SaveOAuthClientViewModel
        {
            ClientId = "app-http-externo",
            DisplayName = "App Inseguro",
            ClientType = "public",
            GrantTypes = ["authorization_code"],
            RedirectUris = ["http://evil.example.com/callback"]
        });

        Assert.Null(blocked);
        Assert.True(notificador.TemNotificacao());

        // HTTPS e http://localhost (RFC 8252 loopback) devem ser aceitos
        var notificadorOk = new Notificador();
        var sutOk = new OAuthManagementService(
            appManagerMock.Object,
            scopeManagerMock.Object,
            notificadorOk,
            loggerMock.Object,
            prodEnvMock.Object);

        var allowed = await sutOk.CriarClienteAsync(new SaveOAuthClientViewModel
        {
            ClientId = "app-https",
            DisplayName = "App Seguro",
            ClientType = "public",
            GrantTypes = ["authorization_code"],
            RedirectUris = ["https://app.example.com/callback", "http://localhost:5000/callback"]
        });

        Assert.NotNull(allowed);
        Assert.False(notificadorOk.TemNotificacao());
    }
}
