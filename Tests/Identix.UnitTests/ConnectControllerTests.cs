using System.Security.Claims;
using Identix.API.Controllers;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using Xunit;

namespace Identix.UnitTests;

public class ConnectControllerTests
{
    private static (
        ConnectController Controller,
        Mock<UserManager<ApplicationUser>> UserManagerMock,
        Mock<SignInManager<ApplicationUser>> SignInManagerMock,
        Mock<IAuthenticationService> AuthServiceMock,
        Mock<IAppLogger<ConnectController>> LoggerMock)
        CreateController(
            string httpMethod,
            OpenIddictRequest? oidcRequest = null,
            AuthenticateResult? cookieAuthResult = null)
    {
        var userStoreMock = new Mock<IUserStore<ApplicationUser>>();
        var userManagerMock = new Mock<UserManager<ApplicationUser>>(
            userStoreMock.Object,
            Mock.Of<IOptions<IdentityOptions>>(),
            Mock.Of<IPasswordHasher<ApplicationUser>>(),
            Array.Empty<IUserValidator<ApplicationUser>>(),
            Array.Empty<IPasswordValidator<ApplicationUser>>(),
            Mock.Of<ILookupNormalizer>(),
            new IdentityErrorDescriber(),
            Mock.Of<IServiceProvider>(),
            Mock.Of<ILogger<UserManager<ApplicationUser>>>());

        var contextAccessorMock = new Mock<IHttpContextAccessor>();
        var claimsFactoryMock = new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>();
        var signInManagerMock = new Mock<SignInManager<ApplicationUser>>(
            userManagerMock.Object,
            contextAccessorMock.Object,
            claimsFactoryMock.Object,
            Mock.Of<IOptions<IdentityOptions>>(),
            Mock.Of<ILogger<SignInManager<ApplicationUser>>>(),
            Mock.Of<IAuthenticationSchemeProvider>(),
            Mock.Of<IUserConfirmation<ApplicationUser>>());

        var authServiceMock = new Mock<IAuthenticationService>();
        authServiceMock
            .Setup(s => s.AuthenticateAsync(It.IsAny<HttpContext>(), IdentityConstants.ApplicationScheme))
            .ReturnsAsync(cookieAuthResult ?? AuthenticateResult.NoResult());

        var services = new ServiceCollection();
        services.AddSingleton(authServiceMock.Object);
        var serviceProvider = services.BuildServiceProvider();

        var httpContext = new DefaultHttpContext
        {
            RequestServices = serviceProvider
        };
        httpContext.Request.Method = httpMethod;
        httpContext.Request.Path = "/connect/authorize";

        if (oidcRequest is not null)
        {
            httpContext.Features.Set(new OpenIddictServerAspNetCoreFeature
            {
                Transaction = new OpenIddictServerTransaction
                {
                    Request = oidcRequest
                }
            });
        }

        contextAccessorMock.Setup(a => a.HttpContext).Returns(httpContext);

        var loggerMock = new Mock<IAppLogger<ConnectController>>();

        var controller = new ConnectController(
            userManagerMock.Object,
            signInManagerMock.Object,
            Mock.Of<IAuthRepository>(),
            Mock.Of<IOpenIddictApplicationManager>(),
            Mock.Of<IOpenIddictScopeManager>(),
            loggerMock.Object)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = httpContext
            }
        };

        return (controller, userManagerMock, signInManagerMock, authServiceMock, loggerMock);
    }

    private static AuthenticateResult BuildCookieAuthSuccess(string userId)
    {
        var identity = new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, userId)],
            IdentityConstants.ApplicationScheme);
        var principal = new ClaimsPrincipal(identity);
        return AuthenticateResult.Success(
            new AuthenticationTicket(principal, IdentityConstants.ApplicationScheme));
    }

    [Fact]
    public async Task Authorize_QuandoUsuarioNaoPodeMaisAutenticar_DeveFazerSignOutERetornarChallenge()
    {
        var user = new ApplicationUser { Id = "user-locked-1", Nome = "Locked User", Email = "locked@identix.test" };
        var oidcRequest = new OpenIddictRequest { ClientId = "fin-web", Scope = "openid fin.api" };
        var (controller, userManagerMock, signInManagerMock, _, _) = CreateController(
            HttpMethods.Get,
            oidcRequest,
            BuildCookieAuthSuccess(user.Id));

        userManagerMock
            .Setup(m => m.GetUserAsync(It.IsAny<ClaimsPrincipal>()))
            .ReturnsAsync(user);
        signInManagerMock
            .Setup(m => m.CanSignInAsync(user))
            .ReturnsAsync(false);

        var result = await controller.Authorize();

        var challenge = Assert.IsType<ChallengeResult>(result);
        Assert.Contains(IdentityConstants.ApplicationScheme, challenge.AuthenticationSchemes);
        signInManagerMock.Verify(m => m.SignOutAsync(), Times.Once);
    }

    [Fact]
    public async Task EndSession_GetSemIdTokenHintComSessaoAtiva_DeveRedirecionarParaConfirmacaoLogout()
    {
        var oidcRequest = new OpenIddictRequest(); // sem IdTokenHint
        var (controller, _, signInManagerMock, _, _) = CreateController(
            HttpMethods.Get,
            oidcRequest,
            BuildCookieAuthSuccess("user-42"));

        var result = await controller.EndSession();

        var redirect = Assert.IsType<RedirectToPageResult>(result);
        Assert.Equal("/Account/Logout", redirect.PageName);
        signInManagerMock.Verify(m => m.SignOutAsync(), Times.Never);
    }

    [Fact]
    public async Task EndSession_GetComIdTokenHint_DeveEncerrarSessaoELogarUserIdRealDoCookie()
    {
        var oidcRequest = new OpenIddictRequest { IdTokenHint = "valid-id-token-hint" };
        var (controller, _, signInManagerMock, _, loggerMock) = CreateController(
            HttpMethods.Get,
            oidcRequest,
            BuildCookieAuthSuccess("user-real-99"));

        var result = await controller.EndSession();

        var signOut = Assert.IsType<SignOutResult>(result);
        Assert.Contains(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, signOut.AuthenticationSchemes);
        signInManagerMock.Verify(m => m.SignOutAsync(), Times.Once);
        loggerMock.Verify(
            l => l.LogInformation(
                It.Is<string>(msg => msg.Contains("endsession")),
                It.Is<object[]>(args => args.Length == 1 && Equals(args[0], "user-real-99"))),
            Times.Once);
    }
}
