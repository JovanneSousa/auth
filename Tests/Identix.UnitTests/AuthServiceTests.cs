using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Identix.Application.Events;
using Identix.Application.Queries.Interfaces;
using Identix.Application.Services;
using Identix.Application.Services.Email;
using Identix.Domain.Entities;
using Identix.Domain.Exceptions;
using Identix.Domain.Extensions;
using Identix.Domain.Models;
using Identix.Domain.Ports.Messaging;
using Identix.Domain.ViewModel;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Identix.Infra.Notifications;
using Bus;
using FluentValidation.Results;
using Messages;
using Messages.Integration;
using EmailEvent = Identix.Application.Events.EmailIntegrationEvent;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;
using NetDevPack.Security.Jwt.Core.Interfaces;
using Xunit;

namespace Identix.UnitTests;

public class AuthServiceTests
{
    private readonly Mock<IAuthRepository> _authRepositoryMock = new();
    private readonly Notificador _notificador = new();
    private readonly Mock<SignInManager<ApplicationUser>> _signInManagerMock;
    private readonly Mock<IMessageBus> _messageBusMock = new();
    private readonly Mock<IJwtService> _jwksServiceMock = new();
    private readonly Mock<IAuthQueryService> _authQueryMock = new();
    private readonly Mock<ICorrelationIdAccessor> _correlationIdAccessorMock = new();
    private readonly IEmailMessageFactory _emailMessageFactory;
    private readonly IConfiguration _configuration;
    private readonly AuthService _sut;

    public AuthServiceTests()
    {
        var userStoreMock = new Mock<IUserStore<ApplicationUser>>();
        var userManagerMock = new Mock<UserManager<ApplicationUser>>(
            userStoreMock.Object,
            null!, null!, null!, null!, null!, null!, null!, null!);

        _signInManagerMock = new Mock<SignInManager<ApplicationUser>>(
            userManagerMock.Object,
            new Mock<IHttpContextAccessor>().Object,
            new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>().Object,
            new Mock<IOptions<IdentityOptions>>().Object,
            new Mock<ILogger<SignInManager<ApplicationUser>>>().Object,
            new Mock<IAuthenticationSchemeProvider>().Object,
            new Mock<IUserConfirmation<ApplicationUser>>().Object);

        var rsaKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = Guid.NewGuid().ToString() };
        var signingCredentials = new SigningCredentials(rsaKey, SecurityAlgorithms.RsaSha256);
        _jwksServiceMock
            .Setup(x => x.GetCurrentSigningCredentials())
            .ReturnsAsync(signingCredentials);

        _configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JwtSettings:Issuer"] = "http://localhost:8080"
            })
            .Build();

        _correlationIdAccessorMock
            .Setup(x => x.GetCorrelationId())
            .Returns("corr-test-123");

        _emailMessageFactory = new EmailMessageFactory(
            new EmbeddedEmailTemplateRenderer(),
            Options.Create(new EmailSettings
            {
                SchemaVersion = "1.0",
                SourceService = "identix-api",
                FromName = "Identix",
                ReplyTo = "suporte@exemplo.com"
            }),
            _correlationIdAccessorMock.Object);

        _sut = new AuthService(
            _authRepositoryMock.Object,
            _notificador,
            Options.Create(new RabbitSettings()),
            _signInManagerMock.Object,
            _messageBusMock.Object,
            _jwksServiceMock.Object,
            Options.Create(new AppTokenSettings { RefreshTokenExpiration = 7 }),
            _authQueryMock.Object,
            _configuration,
            _emailMessageFactory,
            Options.Create(new EmailSettings()));
    }

    // ── Consultas ────────────────────────────────────────────────────────────

    [Fact]
    public async Task ObterUsuarioPorId_DeveDelegarParaAuthQueryService()
    {
        var expected = new AuthUserViewModel { Id = "u1", Nome = "User", Email = "u@teste.com", Systems = [] };
        _authQueryMock.Setup(x => x.ObterUsuarioPorId("u1")).ReturnsAsync(expected);

        var result = await _sut.ObterUsuarioPorId("u1");

        Assert.Same(expected, result);
    }

    [Fact]
    public async Task ListarAuthUser_DeveDelegarParaAuthQueryService()
    {
        var list = new List<AuthUserViewModel>
        {
            new() { Id = "u1", Nome = "User", Email = "u@teste.com", Systems = [] }
        };
        _authQueryMock.Setup(x => x.ObterUsuariosComSistemas()).ReturnsAsync(list);

        var result = await _sut.ListarAuthUser();

        Assert.Single(result);
    }

    // ── Login ────────────────────────────────────────────────────────────────

    [Fact]
    public async Task LogarUsuarioAsync_UsuarioNaoEncontrado_DeveRetornarNuloENotificarErro()
    {
        _authRepositoryMock
            .Setup(x => x.ObterUsuarioPorEmailAsync("inexistente@teste.com"))
            .ReturnsAsync((ApplicationUser?)null);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = "inexistente@teste.com",
            Password = "Password123!",
            System = "AUTH"
        });

        Assert.Null(result);
        Assert.True(_notificador.TemNotificacao());
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("usuário ou senha incorretos"));
    }

    [Fact]
    public async Task LogarUsuarioAsync_SenhaIncorretaOuLockout_DeveRetornarNuloENotificarErro()
    {
        var user = new ApplicationUser { Id = "u1", UserName = "user@teste.com", Email = "user@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "SenhaErrada", true))
            .ReturnsAsync(SignInResult.LockedOut);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = user.Email,
            Password = "SenhaErrada",
            System = "AUTH"
        });

        Assert.Null(result);
        Assert.True(_notificador.TemNotificacao());
    }

    [Fact]
    public async Task LogarUsuarioAsync_SistemaInexistente_DeveRetornarNuloENotificarSistemaNaoEncontrado()
    {
        var user = new ApplicationUser { Id = "u1", UserName = "user@teste.com", Email = "user@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock.Setup(x => x.ObterClaimsPorUsuarioAsync(user)).ReturnsAsync([]);
        _authRepositoryMock.Setup(x => x.SistemaExisteAsync("INEXISTENTE")).ReturnsAsync(false);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = user.Email,
            Password = "Senha123!",
            System = "INEXISTENTE"
        });

        Assert.Null(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Sistema não encontrado"));
    }

    [Fact]
    public async Task LogarUsuarioAsync_PrefixoDeOutroSistema_DeveBloquearFalsoPositivo()
    {
        var user = new ApplicationUser { Id = "u1", UserName = "user@teste.com", Email = "user@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock.Setup(x => x.SistemaExisteAsync("FIN")).ReturnsAsync(true);
        _authRepositoryMock
            .Setup(x => x.ObterClaimsPorUsuarioAsync(user))
            .ReturnsAsync([new Claim("permission", "FINANCEIRO:LER")]);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = user.Email,
            Password = "Senha123!",
            System = "FIN"
        });

        Assert.Null(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("permissão nesse sistema"));
    }

    [Fact]
    public async Task LogarUsuarioAsync_CredenciaisEPermissaoValidas_DeveGerarJwtERefreshTokenSemConsultarSistemaNoBanco()
    {
        var user = new ApplicationUser { Id = "u1", UserName = "admin@teste.com", Email = "admin@teste.com", Nome = "Admin" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock
            .Setup(x => x.ObterClaimsPorUsuarioAsync(user))
            .ReturnsAsync([new Claim("permission", "AUTH:LER")]);
        _authRepositoryMock
            .Setup(x => x.updateRefreshToken(It.IsAny<RefreshToken>()))
            .ReturnsAsync(true);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = user.Email,
            Password = "Senha123!",
            System = "AUTH"
        });

        Assert.NotNull(result);
        Assert.False(string.IsNullOrWhiteSpace(result.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(result.RefreshToken));
        Assert.Equal("u1", result.UserToken.Id);
        Assert.False(_notificador.TemNotificacao());
        _authRepositoryMock.Verify(x => x.SistemaExisteAsync(It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task LogarUsuarioAsync_UsuarioComMultiplosSistemas_DeveIsolarClaimsPorSistemaEEmitirSubAudJti()
    {
        var user = new ApplicationUser { Id = "u1", UserName = "multi@teste.com", Email = "multi@teste.com", Nome = "Multi" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock
            .Setup(x => x.ObterClaimsPorUsuarioAsync(user))
            .ReturnsAsync(
            [
                new Claim("permission", "AUTH:LER"),
                new Claim("permission", "AUTH:ESCREVER"),
                new Claim("permission", "FIN:LER"),
                new Claim("permission", "FIN:TRN_CRIAR")
            ]);
        _authRepositoryMock
            .Setup(x => x.updateRefreshToken(It.IsAny<RefreshToken>()))
            .ReturnsAsync(true);

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = user.Email,
            Password = "Senha123!",
            System = "FIN"
        });

        Assert.NotNull(result);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(result.AccessToken);
        Assert.Equal("http://localhost:8080", jwt.Issuer);
        Assert.Contains("FIN", jwt.Audiences);
        Assert.Equal("u1", jwt.Subject);
        Assert.False(string.IsNullOrWhiteSpace(jwt.Id));

        var permissionClaims = jwt.Claims.Where(c => c.Type == "permission").Select(c => c.Value).ToList();
        Assert.Equal(2, permissionClaims.Count);
        Assert.All(permissionClaims, p => Assert.StartsWith("FIN:", p));
        Assert.DoesNotContain(permissionClaims, p => p.StartsWith("AUTH:"));
    }

    [Fact]
    public async Task LogarUsuarioAsync_SemIssuerConfigurado_DeveLancarInvalidOperationException()
    {
        var emptyConfig = new ConfigurationBuilder().Build();
        var sutSemIssuer = new AuthService(
            _authRepositoryMock.Object,
            _notificador,
            Options.Create(new RabbitSettings()),
            _signInManagerMock.Object,
            _messageBusMock.Object,
            _jwksServiceMock.Object,
            Options.Create(new AppTokenSettings { RefreshTokenExpiration = 7 }),
            _authQueryMock.Object,
            emptyConfig,
            _emailMessageFactory,
            Options.Create(new EmailSettings()));

        var user = new ApplicationUser { Id = "u1", UserName = "admin@teste.com", Email = "admin@teste.com", Nome = "Admin" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(user, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock
            .Setup(x => x.ObterClaimsPorUsuarioAsync(user))
            .ReturnsAsync([new Claim("permission", "AUTH:LER")]);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sutSemIssuer.LogarUsuarioAsync(new LoginUserViewModel
            {
                Email = user.Email,
                Password = "Senha123!",
                System = "AUTH"
            }));
    }

    [Fact]
    public async Task LogarUsuarioAsync_ExcecaoDeBanco_DeveCapturarEmBaseServiceENotificar()
    {
        _authRepositoryMock
            .Setup(x => x.ObterUsuarioPorEmailAsync(It.IsAny<string>()))
            .ThrowsAsync(new DatabaseException("Timeout no Postgres"));

        var result = await _sut.LogarUsuarioAsync(new LoginUserViewModel
        {
            Email = "admin@teste.com",
            Password = "Senha123!",
            System = "AUTH"
        });

        Assert.Null(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Erro no banco: Timeout no Postgres"));
    }

    // ── Refresh Token ────────────────────────────────────────────────────────

    [Theory]
    [InlineData("", "AUTH")]
    [InlineData("nao-eh-guid", "AUTH")]
    [InlineData("d32bda50-24bc-4232-b2fe-578bf56a3ecc", "")]
    public async Task RefreshToken_ParametrosInvalidos_DeveRetornarNuloENotificar(string token, string system)
    {
        var result = await _sut.RefreshToken(new RefreshTokenRequestViewModel
        {
            RefreshToken = token,
            System = system
        });

        Assert.Null(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Refresh token inválido"));
    }

    [Fact]
    public async Task RefreshToken_TokenExpirado_DeveRetornarNuloENotificarExpirado()
    {
        var expiredToken = new RefreshToken
        {
            UserName = "admin@teste.com",
            ExpirationDate = DateTime.UtcNow.AddMinutes(-5)
        };

        _authRepositoryMock
            .Setup(x => x.getRefreshToken(expiredToken.Token))
            .ReturnsAsync(expiredToken);

        var result = await _sut.RefreshToken(new RefreshTokenRequestViewModel
        {
            RefreshToken = expiredToken.Token.ToString(),
            System = "AUTH"
        });

        Assert.Null(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Refresh Token expirado"));
    }

    [Fact]
    public async Task RefreshToken_TokenValido_DeveGerarNovoJwtERotacionarRefreshToken()
    {
        var validToken = new RefreshToken
        {
            UserName = "admin@teste.com",
            ExpirationDate = DateTime.UtcNow.AddDays(3)
        };
        var user = new ApplicationUser { Id = "u1", UserName = "admin@teste.com", Email = "admin@teste.com", Nome = "Admin" };

        _authRepositoryMock.Setup(x => x.getRefreshToken(validToken.Token)).ReturnsAsync(validToken);
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.SistemaExisteAsync("AUTH")).ReturnsAsync(true);
        _authRepositoryMock.Setup(x => x.ObterClaimsPorUsuarioAsync(user)).ReturnsAsync([new Claim("permission", "AUTH:LER")]);
        _authRepositoryMock.Setup(x => x.updateRefreshToken(It.IsAny<RefreshToken>())).ReturnsAsync(true);

        var result = await _sut.RefreshToken(new RefreshTokenRequestViewModel
        {
            RefreshToken = validToken.Token.ToString(),
            System = "AUTH"
        });

        Assert.NotNull(result);
        Assert.NotEqual(validToken.Token.ToString(), result.RefreshToken);
        _authRepositoryMock.Verify(x => x.updateRefreshToken(It.IsAny<RefreshToken>()), Times.Once);
    }

    // ── Registro de Usuário ──────────────────────────────────────────────────

    [Fact]
    public async Task AdicionarUsuarioAsync_RoleInexistenteNoSistema_DeveRetornarNuloSemCriarUsuario()
    {
        _authRepositoryMock
            .Setup(x => x.ObterRolePorSistemaENomeAsync("FIN", "Inexistente"))
            .ReturnsAsync((ApplicationRole?)null);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "Teste",
            Email = "t@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "FIN",
            Profile = "Inexistente"
        });

        Assert.Null(userId);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Perfil não encontrado"));
        _authRepositoryMock.Verify(x => x.AdicionarUsuarioAsync(It.IsAny<ApplicationUser>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_NovoUsuarioSistemaAuth_DeveCriarEVincularRoleSemChamarRabbitMq()
    {
        var role = new ApplicationRole { Id = "role-auth-admin", Name = "Admin", SystemId = "sys-auth" };
        _authRepositoryMock
            .Setup(x => x.ObterRolePorSistemaENomeAsync("AUTH", "Admin"))
            .ReturnsAsync(role);
        _authRepositoryMock
            .Setup(x => x.ObterUsuarioPorEmailAsync("novo@teste.com"))
            .ReturnsAsync((ApplicationUser?)null);
        _authRepositoryMock
            .Setup(x => x.AdicionarUsuarioAsync(It.IsAny<ApplicationUser>(), "Senha123!"))
            .ReturnsAsync(IdentityResult.Success);
        _authRepositoryMock
            .Setup(x => x.UsuarioPossuiRolePorIdAsync(It.IsAny<string>(), role.Id))
            .ReturnsAsync(false);
        _authRepositoryMock
            .Setup(x => x.SalvaUserRolePorIdAsync(It.IsAny<string>(), role.Id))
            .ReturnsAsync(true);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "Novo Admin",
            Email = "novo@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "AUTH",
            Profile = "Admin"
        }, isAdminRegistration: true);

        Assert.False(string.IsNullOrWhiteSpace(userId));
        _messageBusMock.Verify(
            x => x.RequestAsync<UsuarioRegistradoIntegrationEvent, ResponseMessage>(It.IsAny<UsuarioRegistradoIntegrationEvent>()),
            Times.Never);
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_AutoRegistroPublicoNoSistemaAuth_DeveBloquear()
    {
        var role = new ApplicationRole { Id = "role-auth-admin", Name = "Admin", SystemId = "sys-auth", AllowSelfRegistration = true };
        _authRepositoryMock
            .Setup(x => x.ObterRolePorSistemaENomeAsync("AUTH", "Admin"))
            .ReturnsAsync(role);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "Invasor",
            Email = "invasor@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "AUTH",
            Profile = "Admin"
        }, isAdminRegistration: false);

        Assert.Null(userId);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Auto-registro não permitido"));
        _authRepositoryMock.Verify(x => x.AdicionarUsuarioAsync(It.IsAny<ApplicationUser>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_AutoRegistroPublicoEmRoleNaoPublica_DeveBloquear()
    {
        var role = new ApplicationRole { Id = "role-fin-admin", Name = "Admin", SystemId = "sys-fin", AllowSelfRegistration = false };
        _authRepositoryMock
            .Setup(x => x.ObterRolePorSistemaENomeAsync("FIN", "Admin"))
            .ReturnsAsync(role);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "Invasor",
            Email = "invasor@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "FIN",
            Profile = "Admin"
        }, isAdminRegistration: false);

        Assert.Null(userId);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Auto-registro não permitido"));
        _authRepositoryMock.Verify(x => x.AdicionarUsuarioAsync(It.IsAny<ApplicationUser>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_UsuarioExistenteSenhaDiferente_DeveBloquearVinculo()
    {
        var role = new ApplicationRole { Id = "role-fin", Name = "Admin", SystemId = "sys-fin", AllowSelfRegistration = true };
        var existing = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };

        _authRepositoryMock.Setup(x => x.ObterRolePorSistemaENomeAsync("FIN", "Admin")).ReturnsAsync(role);
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync("u@teste.com")).ReturnsAsync(existing);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(existing, "SenhaErrada", true))
            .ReturnsAsync(SignInResult.Failed);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "User",
            Email = "u@teste.com",
            Password = "SenhaErrada",
            ConfirmPassword = "SenhaErrada",
            System = "FIN",
            Profile = "Admin"
        });

        Assert.Null(userId);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Não foi possível concluir o cadastro"));
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_UsuarioExistenteJaPossuiRole_DeveBloquearAntesDoRabbitMq()
    {
        var role = new ApplicationRole { Id = "role-fin", Name = "Admin", SystemId = "sys-fin", AllowSelfRegistration = true };
        var existing = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };

        _authRepositoryMock.Setup(x => x.ObterRolePorSistemaENomeAsync("FIN", "Admin")).ReturnsAsync(role);
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync("u@teste.com")).ReturnsAsync(existing);
        _signInManagerMock
            .Setup(x => x.CheckPasswordSignInAsync(existing, "Senha123!", true))
            .ReturnsAsync(SignInResult.Success);
        _authRepositoryMock.Setup(x => x.UsuarioPossuiRolePorIdAsync("u1", "role-fin")).ReturnsAsync(true);

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "User",
            Email = "u@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "FIN",
            Profile = "Admin"
        });

        Assert.Null(userId);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Não foi possível concluir o cadastro"));
        _messageBusMock.Verify(
            x => x.RequestAsync<UsuarioRegistradoIntegrationEvent, ResponseMessage>(It.IsAny<UsuarioRegistradoIntegrationEvent>()),
            Times.Never);
    }

    [Fact]
    public async Task AdicionarUsuarioAsync_FalhaRabbitMqEmNovoUsuario_DeveExecutarRollback()
    {
        var role = new ApplicationRole { Id = "role-fin-user", Name = "Basico", SystemId = "sys-fin", AllowSelfRegistration = true };
        var createdUser = new ApplicationUser { Id = "u-new", Email = "fin@teste.com", UserName = "fin@teste.com", Nome = "Fin" };

        _authRepositoryMock
            .Setup(x => x.ObterRolePorSistemaENomeAsync("FIN", "Basico"))
            .ReturnsAsync(role);
        _authRepositoryMock
            .SetupSequence(x => x.ObterUsuarioPorEmailAsync("fin@teste.com"))
            .ReturnsAsync((ApplicationUser?)null)
            .ReturnsAsync(createdUser);
        _authRepositoryMock
            .Setup(x => x.AdicionarUsuarioAsync(It.IsAny<ApplicationUser>(), "Senha123!"))
            .ReturnsAsync(IdentityResult.Success);
        _authRepositoryMock
            .Setup(x => x.DeleteAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(IdentityResult.Success);

        var invalidValidation = new ValidationResult([new FluentValidation.Results.ValidationFailure("Email", "Erro no serviço consumidor")]);
        _messageBusMock
            .Setup(x => x.RequestAsync<UsuarioRegistradoIntegrationEvent, ResponseMessage>(It.IsAny<UsuarioRegistradoIntegrationEvent>()))
            .ReturnsAsync(new ResponseMessage(invalidValidation));

        var userId = await _sut.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = "Fin",
            Email = "fin@teste.com",
            Password = "Senha123!",
            ConfirmPassword = "Senha123!",
            System = "FIN",
            Profile = "Basico"
        });

        Assert.Null(userId);
        _authRepositoryMock.Verify(x => x.DeleteAsync(It.IsAny<ApplicationUser>()), Times.Once);
    }

    // ── Recuperação e Redefinição de Senha ───────────────────────────────────

    [Fact]
    public async Task GerarTokenResetarSenha_UsuarioInexistente_DeveRetornarTrueSilenciosamenteSemPublicarEvento()
    {
        _authRepositoryMock
            .Setup(x => x.ObterUsuarioPorEmailAsync("naoexiste@teste.com"))
            .ReturnsAsync((ApplicationUser?)null);

        var result = await _sut.GerarTokenResetarSenha(new ForgotPassViewModel { Email = "naoexiste@teste.com" });

        Assert.True(result);
        _messageBusMock.Verify(x => x.PublishAsync(It.IsAny<EmailEvent>()), Times.Never);
    }

    [Fact]
    public async Task GerarTokenResetarSenha_UsuarioValidoConfirmado_DevePublicarEventoDeEmailNoRabbitMq()
    {
        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.isEmailConfirmed(user)).ReturnsAsync(true);
        _authRepositoryMock.Setup(x => x.GeraTokenReset(user)).ReturnsAsync("token+reset/123");

        var result = await _sut.GerarTokenResetarSenha(new ForgotPassViewModel { Email = user.Email });

        Assert.True(result);
        _messageBusMock.Verify(
            x => x.PublishAsync(It.Is<EmailEvent>(e =>
                e.To == user.Email &&
                e.SchemaVersion == "1.0" &&
                e.SourceService == "identix-api" &&
                e.Subject == "Redefinição de Senha" &&
                e.FromName == "Identix" &&
                e.ReplyTo == "suporte@exemplo.com" &&
                e.Sensitive &&
                e.HtmlBody.Contains("Olá, User") &&
                e.HtmlBody.Contains("http://localhost:8080/Account/ResetPassword?email=u%40teste.com&amp;token=token%2Breset%2F123") &&
                e.TextBody.Contains("http://localhost:8080/Account/ResetPassword?email=u%40teste.com&token=token%2Breset%2F123") &&
                e.Metadata["userId"] == "u1" &&
                e.Metadata["correlationId"] == "corr-test-123")),
            Times.Once);
    }

    [Fact]
    public async Task GerarTokenResetarSenha_IssuerComBarraFinal_DeveNormalizarSemBarraDuplicada()
    {
        var configComBarra = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["JwtSettings:Issuer"] = "https://auth.exemplo.com/"
            })
            .Build();

        var sut = new AuthService(
            _authRepositoryMock.Object,
            _notificador,
            Options.Create(new RabbitSettings()),
            _signInManagerMock.Object,
            _messageBusMock.Object,
            _jwksServiceMock.Object,
            Options.Create(new AppTokenSettings { RefreshTokenExpiration = 7 }),
            _authQueryMock.Object,
            configComBarra,
            _emailMessageFactory,
            Options.Create(new EmailSettings()));

        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.isEmailConfirmed(user)).ReturnsAsync(true);
        _authRepositoryMock.Setup(x => x.GeraTokenReset(user)).ReturnsAsync("tok123");

        var result = await sut.GerarTokenResetarSenha(new ForgotPassViewModel { Email = user.Email });

        Assert.True(result);
        _messageBusMock.Verify(
            x => x.PublishAsync(It.Is<EmailEvent>(e =>
                e.TextBody.Contains("https://auth.exemplo.com/Account/ResetPassword?email=u%40teste.com&token=tok123") &&
                !e.TextBody.Contains("//Account/ResetPassword"))),
            Times.Once);
    }

    [Fact]
    public async Task GerarTokenResetarSenha_ComResetPasswordBaseUrlConfigurado_DeveSobrescreverIssuer()
    {
        var sut = new AuthService(
            _authRepositoryMock.Object,
            _notificador,
            Options.Create(new RabbitSettings()),
            _signInManagerMock.Object,
            _messageBusMock.Object,
            _jwksServiceMock.Object,
            Options.Create(new AppTokenSettings { RefreshTokenExpiration = 7 }),
            _authQueryMock.Object,
            _configuration,
            _emailMessageFactory,
            Options.Create(new EmailSettings { ResetPasswordBaseUrl = "https://conta.identix.com.br/" }));

        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.isEmailConfirmed(user)).ReturnsAsync(true);
        _authRepositoryMock.Setup(x => x.GeraTokenReset(user)).ReturnsAsync("tok123");

        var result = await sut.GerarTokenResetarSenha(new ForgotPassViewModel { Email = user.Email });

        Assert.True(result);
        _messageBusMock.Verify(
            x => x.PublishAsync(It.Is<EmailEvent>(e =>
                e.TextBody.Contains("https://conta.identix.com.br/Account/ResetPassword?email=u%40teste.com&token=tok123"))),
            Times.Once);
    }

    [Fact]
    public async Task GerarTokenResetarSenha_SemIssuerESemOverride_DeveLancarInvalidOperationException()
    {
        var emptyConfig = new ConfigurationBuilder().Build();
        var sut = new AuthService(
            _authRepositoryMock.Object,
            _notificador,
            Options.Create(new RabbitSettings()),
            _signInManagerMock.Object,
            _messageBusMock.Object,
            _jwksServiceMock.Object,
            Options.Create(new AppTokenSettings { RefreshTokenExpiration = 7 }),
            _authQueryMock.Object,
            emptyConfig,
            _emailMessageFactory,
            Options.Create(new EmailSettings()));

        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.isEmailConfirmed(user)).ReturnsAsync(true);
        _authRepositoryMock.Setup(x => x.GeraTokenReset(user)).ReturnsAsync("tok123");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sut.GerarTokenResetarSenha(new ForgotPassViewModel { Email = user.Email }));
    }

    [Fact]
    public async Task RecuperarSenha_DadosValidos_DeveResetarSenhaERetornarTrue()
    {
        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock
            .Setup(x => x.ResetarSenha(user, "tok-123", "NovaSenha123!"))
            .ReturnsAsync(IdentityResult.Success);

        var result = await _sut.RecuperarSenha(new ResetPassViewModel
        {
            Email = user.Email,
            Token = "tok-123",
            Password = "NovaSenha123!",
            ConfirmPassword = "NovaSenha123!"
        });

        Assert.True(result);
        Assert.False(_notificador.TemNotificacao());
    }

    [Fact]
    public async Task RecuperarSenha_TokenInvalidoNoIdentity_DeveRetornarFalseENotificar()
    {
        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorEmailAsync(user.Email)).ReturnsAsync(user);
        _authRepositoryMock
            .Setup(x => x.ResetarSenha(user, "tok-invalido", "NovaSenha123!"))
            .ReturnsAsync(IdentityResult.Failed(new IdentityError { Description = "Invalid token" }));

        var result = await _sut.RecuperarSenha(new ResetPassViewModel
        {
            Email = user.Email,
            Token = "tok-invalido",
            Password = "NovaSenha123!",
            ConfirmPassword = "NovaSenha123!"
        });

        Assert.False(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Não foi possível redefinir a senha"));
    }

    // ── Exclusão de Usuário ──────────────────────────────────────────────────

    [Fact]
    public async Task RemoverUsuarioAsync_UsuarioNaoEncontrado_DeveRetornarFalseENotificar()
    {
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorIdAsync("inexistente")).ReturnsAsync((ApplicationUser?)null);

        var result = await _sut.RemoverUsuarioAsync("inexistente");

        Assert.False(result);
        Assert.Contains(_notificador.ObterNotificacoes(), n => n.Mensagem.Contains("Usuario não encontrado"));
    }

    [Fact]
    public async Task RemoverUsuarioAsync_UsuarioExistente_DeveExcluirERetornarTrue()
    {
        var user = new ApplicationUser { Id = "u1", Email = "u@teste.com", UserName = "u@teste.com", Nome = "User" };
        _authRepositoryMock.Setup(x => x.ObterUsuarioPorIdAsync("u1")).ReturnsAsync(user);
        _authRepositoryMock.Setup(x => x.DeleteAsync(user)).ReturnsAsync(IdentityResult.Success);

        var result = await _sut.RemoverUsuarioAsync("u1");

        Assert.True(result);
        Assert.False(_notificador.TemNotificacao());
    }
}
