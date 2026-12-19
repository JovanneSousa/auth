using Identix.Application.Events;
using Identix.Application.Queries.Interfaces;
using Identix.Application.Services.Email;
using Identix.Domain.Entities;
using Identix.Domain.Extensions;
using Identix.Domain.Models;
using Identix.Domain.Ports.Logging;
using Identix.Domain.Ports.Messaging;
using Identix.Domain.ViewModel;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Identix.Infra.Logging;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using NetDevPack.Security.Jwt.Core.Interfaces;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace Identix.Application.Services;

/// <summary>
/// Serviço de aplicação para gestão de autenticação, usuários e integração de identidade.
/// </summary>
public class AuthService : BaseService, IAuthService
{
    private readonly IAuthRepository _authRepository;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IIntegrationMessageBus _messageBus;
    private readonly IAuthQueryService _authQuery;
    private readonly IJwtService _jwksService;
    private readonly AppTokenSettings _appTokenSettings;
    private readonly EmailSettings _emailSettings;
    private readonly IConfiguration _configuration;
    private readonly IEmailMessageFactory _emailMessageFactory;
    private readonly IAppLogger<AuthService> _logger;

    public AuthService(
        IAuthRepository authRepository,
        INotificador notificador,
        SignInManager<ApplicationUser> signInManager,
        IIntegrationMessageBus messageBus,
        IJwtService jwksService,
        IOptions<AppTokenSettings> appTokenSettings,
        IAuthQueryService authQuery,
        IConfiguration configuration,
        IEmailMessageFactory emailMessageFactory,
        IOptions<EmailSettings>? emailSettings = null,
        IAppLogger<AuthService>? logger = null) : base(notificador, logger)
    {
        _appTokenSettings = appTokenSettings.Value;
        _emailSettings = emailSettings?.Value ?? new EmailSettings();
        _jwksService = jwksService;
        _authRepository = authRepository;
        _signInManager = signInManager;
        _messageBus = messageBus;
        _authQuery = authQuery;
        _configuration = configuration;
        _emailMessageFactory = emailMessageFactory;
        _logger = logger ?? NullAppLogger<AuthService>.Instance;
    }

    public async Task<AuthUserViewModel?> ObterUsuarioPorId(string id)
    {
        return await _authQuery.ObterUsuarioPorId(id);
    }

    public async Task<IEnumerable<AuthUserViewModel>> ListarAuthUser()
    {
        return await _authQuery.ObterUsuariosComSistemas();
    }

    public async Task<string?> AdicionarUsuarioAsync(RegisterUserViewModel registerUser, bool isAdminRegistration = false)
    {
        var roleEntity = await ExecuteAsync(async () =>
            await _authRepository.ObterRolePorSistemaENomeAsync(registerUser.System, registerUser.Profile));

        if (roleEntity is null)
            return RetornaErroProcessamento<string?>("Perfil não encontrado para o sistema informado!");

        if (!isAdminRegistration && (EhSistemaAuthLocal(registerUser.System) || !roleEntity.AllowSelfRegistration))
        {
            _logger.LogWarning(
                "Tentativa bloqueada de auto-registro. System: {System}, Profile: {Profile}",
                registerUser.System,
                registerUser.Profile);
            return RetornaErroProcessamento<string?>("Auto-registro não permitido para o sistema ou perfil informado!");
        }

        var usuarioExistente = 
            await _authRepository.ObterUsuarioPorEmailAsync(registerUser.Email);

        ApplicationUser user;
        var novoUsuarioCriado = false;

        if (usuarioExistente == null)
        {
            user = new ApplicationUser
            {
                UserName = registerUser.Email,
                Email = registerUser.Email,
                EmailConfirmed = true,
                Nome = registerUser.Nome
            };
            var created = await CriaUserIdentity(user, registerUser.Password, registerUser);
            if (!created) return default;
            novoUsuarioCriado = true;
        } else
        {
            if (string.IsNullOrWhiteSpace(usuarioExistente.UserName))
                return RetornaErroProcessamento<string?>("O Nome de usuário não pode ser nulo");

            var executaLogin = await ExecuteAsync(async () =>
                await _signInManager.CheckPasswordSignInAsync(usuarioExistente, registerUser.Password, lockoutOnFailure: true));

            if (executaLogin is null || !executaLogin.Succeeded)
            {
                return RetornaErroProcessamento<string?>(isAdminRegistration
                    ? "A senha deve ser a mesma do outro sistema para a liberação de permissão!"
                    : "Não foi possível concluir o cadastro. Verifique os dados informados.");
            }

            var jaPossuiRole = await ExecuteAsync(async () =>
                await _authRepository.UsuarioPossuiRolePorIdAsync(usuarioExistente.Id, roleEntity.Id));

            if (jaPossuiRole)
            {
                return RetornaErroProcessamento<string?>(isAdminRegistration
                    ? "O usuário ja tem esse perfil!"
                    : "Não foi possível concluir o cadastro. Verifique os dados informados.");
            }

            user = usuarioExistente;
        }

        if (!EhSistemaAuthLocal(registerUser.System))
        {
            var usuarioRegistrado = await RegistraUsuario(user, registerUser);

            if (usuarioRegistrado == null || !usuarioRegistrado.IsValid)
            {
                if (novoUsuarioCriado)
                {
                    _logger.LogWarning(
                        "Executando rollback compensatório de usuário após falha na integração externa. UserId: {UserId}, System: {System}",
                        user.Id,
                        registerUser.System);
                    await _authRepository.DeleteAsync(user);
                }

                return default;
            }
        }

        if (!await SalvaUserRoles(user, roleEntity))
        {
            if (novoUsuarioCriado)
            {
                _logger.LogWarning(
                    "Executando rollback compensatório de usuário após falha ao atribuir perfil. UserId: {UserId}, System: {System}, Profile: {Profile}",
                    user.Id,
                    registerUser.System,
                    registerUser.Profile);
                await _authRepository.DeleteAsync(user);
            }

            return default;
        }

        _logger.LogInformation(
            "Usuário registrado/vinculado com sucesso. UserId: {UserId}, System: {System}, Profile: {Profile}, IsAdminRegistration: {IsAdminRegistration}, NewUserCreated: {NewUserCreated}",
            user.Id,
            registerUser.System,
            registerUser.Profile,
            isAdminRegistration,
            novoUsuarioCriado);

        return user.Id;
    }

    private static bool EhSistemaAuthLocal(string system) =>
        !string.IsNullOrWhiteSpace(system) &&
        system.Trim().Equals("AUTH", StringComparison.OrdinalIgnoreCase);
    

    public async Task<LoginResponseViewModel?> LogarUsuarioAsync(LoginUserViewModel loginUser)
    {
        var user = await ExecuteAsync(async () => await _authRepository.ObterUsuarioPorEmailAsync(loginUser.Email));
        if (user == null || string.IsNullOrWhiteSpace(user.UserName))
        {
            _logger.LogWarning(
                "Falha no login legado (usuário não encontrado). UserId: {UserId}, System: {System}",
                "unknown",
                loginUser.System);
            return RetornaErroProcessamento<LoginResponseViewModel?>("usuário ou senha incorretos!");
        }

        var resultCorrectPass = await ExecuteAsync(async () => 
            await _signInManager.CheckPasswordSignInAsync(user, loginUser.Password, lockoutOnFailure: true));
        if (resultCorrectPass is null || !resultCorrectPass.Succeeded)
        {
            _logger.LogWarning(
                "Falha no login legado. UserId: {UserId}, System: {System}, IsLockedOut: {IsLockedOut}",
                user.Id,
                loginUser.System,
                resultCorrectPass?.IsLockedOut ?? false);
            return RetornaErroProcessamento<LoginResponseViewModel?>("usuário ou senha incorretos!");
        }

        var normalizedSystem = NormalizarSistema(loginUser.System);
        var claims = await MountUserClaims(user, normalizedSystem);
        if (claims is null)
            return default;

        var token = await GerarTokenAsync(claims, normalizedSystem);
        var refreshToken = await GenerateRefreshToken(loginUser.Email);

        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(refreshToken))
            return default;

        _logger.LogInformation(
            "Login legado concluído com sucesso. UserId: {UserId}, System: {System}",
            user.Id,
            normalizedSystem);

        return MontarLoginResponse(user, token, claims, refreshToken);
    }


    public async Task<bool> GerarTokenResetarSenha(ForgotPassViewModel data)
    {
        var user = await _authRepository.ObterUsuarioPorEmailAsync(data.Email);
        if (user == null) return true;

        var confirmado = user.EmailConfirmed || await _authRepository.isEmailConfirmed(user);
        if (!confirmado) return true;

        var token = await _authRepository.GeraTokenReset(user);
        var resetLink = MontarLinkResetSenha(data.Email, token);

        var emailEvent = _emailMessageFactory.CreatePasswordResetEvent(data.Email, user.Nome, resetLink, user.Id);
        try
        {
            await _messageBus.PublishAsync(emailEvent);
        }
        catch (MessagingUnavailableException ex)
        {
            _logger.LogWarning(
                "Não foi possível publicar e-mail de redefinição de senha pois a mensageria está offline. UserId: {UserId}. Motivo: {Reason}",
                user.Id,
                ex.Message);
            return RetornaErroProcessamento<bool>(
                "O serviço de mensageria está offline no momento. Não é possível enviar o e-mail de redefinição de senha.");
        }

        _logger.LogInformation("Solicitação de redefinição de senha publicada. UserId: {UserId}", user.Id);
        return true;
    }

    public async Task<bool> RecuperarSenha(ResetPassViewModel data)
    {
        if (string.IsNullOrEmpty(data.Email) || string.IsNullOrEmpty(data.Password) || string.IsNullOrEmpty(data.Token))
            return RetornaErroProcessamento<bool>("Não foi possível redefinir a senha. Verifique os dados informados.");

        var user = await _authRepository.ObterUsuarioPorEmailAsync(data.Email);
        if (user == null)
            return RetornaErroProcessamento<bool>("Não foi possível redefinir a senha. Verifique os dados informados.");

        var result = await _authRepository.ResetarSenha(user, data.Token, data.Password);
        if (!result.Succeeded)
        {
            _logger.LogWarning("Falha ao redefinir senha. UserId: {UserId}", user.Id);
            return RetornaErroProcessamento<bool>("Não foi possível redefinir a senha. Verifique os dados informados.");
        }

        _logger.LogInformation("Senha redefinida com sucesso. UserId: {UserId}", user.Id);
        return true;
    }

    public async Task<LoginResponseViewModel?> RefreshToken(RefreshTokenRequestViewModel request)
    {
        if (string.IsNullOrEmpty(request.RefreshToken) || 
            string.IsNullOrEmpty(request.System) || 
            !Guid.TryParse(request.RefreshToken, out var parsedToken))
        {
            _logger.LogWarning("Tentativa de refresh token legado com payload inválido. System: {System}", request.System);
            return RetornaErroProcessamento<LoginResponseViewModel?>("Refresh token inválido");
        }

        var tokenPersisted = await ExecuteAsync(async () => await _authRepository.getRefreshToken(parsedToken));

        if (tokenPersisted is null || !tokenPersisted.isValid())
        {
            _logger.LogWarning("Tentativa de refresh token legado inválido ou expirado. System: {System}", request.System);
            return RetornaErroProcessamento<LoginResponseViewModel?>("Refresh Token expirado");
        }

        var user = await ExecuteAsync(async () => await _authRepository.ObterUsuarioPorEmailAsync(tokenPersisted.UserName));
        if (user is null)
            return RetornaErroProcessamento<LoginResponseViewModel?>("Usuario não encontrado!");

        var normalizedSystem = NormalizarSistema(request.System);
        var claims = await MountUserClaims(user, normalizedSystem);
        if (claims is null)
            return default;

        var token = await GerarTokenAsync(claims, normalizedSystem);
        var newRefreshToken = await GenerateRefreshToken(tokenPersisted.UserName);

        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(newRefreshToken))
            return default;

        _logger.LogInformation(
            "Refresh token legado renovado com sucesso. UserId: {UserId}, System: {System}",
            user.Id,
            normalizedSystem);

        return MontarLoginResponse(user, token, claims, newRefreshToken);
    }

    private async Task<IList<Claim>?> MountUserClaims(ApplicationUser user, string normalizedSystem)
    {
        var allClaims = await ExecuteAsync(async () => 
            await _authRepository.ObterClaimsPorUsuarioAsync(user));
        if (allClaims is null) return default;

        if (!await UsuarioTemPermissao(user, normalizedSystem, allClaims))
            return default;

        var prefix = $"{normalizedSystem}:";
        var filteredClaims = allClaims
            .Where(c => !string.Equals(c.Type, "permission", StringComparison.OrdinalIgnoreCase) ||
                        c.Value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            .ToList();

        filteredClaims.Add(new Claim(JwtRegisteredClaimNames.Sub, user.Id));
        filteredClaims.Add(new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()));
        filteredClaims.Add(new Claim(
            JwtRegisteredClaimNames.Iat,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(),
            ClaimValueTypes.Integer64));

        return filteredClaims;
    }

    private static string NormalizarSistema(string system) =>
        string.IsNullOrWhiteSpace(system)
            ? string.Empty
            : system.Trim().TrimEnd(':').ToUpperInvariant();

    private async Task<string?> GenerateRefreshToken(string email)
    {
        var refreshToken = new RefreshToken
        {
            UserName = email,
            ExpirationDate = DateTime.UtcNow.AddDays(_appTokenSettings.RefreshTokenExpiration)
        };
        var result = await _authRepository.updateRefreshToken(refreshToken);
        if (!result)
            return RetornaErroProcessamento<string>("Erro atualizando refresh token");
        return refreshToken.Token.ToString();

    }

    private async Task<bool> UsuarioTemPermissao(ApplicationUser user, string system, IList<Claim> claims)
    {
        if (string.IsNullOrWhiteSpace(system))
            return RetornaErroProcessamento<bool>("Sistema inválido!");

        var normalizedSystem = system.Trim().ToUpperInvariant();
        var prefix = normalizedSystem.EndsWith(':') ? normalizedSystem : $"{normalizedSystem}:";

        var hasPermission = claims.Any(c =>
            c.Type == "permission" &&
            c.Value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            );

        if (hasPermission)
            return true;

        var sistemaExiste = await ExecuteAsync(async () => await _authRepository.SistemaExisteAsync(normalizedSystem));
        if (!sistemaExiste)
            return RetornaErroProcessamento<bool>("Sistema não encontrado!");

        return RetornaErroProcessamento<bool>("Usuário não tem permissão nesse sistema!");
    }

    private async Task<IntegrationResponse> RegistraUsuario(ApplicationUser usuario, RegisterUserViewModel registerUser)
    {
        var usuarioRegistrado = new UsuarioRegistradoIntegrationEvent
        {
            Id = usuario.Id,
            Nome = registerUser.Nome,
            Email = usuario.Email ?? registerUser.Email
        };

        try
        {
            var usuarioResult =
                await _messageBus.RequestAsync<UsuarioRegistradoIntegrationEvent, IntegrationResponse>(usuarioRegistrado);

            if (!usuarioResult.IsValid)
            {
                foreach (var error in usuarioResult.Errors)
                    _notificador.Handle(error);

                return usuarioResult;
            }

            return usuarioResult;
        }
        catch (MessagingUnavailableException ex)
        {
            _logger.LogWarning(
                "Não foi possível enviar evento de registro de usuário pois a mensageria está offline. UserId: {UserId}, System: {System}. Motivo: {Reason}",
                usuario.Id,
                registerUser.System,
                ex.Message);
            _notificador.Handle("O serviço de mensageria está offline no momento. Não é possível enviar mensagens.");
            return IntegrationResponse.Failure("Serviço de mensageria offline");
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Erro de integração via MessageBus ao registrar usuário. UserId: {UserId}, System: {System}",
                usuario.Id,
                registerUser.System);
            _notificador.Handle("Erro ao cadastrar usuário no sistema");
            return IntegrationResponse.Failure("Erro de integração");
        }
    }

    private async Task<bool> CriaUserIdentity(ApplicationUser user, string password, RegisterUserViewModel registerUser)
    {
        var result = await _authRepository.AdicionarUsuarioAsync(user, password);

        if (!result.Succeeded)
            return RetornaErroProcessamento<bool>("Falha ao registrar o usuário!");

        return true;
    }

    private async Task<bool> SalvaUserRoles(ApplicationUser user, ApplicationRole roleEntity)
    {
        var resultAddRole = await ExecuteAsync(async () =>
            await _authRepository.SalvaUserRolePorIdAsync(user.Id, roleEntity.Id));

        if (!resultAddRole)
            return RetornaErroProcessamento<bool>("Falha ao salvar o perfil!");

        return true;
    }

    private async Task<string> GerarTokenAsync(IEnumerable<Claim> claims, string audience)
    {
        var tokenHandler = new JwtSecurityTokenHandler();
        var key = await _jwksService.GetCurrentSigningCredentials();
        var issuer = ObterIssuerObrigatorio();

        var accessTokenMinutes = Math.Max(1, _appTokenSettings.AccessTokenExpirationMinutes);

        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Issuer = issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(accessTokenMinutes),
            SigningCredentials = key
        };

        var token = tokenHandler.CreateToken(tokenDescriptor);
        return tokenHandler.WriteToken(token);
    }

    private string MontarLinkResetSenha(string email, string token)
    {
        var rawBaseUrl = string.IsNullOrWhiteSpace(_emailSettings.ResetPasswordBaseUrl)
            ? ObterIssuerObrigatorio()
            : _emailSettings.ResetPasswordBaseUrl.Trim();

        if (!Uri.TryCreate(rawBaseUrl, UriKind.Absolute, out var parsedUri) ||
            (parsedUri.Scheme != Uri.UriSchemeHttp && parsedUri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException(
                $"URL base inválida para redefinição de senha: '{rawBaseUrl}'. Informe uma URI absoluta http/https em 'EmailSettings:ResetPasswordBaseUrl' ou 'JwtSettings:Issuer'.");
        }

        var normalizedBaseUrl = rawBaseUrl.TrimEnd('/');
        var encodedEmail = Uri.EscapeDataString(email);
        var encodedToken = Uri.EscapeDataString(token);

        return $"{normalizedBaseUrl}/Account/ResetPassword?email={encodedEmail}&token={encodedToken}";
    }

    private string ObterIssuerObrigatorio()
    {
        var configuredIssuer = _configuration["JwtSettings:Issuer"];
        if (string.IsNullOrWhiteSpace(configuredIssuer))
            throw new InvalidOperationException("Configuração obrigatória 'JwtSettings:Issuer' não encontrada.");

        return configuredIssuer;
    }

    private LoginResponseViewModel MontarLoginResponse(ApplicationUser user, string token, IEnumerable<Claim> claims, string refreshToken)
    {
        var accessTokenMinutes = Math.Max(1, _appTokenSettings.AccessTokenExpirationMinutes);

        return new LoginResponseViewModel
        {
            AccessToken = token,
            RefreshToken = refreshToken,
            ExpiresIn = TimeSpan
                .FromMinutes(accessTokenMinutes)
                .TotalSeconds,
            UserToken = new UserTokenViewModel
            {
                Id = user.Id,
                Name = user.UserName ?? "",
                Claims = claims.Select(c => new ClaimViewModel
                {
                    Type = c.Type,
                    Value = c.Value
                }).ToList()
            }
        };
    }

    public async Task<bool> RemoverUsuarioAsync(string id)
    {
        var usuario = await _authRepository.ObterUsuarioPorIdAsync(id);
        if (usuario is null)
        {
            _logger.LogWarning("Tentativa de excluir usuário inexistente. TargetUserId: {TargetUserId}", id);
            return RetornaErroProcessamento<bool>("Usuario não encontrado!");
        }

        var result = await _authRepository.DeleteAsync(usuario);
        if (result.Succeeded)
        {
            _logger.LogWarning("Usuário excluído com sucesso. TargetUserId: {TargetUserId}", usuario.Id);
            return true;
        }

        _logger.LogError("Falha ao excluir usuário no Identity. TargetUserId: {TargetUserId}", usuario.Id);
        return RetornaErroProcessamento<bool>("Houve um erro ao excluir o usuário!");
    }
}
