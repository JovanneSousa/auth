using Asp.Versioning;
using Identix.API.Configuration;
using Identix.API.Controllers;
using Identix.Domain.Entities;
using Identix.Domain.Models;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Jovanne.Jwks.Client.Extensions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace Identix.API.Controllers
{
    /// <summary>
    /// Controller responsável pelos processos de autenticação, registro e gestão de usuários.
    /// </summary>
    [ApiController]
    [ApiVersion("1.0")]
    [Route("api/v{version:apiVersion}/auth")]
    [Route("api/auth")]
    public class AuthController : ApiController
    {
        private readonly IAuthService _authService;
        private readonly SecuritySettings _securitySettings;

        public AuthController
            (
            INotificador notificador,
            IAuthService authService,
            IOptions<SecuritySettings>? securitySettings = null
            ) : base(notificador)
        {
            _authService = authService;
            _securitySettings = securitySettings?.Value ?? new SecuritySettings();
        }

        /// <summary>
        /// Auto-registro público de usuário (restrito a perfis com auto-registro habilitado).
        /// </summary>
        /// <param name="registerUser">Dados de registro do usuário.</param>
        /// <returns>Retorna o ID do usuário criado em caso de sucesso.</returns>
        [HttpPost("registrar")]
        [EnableRateLimiting(SecurityConfig.RegisterPolicy)]
        public async Task<ActionResult> Registrar(RegisterUserViewModel registerUser) =>
            CustomResponse(await _authService.AdicionarUsuarioAsync(registerUser, isAdminRegistration: false));

        /// <summary>
        /// Provisionamento administrativo de usuário para qualquer sistema e perfil.
        /// </summary>
        /// <param name="registerUser">Dados de registro do usuário.</param>
        /// <returns>Retorna o ID do usuário criado em caso de sucesso.</returns>
        [HttpPost("admin/registrar")]
        [Authorize]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult> RegistrarAdmin(RegisterUserViewModel registerUser) =>
            CustomResponse(await _authService.AdicionarUsuarioAsync(registerUser, isAdminRegistration: true));

        /// <summary>
        /// Remove um usuário do sistema de autenticação.
        /// </summary>
        /// <param name="id">Identificador único do usuário.</param>
        /// <returns>Booleano indicando sucesso da operação.</returns>
        [HttpDelete("excluir/{id}")]
        [Authorize]
        [ClaimsAuthorize("AUTH:EXCLUIR")]
        public async Task<ActionResult<ResponsePayload<bool>>> Excluir(string id) =>
            CustomResponse(await _authService.RemoverUsuarioAsync(id));

        /// <summary>
        /// [Legado v1 — Depreciado] Realiza a autenticação do usuário e retorna um token JWT.
        /// Prefira o fluxo OAuth 2.0 / OIDC via /connect/authorize + /connect/token.
        /// </summary>
        /// <param name="loginUser">Credenciais de acesso e sistema alvo.</param>
        /// <returns>Objeto contendo o token de acesso gerado.</returns>
        [HttpPost("login")]
        [EnableRateLimiting(SecurityConfig.LoginPolicy)]
        [Obsolete("Endpoint legado v1. Migre para o fluxo OAuth 2.0 / OIDC (/.well-known/openid-configuration).")]
        public async Task<ActionResult> Login(LoginUserViewModel loginUser)
        {
            if (!_securitySettings.EnableLegacyV1Auth)
                return StatusCode(StatusCodes.Status410Gone, new
                {
                    success = false,
                    errors = new[] { "Endpoint legado v1 desabilitado. Utilize o fluxo OAuth 2.0 / OIDC (/.well-known/openid-configuration)." }
                });

            Response.Headers["Deprecation"] = "true";
            Response.Headers.Append("Link", "</.well-known/openid-configuration>; rel=\"successor-version\"");
            return CustomResponse(new { token = await _authService.LogarUsuarioAsync(loginUser) });
        }

        /// <summary>
        /// Endpoint de verificação de integridade da API.
        /// </summary>
        [HttpGet("health")]
        public ActionResult WakeUp() =>
            Ok();

        /// <summary>
        /// Inicia o processo de recuperação de senha enviando um e-mail com o token.
        /// </summary>
        /// <param name="data">Dados contendo o e-mail do usuário.</param>
        /// <returns>Confirmação da solicitação.</returns>
        [HttpPost("forgot-password")]
        [EnableRateLimiting(SecurityConfig.RecoveryPolicy)]
        public async Task<ActionResult<string>> ForgotPassword(ForgotPassViewModel data)
            => CustomResponse(await _authService.GerarTokenResetarSenha(data));

        /// <summary>
        /// Realiza a redefinição de senha utilizando um token válido.
        /// </summary>
        /// <param name="data">Dados contendo o token e a nova senha.</param>
        /// <returns>Resultado da operação de redefinição.</returns>
        [HttpPost("reset-pass")]
        [EnableRateLimiting(SecurityConfig.RecoveryPolicy)]
        public async Task<ActionResult<string>> ResetPass(ResetPassViewModel data)
            => CustomResponse(await _authService.RecuperarSenha(data));

        /// <summary>
        /// Lista todos os usuários cadastrados com seus respectivos vínculos de sistemas.
        /// </summary>
        /// <returns>Lista de ViewModels de usuários.</returns>
        [HttpGet("listar-usuarios")]
        [Authorize]
        [ClaimsAuthorize("AUTH:LER")]
        public async Task<ActionResult<IEnumerable<AuthUserViewModel>>> ListarUsuarios()
            => CustomResponse(await _authService.ListarAuthUser());

        /// <summary>
        /// Obtém detalhes completos de um usuário específico por ID.
        /// </summary>
        /// <param name="id">Identificador único do usuário.</param>
        /// <returns>ViewModel com detalhes do usuário.</returns>
        [HttpGet("details-user/{id}")]
        [Authorize]
        [ClaimsAuthorize("AUTH:LER")]
        public async Task<ActionResult<AuthUserViewModel>> ObterUsuarioPorId(string id) 
            => CustomResponse(await _authService.ObterUsuarioPorId(id));

        /// <summary>
        /// Atualiza o nome de um usuário existente.
        /// </summary>
        [HttpPut("usuarios/{id}")]
        [Authorize]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> AtualizarUsuario(string id, UpdateUserViewModel model)
            => CustomResponse(await _authService.AtualizarUsuarioAsync(id, model));

        /// <summary>
        /// [Legado v1 — Depreciado] Retorna um novo par de tokens (JWT + RefreshToken) com base em um refreshToken válido.
        /// Prefira POST /connect/token com grant_type=refresh_token.
        /// </summary>
        /// <param name="refreshTokenViewModel">refresh token e sistema.</param>
        /// <returns>Objeto contendo o token de acesso e refresh token gerados.</returns>
        [HttpPost("refresh-token")]
        [EnableRateLimiting(SecurityConfig.TokenPolicy)]
        [Obsolete("Endpoint legado v1. Migre para POST /connect/token (grant_type=refresh_token).")]
        public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenRequestViewModel refreshTokenViewModel)
        {
            if (!_securitySettings.EnableLegacyV1Auth)
                return StatusCode(StatusCodes.Status410Gone, new
                {
                    success = false,
                    errors = new[] { "Endpoint legado v1 desabilitado. Utilize POST /connect/token (grant_type=refresh_token)." }
                });

            Response.Headers["Deprecation"] = "true";
            Response.Headers.Append("Link", "</.well-known/openid-configuration>; rel=\"successor-version\"");
            return CustomResponse(new { token = await _authService.RefreshToken(refreshTokenViewModel) });
        }
    }
}
