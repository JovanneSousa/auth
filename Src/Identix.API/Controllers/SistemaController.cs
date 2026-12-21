using Asp.Versioning;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Jovanne.Jwks.Client.Extensions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Identix.API.Controllers
{
    /// <summary>
    /// Controller responsável pela gestão de ecossistemas (sistemas), perfis (roles) e permissões (claims).
    /// </summary>
    [ApiVersion("1.0")]
    [Route("api/v{version:apiVersion}/sistema")]
    [Route("api/sistema")]
    [Authorize]
    public class SistemaController : ApiController
    {
        private readonly ISystemService _systemService;
        public SistemaController(
            INotificador notificador, 
            ISystemService systemService
            ) 
            : base(notificador)
        {
            _systemService = systemService;
        }

        // Sistemas

        /// <summary>
        /// Cadastra um novo sistema na plataforma.
        /// </summary>
        /// <param name="sistema">Dados do sistema a ser criado.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpPost]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> CriarSistema(SystemViewModel sistema) 
            => CustomResponse(await _systemService.AdicionaSistemaAsync(sistema));

        /// <summary>
        /// Obtém a listagem de todos os sistemas cadastrados e seus detalhes.
        /// </summary>
        /// <returns>Lista de sistemas.</returns>
        [HttpGet]
        [ClaimsAuthorize("AUTH:LER")]
        public async Task<ActionResult<SystemViewModel>> ListarSistemas()
            => CustomResponse(await _systemService.ObterTodosSistemasAsync());

        /// <summary>
        /// Atualiza os dados (Nome/URL) de um sistema existente.
        /// </summary>
        /// <param name="sistema">Dados atualizados do sistema.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpPut]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> AtualizaSistema(SystemViewModel sistema)
            => CustomResponse(await _systemService.AtualizaSistemaAsync(sistema));

        /// <summary>
        /// Remove um sistema cadastrado, validando se existem perfis vinculados.
        /// </summary>
        /// <param name="id">Identificador único do sistema.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpDelete("{id}")]
        [ClaimsAuthorize("AUTH:EXCLUIR")]
        public async Task<ActionResult<bool>> RemoverSistema(string id)
            => CustomResponse(await _systemService.RemoveSistemaAsync(id));

        /// <summary>
        /// Obtém os usuários vinculados a um sistema específico com seus respectivos perfis.
        /// </summary>
        /// <param name="id">Identificador único do sistema.</param>
        /// <returns>Lista de usuários vinculados ao sistema.</returns>
        [HttpGet("{id}/usuarios")]
        [ClaimsAuthorize("AUTH:LER")]
        public async Task<ActionResult<IEnumerable<AuthUserViewModel>>> ObterUsuariosPorSistema(string id)
            => CustomResponse(await _systemService.ObterUsuariosPorSistemaAsync(id));

        /// <summary>
        /// Vincula um usuário existente a um perfil (Role) do sistema.
        /// </summary>
        [HttpPost("{sistemaId}/usuarios/{userId}/roles/{roleId}")]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> VincularUsuarioRole(string sistemaId, string userId, string roleId)
            => CustomResponse(await _systemService.VincularUsuarioRoleAsync(sistemaId, userId, roleId));

        /// <summary>
        /// Remove o vínculo de um usuário com um perfil (Role) do sistema.
        /// </summary>
        [HttpDelete("{sistemaId}/usuarios/{userId}/roles/{roleId}")]
        [ClaimsAuthorize("AUTH:EXCLUIR")]
        public async Task<ActionResult<bool>> DesvincularUsuarioRole(string sistemaId, string userId, string roleId)
            => CustomResponse(await _systemService.DesvincularUsuarioRoleAsync(sistemaId, userId, roleId));

        // Roles

        /// <summary>
        /// Adiciona um novo perfil (Role) vinculado a um sistema.
        /// </summary>
        /// <param name="role">Dados do perfil.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpPost("roles")]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> AdicionarRole(ApplicationRoleViewModel role)
            => CustomResponse(await _systemService.AdicionaRole(role));

        /// <summary>
        /// Atualiza um perfil (Role) existente (Nome e AllowSelfRegistration).
        /// </summary>
        [HttpPut("roles/{roleId}")]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> AtualizarRole(string roleId, ApplicationRoleViewModel role)
            => CustomResponse(await _systemService.AtualizarRoleAsync(roleId, role));

        /// <summary>
        /// Remove um perfil do sistema, validando se existem claims associadas.
        /// </summary>
        /// <param name="roleId">ID do perfil a ser removido.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpDelete("roles/remover/{roleId}")]
        [ClaimsAuthorize("AUTH:EXCLUIR")]
        public async Task<ActionResult<bool>> RemoverRole(string roleId)
            => CustomResponse(await _systemService.RemoverRole(roleId));

        // Claims

        /// <summary>
        /// Associa uma nova permissão (Claim) a um perfil específico.
        /// </summary>
        /// <param name="claim">Dados da permissão e Role associada.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpPost("claim")]
        [ClaimsAuthorize("AUTH:ESCREVER")]
        public async Task<ActionResult<bool>> AdicionarClaim(ApplicationClaimViewModel claim)
            => CustomResponse(await _systemService.AdicionaClaim(claim));

        /// <summary>
        /// Remove uma permissão específica de um perfil.
        /// </summary>
        /// <param name="roleId">ID do perfil.</param>
        /// <param name="claimValue">Valor da permissão a ser removida.</param>
        /// <returns>Booleano indicando sucesso.</returns>
        [HttpDelete("claim/excluir/{roleId}/{claimValue}")]
        [ClaimsAuthorize("AUTH:EXCLUIR")]
        public async Task<ActionResult<bool>> ExcluirClaim(string roleId, string claimValue)
            => CustomResponse(await _systemService.RemoveClaim(roleId, claimValue));
    }
}
