using Identix.Domain.ViewModel;
namespace Identix.Infra.Interfaces
{
    /// <summary>
    /// Interface que define as operações de negócio para gestão de sistemas e permissões.
    /// </summary>
    public interface ISystemService
    {
        // Sistemas
        
        /// <summary>
        /// Cadastra um novo sistema na plataforma.
        /// </summary>
        Task<bool> AdicionaSistemaAsync(SystemViewModel sistema);

        /// <summary>
        /// Atualiza dados básicos de um sistema.
        /// </summary>
        Task<bool> AtualizaSistemaAsync(SystemViewModel sistema);

        /// <summary>
        /// Remove um sistema da base de dados, desde que não possua perfis vinculados.
        /// </summary>
        Task<bool> RemoveSistemaAsync(string sistemaId);

        /// <summary>
        /// Retorna os usuários vinculados a um sistema específico com seus perfis.
        /// </summary>
        Task<List<AuthUserViewModel>> ObterUsuariosPorSistemaAsync(string sistemaId);

        /// <summary>
        /// Vincula um usuário existente a um perfil (Role) de um sistema.
        /// </summary>
        Task<bool> VincularUsuarioRoleAsync(string sistemaId, string userId, string roleId);

        /// <summary>
        /// Remove o vínculo de um usuário com um perfil (Role) de um sistema.
        /// </summary>
        Task<bool> DesvincularUsuarioRoleAsync(string sistemaId, string userId, string roleId);

        /// <summary>
        /// Retorna todos os sistemas com suas respectivas permissões.
        /// </summary>
        Task<List<SystemViewModel>> ObterTodosSistemasAsync();

        // Roles
        
        /// <summary>
        /// Adiciona um perfil de acesso a um sistema.
        /// </summary>
        Task<bool> AdicionaRole(ApplicationRoleViewModel roleVm);

        /// <summary>
        /// Atualiza um perfil de acesso existente (Nome e AllowSelfRegistration).
        /// </summary>
        Task<bool> AtualizarRoleAsync(string roleId, ApplicationRoleViewModel roleVm);

        /// <summary>
        /// Remove um perfil de acesso.
        /// </summary>
        Task<bool> RemoverRole(string roleId);


        // Claims
        
        /// <summary>
        /// Adiciona uma claim de permissão a um perfil.
        /// </summary>
        Task<bool> AdicionaClaim(ApplicationClaimViewModel claim);

        /// <summary>
        /// Remove uma claim de permissão de um perfil.
        /// </summary>
        Task<bool> RemoveClaim(string roleId, string claimValue);
    }
}
