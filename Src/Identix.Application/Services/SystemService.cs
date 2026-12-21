using System.Security.Claims;

using Identix.Application.Queries.Interfaces;
using Identix.Domain.Ports.Logging;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Identix.Infra.Logging;
using Identix.Application.Extensions;

namespace Identix.Application.Services
{
    /// <summary>
    /// Serviço de aplicação para gestão de sistemas, perfis e claims de permissão.
    /// </summary>
    public class SystemService : BaseService, ISystemService
    {
        private readonly ISystemRepository _systemRepository;
        private readonly IAuthRepository _authRepository;
        private readonly ISystemQueryService _systemQuery;
        private readonly IOAuthScopeSyncService? _scopeSyncService;
        private readonly IAppLogger<SystemService> _logger;
        public SystemService(
            INotificador notificador,
            ISystemRepository systemRepository,
            IAuthRepository authRepository,
            ISystemQueryService query,
            IOAuthScopeSyncService? scopeSyncService = null,
            IAppLogger<SystemService>? logger = null)
            : base(notificador, logger)
        {
            _systemRepository = systemRepository;
            _authRepository = authRepository;
            _systemQuery = query;
            _scopeSyncService = scopeSyncService;
            _logger = logger ?? NullAppLogger<SystemService>.Instance;
        }

        // Sistemas
        public async Task<bool> AdicionaSistemaAsync(SystemViewModel sistema)
        {
            var sys = sistema.ToSystem();
            var errors = sys.Validate();

            if(errors.Any())
                return RetornaSerieErrosProcessamento<bool>(errors);

            var result = await ExecuteAsync(
                async () => await _systemRepository.AdicionarAsync(sys));

            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao adicionar o sistema!");

            if (_scopeSyncService is not null)
                await _scopeSyncService.EnsureSystemScopeAsync(sys.Name);

            _logger.LogInformation("Sistema criado com sucesso. SystemId: {SystemId}, SystemName: {SystemName}", sys.Id, sys.Name);
            return true;
        }

        public async Task<List<SystemViewModel>> ObterTodosSistemasAsync() =>
            await _systemQuery.ObterSistemasComPermissoes();

        public async Task<bool> AtualizaSistemaAsync(SystemViewModel sistema)
        {
            if (string.IsNullOrWhiteSpace(sistema.Url) || string.IsNullOrWhiteSpace(sistema.Name))
                return RetornaErroProcessamento<bool>("O nome e url são obrigatórios!");

            var original = await ExecuteAsync(async () => await _systemRepository.ObterSistemaPorId(sistema.Id));
            if (original is null)
                return RetornaErroProcessamento<bool>("Sistema não encontrado!");

            var oldName = original.Name.Trim();
            var newName = sistema.Name.Trim();

            if (oldName.Equals("AUTH", StringComparison.OrdinalIgnoreCase) &&
                !newName.Equals("AUTH", StringComparison.OrdinalIgnoreCase))
            {
                return RetornaErroProcessamento<bool>("O sistema reservado 'AUTH' não pode ser renomeado!");
            }

            original.Url = sistema.Url.Trim();
            original.Name = newName;

            var result = await ExecuteAsync(async () => await _systemRepository.AtualizarAsync(original));
            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao atualizar sistema!");

            if (!oldName.Equals(newName, StringComparison.OrdinalIgnoreCase))
            {
                if (_scopeSyncService is not null)
                    await _scopeSyncService.RenameSystemScopeAsync(oldName, newName);

                var migratedClaims = await ExecuteAsync(async () =>
                    await _authRepository.RenomearPrefixoClaimsPorSistemaAsync(
                        original.Id,
                        oldName.ToUpperInvariant(),
                        newName.ToUpperInvariant()));

                _logger.LogInformation(
                    "Sistema renomeado com sincronização de scope e claims. SystemId: {SystemId}, OldName: {OldName}, NewName: {NewName}, MigratedClaims: {MigratedClaims}",
                    original.Id,
                    oldName,
                    newName,
                    migratedClaims);
            }
            else if (_scopeSyncService is not null)
            {
                await _scopeSyncService.EnsureSystemScopeAsync(newName);
            }

            _logger.LogInformation("Sistema atualizado com sucesso. SystemId: {SystemId}, SystemName: {SystemName}", original.Id, original.Name);
            return true;
        }

        public async Task<bool> RemoveSistemaAsync(string sistemaId)
        {
            if (string.IsNullOrWhiteSpace(sistemaId))
                return RetornaErroProcessamento<bool>("O identificador do sistema é obrigatório!");

            var sistema = await ExecuteAsync(async () => await _systemRepository.ObterSistemaPorId(sistemaId));
            if (sistema is null)
                return RetornaErroProcessamento<bool>("Sistema não encontrado!");

            if (sistema.Name.Trim().Equals("AUTH", StringComparison.OrdinalIgnoreCase))
                return RetornaErroProcessamento<bool>("O sistema reservado 'AUTH' não pode ser excluído!");

            var roles = await ExecuteAsync(async () => await _authRepository.ObterRolesPorSistemIdAsync(sistemaId));
            if (roles is not null && roles.Any())
                return RetornaErroProcessamento<bool>("Não é possível excluir o sistema, pois ele possui perfis (roles) associados!");

            var result = await ExecuteAsync(async () => await _systemRepository.RemoverAsync(sistema));
            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao excluir o sistema!");

            if (_scopeSyncService is not null)
                await _scopeSyncService.RemoveSystemScopeAsync(sistema.Name);

            _logger.LogInformation("Sistema removido com sucesso. SystemId: {SystemId}, SystemName: {SystemName}", sistema.Id, sistema.Name);
            return true;
        }

        public async Task<List<AuthUserViewModel>> ObterUsuariosPorSistemaAsync(string sistemaId) =>
            await _systemQuery.ObterUsuariosPorSistema(sistemaId);

        public async Task<bool> VincularUsuarioRoleAsync(string sistemaId, string userId, string roleId)
        {
            if (string.IsNullOrWhiteSpace(sistemaId) || string.IsNullOrWhiteSpace(userId) || string.IsNullOrWhiteSpace(roleId))
                return RetornaErroProcessamento<bool>("Sistema, usuário e perfil são obrigatórios!");

            var usuario = await ExecuteAsync(async () => await _authRepository.ObterUsuarioPorIdAsync(userId));
            if (usuario is null)
                return RetornaErroProcessamento<bool>("Usuário não encontrado!");

            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(roleId));
            if (role is null || !role.SystemId.Equals(sistemaId, StringComparison.OrdinalIgnoreCase))
                return RetornaErroProcessamento<bool>("Perfil não encontrado para este sistema!");

            var jaPossui = await ExecuteAsync(async () => await _authRepository.UsuarioPossuiRolePorIdAsync(userId, roleId));
            if (jaPossui)
                return RetornaErroProcessamento<bool>("O usuário já possui este perfil no sistema!");

            var result = await ExecuteAsync(async () => await _authRepository.SalvaUserRolePorIdAsync(userId, roleId));
            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao vincular usuário ao perfil!");

            _logger.LogInformation("Usuário vinculado ao perfil. UserId: {UserId}, SystemId: {SystemId}, RoleId: {RoleId}", userId, sistemaId, roleId);
            return true;
        }

        public async Task<bool> DesvincularUsuarioRoleAsync(string sistemaId, string userId, string roleId)
        {
            if (string.IsNullOrWhiteSpace(sistemaId) || string.IsNullOrWhiteSpace(userId) || string.IsNullOrWhiteSpace(roleId))
                return RetornaErroProcessamento<bool>("Sistema, usuário e perfil são obrigatórios!");

            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(roleId));
            if (role is null || !role.SystemId.Equals(sistemaId, StringComparison.OrdinalIgnoreCase))
                return RetornaErroProcessamento<bool>("Perfil não encontrado para este sistema!");

            var possui = await ExecuteAsync(async () => await _authRepository.UsuarioPossuiRolePorIdAsync(userId, roleId));
            if (!possui)
                return RetornaErroProcessamento<bool>("O usuário não possui este perfil vinculado!");

            var result = await ExecuteAsync(async () => await _authRepository.RemoverUserRolePorIdAsync(userId, roleId));
            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao desvincular usuário do perfil!");

            _logger.LogInformation("Usuário desvinculado do perfil. UserId: {UserId}, SystemId: {SystemId}, RoleId: {RoleId}", userId, sistemaId, roleId);
            return true;
        }


        // Roles
        public async Task<bool> AdicionaRole(ApplicationRoleViewModel roleVm)
        {
            if (string.IsNullOrWhiteSpace(roleVm.Name) || string.IsNullOrWhiteSpace(roleVm.SystemId))
                return RetornaErroProcessamento<bool>("O nome do perfil e o sistema são obrigatórios!");

            var sistema = await ExecuteAsync(async () => await _systemRepository.ObterSistemaPorId(roleVm.SystemId));
            if (sistema is not null &&
                sistema.Name.Trim().Equals("AUTH", StringComparison.OrdinalIgnoreCase) &&
                roleVm.AllowSelfRegistration)
            {
                return RetornaErroProcessamento<bool>("O sistema 'AUTH' não permite auto-registro público!");
            }

            var result = await ExecuteAsync(async () => await _systemRepository.AdicionaRole(roleVm.toRole()));
            if (!result)
                return RetornaErroProcessamento<bool>("Falha ao adicionar o perfil!");

            _logger.LogInformation("Perfil criado. SystemId: {SystemId}, RoleName: {RoleName}", roleVm.SystemId, roleVm.Name);
            return true;
        }

        public async Task<bool> AtualizarRoleAsync(string roleId, ApplicationRoleViewModel roleVm)
        {
            if (string.IsNullOrWhiteSpace(roleId) || string.IsNullOrWhiteSpace(roleVm.Name))
                return RetornaErroProcessamento<bool>("O identificador e o nome do perfil são obrigatórios!");

            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(roleId));
            if (role is null)
                return RetornaErroProcessamento<bool>("Role não encontrada!");

            var sistema = await ExecuteAsync(async () => await _systemRepository.ObterSistemaPorId(role.SystemId));
            if (sistema is not null &&
                sistema.Name.Trim().Equals("AUTH", StringComparison.OrdinalIgnoreCase) &&
                roleVm.AllowSelfRegistration)
            {
                return RetornaErroProcessamento<bool>("O sistema 'AUTH' não permite auto-registro público!");
            }

            role.Name = roleVm.Name.Trim();
            role.AllowSelfRegistration = roleVm.AllowSelfRegistration;

            var result = await ExecuteAsync(async () => await _authRepository.AtualizarRoleAsync(role));
            if (result is null || !result.Succeeded)
                return RetornaErroProcessamento<bool>("Falha ao atualizar o perfil!");

            _logger.LogInformation("Perfil atualizado. RoleId: {RoleId}, RoleName: {RoleName}, AllowSelfRegistration: {AllowSelfRegistration}",
                role.Id, role.Name, role.AllowSelfRegistration);
            return true;
        }

        public async Task<bool> RemoverRole(string roleId)
        {
            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(roleId));
            if (role is null)
                return RetornaErroProcessamento<bool>("Role não encontrada!");

            var claims = await ExecuteAsync(async () => await _authRepository.ObterClaimsRoleAsync(role));
            if (claims is not null && claims.Any())
                return RetornaErroProcessamento<bool>("Não foi possivel excluir a role, pois ela possui claims");

            var result = await ExecuteAsync(async () => await _authRepository.RemoverRoleAsync(role));
            if (result is null || !result.Succeeded)
                return RetornaErroProcessamento<bool>("Falha inesperada ao excluir a role!");

            _logger.LogInformation("Perfil removido. RoleId: {RoleId}, SystemId: {SystemId}", roleId, role.SystemId);
            return true;
        }

        // Claims
        public async Task<bool> AdicionaClaim(ApplicationClaimViewModel claimVM)
        {
            if (string.IsNullOrWhiteSpace(claimVM.RoleId) || string.IsNullOrWhiteSpace(claimVM.ClaimValue))
                return RetornaErroProcessamento<bool>("A role e o valor da claim são obrigatórios!");

            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(claimVM.RoleId));
            if (role is null)
                return RetornaErroProcessamento<bool>("Falha ao adicionar claim, Role não encontrada");

            var normalizedValue = claimVM.ClaimValue.Trim().ToUpperInvariant();
            var sistema = await ExecuteAsync(async () => await _systemRepository.ObterSistemaPorId(role.SystemId));
            if (sistema is not null && !string.IsNullOrWhiteSpace(sistema.Name))
            {
                var expectedPrefix = $"{sistema.Name.Trim().ToUpperInvariant()}:";
                if (!normalizedValue.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase) ||
                    normalizedValue.Length <= expectedPrefix.Length)
                {
                    return RetornaErroProcessamento<bool>(
                        $"A claim deve seguir o padrão '{expectedPrefix}<ACAO>' (ex.: {expectedPrefix}LER).");
                }
            }

            claimVM.ClaimValue = normalizedValue;
            var claim = claimVM.ToClaim();
            var result = await ExecuteAsync(async () => await _authRepository.SalvaRoleClaim(role, claim));
            if (result is null || !result.Succeeded)
                return RetornaErroProcessamento<bool>("Falha ao adicionar claim");

            _logger.LogInformation("Permissão adicionada ao perfil. RoleId: {RoleId}, ClaimValue: {ClaimValue}", claimVM.RoleId, claimVM.ClaimValue);
            return true;
        }

        public async Task<bool> RemoveClaim(string roleId, string claimValue)
        {
            var role = await ExecuteAsync(async () => await _authRepository.ObterRolePorId(roleId));
            if (role is null)
                return RetornaErroProcessamento<bool>("Falha ao excluir claim, Role não encontrada!");

            var result = await ExecuteAsync(
                async () => await _authRepository.ExcluirRoleClaim(role, new Claim("permission", claimValue))
                );
            if (result is null || !result.Succeeded)
                return RetornaErroProcessamento<bool>("Falha ao excluir claim!");

            _logger.LogInformation("Permissão removida do perfil. RoleId: {RoleId}, ClaimValue: {ClaimValue}", roleId, claimValue);
            return true;
        }
    }
}
