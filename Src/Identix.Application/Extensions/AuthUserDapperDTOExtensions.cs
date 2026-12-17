using Identix.Application.DTOs;
using Identix.Domain.ViewModel;
using System.Security.Claims;

namespace Identix.Application.Extensions
{
    public static class AuthUserDapperDTOExtensions
    {
        public static AuthUserViewModel ToViewModel(this AuthUserDapperDTO usuario) =>
            new()
            {
                Email = usuario.Email,
                Id = usuario.UserId,
                Nome = usuario.Nome,
                Systems = new()
            };
    }

    public static class SystemDappterDTOExtensions
    {
        public static SystemViewModel ToViewModel(this SystemDapperDTO sistema, ApplicationRoleDapperDTO? role = default) =>
        new()
        {
            Id = sistema.SystemId,
            Name = sistema.Name,
            Url = sistema.Url,
            Permissoes = role is not null && role.EhValido()
                ? new List<ApplicationRoleViewModel> { role.ToViewModel() } 
                : new()
        };
    }

    public static class ApplicationRoleDapperDTOExtensions
    {
        public static ApplicationRoleViewModel ToViewModel(this ApplicationRoleDapperDTO role)
        {
            List<ApplicationClaimViewModel> claims = new();
            foreach (string claim in role.Claims)
                claims.Add(new ApplicationClaimViewModel(role.RoleId, claim));

            return new ApplicationRoleViewModel()
            {
                Id = role.RoleId,
                Name = role.Name,
                SystemId = string.Empty,
                AllowSelfRegistration = role.AllowSelfRegistration,
                Claims = claims
            };
        }

        public static bool EhValido(this ApplicationRoleDapperDTO role) 
            => role is not null && !string.IsNullOrEmpty(role.RoleId);
    }
}
