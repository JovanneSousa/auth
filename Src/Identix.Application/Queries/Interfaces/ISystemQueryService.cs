using Identix.Domain.ViewModel;

namespace Identix.Application.Queries.Interfaces
{
    public interface ISystemQueryService
    {
        Task<List<SystemViewModel>> ObterSistemasComPermissoes();
        Task<List<AuthUserViewModel>> ObterUsuariosPorSistema(string sistemaId);
    }
}
