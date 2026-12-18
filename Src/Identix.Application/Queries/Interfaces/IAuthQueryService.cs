using Identix.Domain.ViewModel;

namespace Identix.Application.Queries.Interfaces
{
    public interface IAuthQueryService
    {
        Task<AuthUserViewModel?> ObterUsuarioPorId(string id);
        Task<List<AuthUserViewModel>> ObterUsuariosComSistemas();
    }
}
