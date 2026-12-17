using Identix.Domain.ViewModel;
using System.Security.Claims;

namespace Identix.Application.Extensions
{
    public static class ApplicationClaimViewModelExtensions
    {
        public static Claim ToClaim(this ApplicationClaimViewModel claim)
            => new Claim("permission", claim.ClaimValue.ToUpper());
    }
}
