using Microsoft.AspNetCore.Identity;

namespace Identix.Infra.Identity
{
    public class ApplicationUser : IdentityUser
    {
        public required string Nome { get; set; }
    }
}
