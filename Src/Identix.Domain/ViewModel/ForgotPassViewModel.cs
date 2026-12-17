using System.ComponentModel.DataAnnotations;

namespace Identix.Domain.ViewModel
{
    public class ForgotPassViewModel
    {
        [Required(ErrorMessage = "O campo {0} é obrigatório")]
        [EmailAddress(ErrorMessage = "O campo {0} está em formato inválido")]
        public required string Email { get; set; }
    }
}
