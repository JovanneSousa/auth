using System.ComponentModel.DataAnnotations;
using Identix.API.Configuration;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace Identix.API.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting(SecurityConfig.RecoveryPolicy)]
public sealed class ForgotPasswordModel(IAuthService authService) : PageModel
{
    [BindProperty]
    [Required(ErrorMessage = "O e-mail é obrigatório.")]
    [EmailAddress(ErrorMessage = "Informe um e-mail válido.")]
    public string Email { get; set; } = string.Empty;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public bool EmailSent { get; private set; }
    public string? ErrorMessage { get; private set; }

    public void OnGet(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
        {
            ErrorMessage = "Informe um e-mail válido.";
            return Page();
        }

        await authService.GerarTokenResetarSenha(new ForgotPassViewModel
        {
            Email = Email.Trim()
        });

        // Resposta uniforme (anti-enumeração de usuários)
        EmailSent = true;
        return Page();
    }
}
