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
public sealed class ResetPasswordModel(
    IAuthService authService,
    INotificador notificador) : PageModel
{
    [BindProperty(SupportsGet = true)]
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [BindProperty(SupportsGet = true)]
    [Required]
    public string Token { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "A nova senha é obrigatória.")]
    [StringLength(100, MinimumLength = 6, ErrorMessage = "A senha deve ter entre 6 e 100 caracteres.")]
    public string Password { get; set; } = string.Empty;

    [BindProperty]
    [Compare(nameof(Password), ErrorMessage = "As senhas não conferem.")]
    public string ConfirmPassword { get; set; } = string.Empty;

    public string? ErrorMessage { get; private set; }

    public void OnGet(string? email = null, string? token = null)
    {
        if (!string.IsNullOrWhiteSpace(email)) Email = email;
        if (!string.IsNullOrWhiteSpace(token)) Token = token;

        if (string.IsNullOrWhiteSpace(Email) || string.IsNullOrWhiteSpace(Token))
            ErrorMessage = "Link de redefinição inválido ou expirado.";
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
        {
            ErrorMessage = ModelState.Values
                .SelectMany(v => v.Errors)
                .Select(e => e.ErrorMessage)
                .FirstOrDefault() ?? "Verifique os dados informados.";
            return Page();
        }

        var ok = await authService.RecuperarSenha(new ResetPassViewModel
        {
            Email = Email.Trim(),
            Token = Token,
            Password = Password,
            ConfirmPassword = ConfirmPassword
        });

        if (!ok || notificador.TemNotificacao())
        {
            ErrorMessage = notificador.ObterNotificacoes()
                .Select(n => n.Mensagem)
                .FirstOrDefault() ?? "Não foi possível redefinir a senha. O link pode ter expirado.";
            return Page();
        }

        return RedirectToPage("/Account/Login", new { status = "reset" });
    }
}
