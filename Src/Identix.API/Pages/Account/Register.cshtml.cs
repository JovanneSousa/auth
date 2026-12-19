using System.ComponentModel.DataAnnotations;
using Identix.API.Configuration;
using Identix.API.Services;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace Identix.API.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting(SecurityConfig.RegisterPolicy)]
public sealed class RegisterModel(
    IAuthService authService,
    INotificador notificador,
    OidcReturnUrlContextResolver returnUrlContextResolver) : PageModel
{
    [BindProperty]
    [Required(ErrorMessage = "O nome é obrigatório.")]
    [StringLength(50, MinimumLength = 2, ErrorMessage = "O nome deve ter entre 2 e 50 caracteres.")]
    public string Nome { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "O e-mail é obrigatório.")]
    [EmailAddress(ErrorMessage = "Informe um e-mail válido.")]
    public string Email { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "A senha é obrigatória.")]
    [StringLength(100, MinimumLength = 6, ErrorMessage = "A senha deve ter entre 6 e 100 caracteres.")]
    public string Password { get; set; } = string.Empty;

    [BindProperty]
    [Compare(nameof(Password), ErrorMessage = "As senhas não conferem.")]
    public string ConfirmPassword { get; set; } = string.Empty;

    [BindProperty]
    public string SelectedSystemProfile { get; set; } = string.Empty;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public List<PublicProfileOption> AvailableProfiles { get; private set; } = [];
    public string? ErrorMessage { get; private set; }

    public async Task OnGetAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;
        await LoadAvailableProfilesAsync();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        await LoadAvailableProfilesAsync();

        if (AvailableProfiles.Count == 0)
        {
            ErrorMessage = "O auto-cadastro não está habilitado para esta aplicação.";
            return Page();
        }

        if (!ModelState.IsValid)
        {
            ErrorMessage = ModelState.Values
                .SelectMany(v => v.Errors)
                .Select(e => e.ErrorMessage)
                .FirstOrDefault() ?? "Verifique os dados informados.";
            return Page();
        }

        var selected = string.IsNullOrWhiteSpace(SelectedSystemProfile)
            ? AvailableProfiles[0].Value
            : SelectedSystemProfile;

        var matchedProfile = AvailableProfiles.FirstOrDefault(
            p => string.Equals(p.Value, selected, StringComparison.OrdinalIgnoreCase));

        if (matchedProfile is null)
        {
            ErrorMessage = "Perfil selecionado não é permitido para auto-cadastro.";
            return Page();
        }

        var parts = matchedProfile.Value.Split('|', 2);
        if (parts.Length != 2)
        {
            ErrorMessage = "Perfil selecionado inválido.";
            return Page();
        }

        var userId = await authService.AdicionarUsuarioAsync(new RegisterUserViewModel
        {
            Nome = Nome.Trim(),
            Email = Email.Trim(),
            Password = Password,
            ConfirmPassword = ConfirmPassword,
            System = parts[0],
            Profile = parts[1]
        }, isAdminRegistration: false);

        if (string.IsNullOrWhiteSpace(userId) || notificador.TemNotificacao())
        {
            ErrorMessage = notificador.ObterNotificacoes()
                .Select(n => n.Mensagem)
                .FirstOrDefault() ?? "Não foi possível criar a conta. Verifique os dados informados.";
            return Page();
        }

        return RedirectToPage("/Account/Login", new
        {
            returnUrl = ReturnUrl,
            status = "registered"
        });
    }

    private async Task LoadAvailableProfilesAsync()
    {
        AvailableProfiles = await returnUrlContextResolver.GetAllowedSelfRegistrationProfilesAsync(
            ReturnUrl,
            HttpContext.RequestAborted);

        if (string.IsNullOrWhiteSpace(SelectedSystemProfile) && AvailableProfiles.Count > 0)
            SelectedSystemProfile = AvailableProfiles[0].Value;
    }
}
