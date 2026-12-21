using System.ComponentModel.DataAnnotations;
using Identix.API.Configuration;
using Identix.API.Services;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace Identix.API.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting(SecurityConfig.LoginPolicy)]
public sealed class LoginModel(
    SignInManager<ApplicationUser> signInManager,
    OidcReturnUrlContextResolver returnUrlContextResolver,
    IAppLogger<LoginModel> logger) : PageModel
{
    [BindProperty]
    [Required(ErrorMessage = "O e-mail é obrigatório.")]
    [EmailAddress(ErrorMessage = "Informe um e-mail válido.")]
    public string Email { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "A senha é obrigatória.")]
    public string Password { get; set; } = string.Empty;

    [BindProperty]
    public bool RememberMe { get; set; } = false;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public bool CanSelfRegister { get; private set; }
    public string? ErrorMessage { get; private set; }
    public string? SuccessMessage { get; private set; }

    public async Task OnGetAsync(string? returnUrl = null, string? status = null, string? email = null)
    {
        ReturnUrl = returnUrl;
        if (!string.IsNullOrWhiteSpace(email))
            Email = email;

        SuccessMessage = status switch
        {
            "registered" => "Conta criada com sucesso! Entre com seu e-mail e senha para continuar.",
            "reset" => "Senha redefinida com sucesso! Entre com sua nova senha.",
            "loggedout" => "Sessão encerrada com sucesso.",
            _ => null
        };

        await LoadSelfRegistrationAvailabilityAsync();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        await LoadSelfRegistrationAvailabilityAsync();

        if (!ModelState.IsValid)
        {
            ErrorMessage = "Informe um e-mail e senha válidos.";
            return Page();
        }

        var normalizedEmail = Email.Trim();
        var result = await signInManager.PasswordSignInAsync(
            normalizedEmail,
            Password,
            isPersistent: RememberMe,
            lockoutOnFailure: true);

        var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var user = await signInManager.UserManager.FindByEmailAsync(normalizedEmail);
        var userId = user?.Id ?? "unknown";

        if (result.Succeeded)
        {
            logger.LogInformation(
                "Login interativo concluído com sucesso. UserId: {UserId}, RememberMe: {RememberMe}, RemoteIp: {RemoteIp}",
                userId,
                RememberMe,
                remoteIp);

            if (!string.IsNullOrWhiteSpace(ReturnUrl) && Url.IsLocalUrl(ReturnUrl))
                return LocalRedirect(ReturnUrl);

            return LocalRedirect("/");
        }

        if (result.IsLockedOut)
        {
            logger.LogWarning(
                "Tentativa de login em conta bloqueada (lockout). UserId: {UserId}, RemoteIp: {RemoteIp}",
                userId,
                remoteIp);
        }
        else
        {
            logger.LogWarning(
                "Falha de autenticação no login interativo. UserId: {UserId}, RemoteIp: {RemoteIp}",
                userId,
                remoteIp);
        }

        // Resposta uniforme (anti-enumeração de contas bloqueadas vs inexistentes)
        ErrorMessage = "E-mail ou senha incorretos.";

        return Page();
    }

    private async Task LoadSelfRegistrationAvailabilityAsync()
    {
        var profiles = await returnUrlContextResolver.GetAllowedSelfRegistrationProfilesAsync(
            ReturnUrl,
            HttpContext.RequestAborted);
        CanSelfRegister = profiles.Count > 0;
    }
}
