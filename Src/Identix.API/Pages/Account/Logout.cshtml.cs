using System.Security.Claims;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Identix.API.Pages.Account;

[AllowAnonymous]
public sealed class LogoutModel(
    SignInManager<ApplicationUser> signInManager,
    IAppLogger<LogoutModel> logger) : PageModel
{
    public async Task<IActionResult> OnGetAsync()
    {
        var cookieAuth = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!cookieAuth.Succeeded)
            return RedirectToPage("/Account/Login", new { status = "loggedout" });

        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var cookieAuth = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var userId = cookieAuth.Principal?.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";

        await signInManager.SignOutAsync();
        logger.LogInformation("Sessão encerrada após confirmação explícita (/Account/Logout). UserId: {UserId}", userId);

        return RedirectToPage("/Account/Login", new { status = "loggedout" });
    }
}
