using System.Collections.Immutable;
using System.Security.Claims;
using Identix.API.Configuration;
using Identix.Application.Services;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.API.Controllers;

[ApiExplorerSettings(IgnoreApi = true)]
public sealed class ConnectController(
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager,
    IAuthRepository authRepository,
    IOpenIddictApplicationManager applicationManager,
    IOpenIddictScopeManager scopeManager,
    IAppLogger<ConnectController> logger) : Controller
{
    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    [IgnoreAntiforgeryToken]
    [EnableRateLimiting(SecurityConfig.TokenPolicy)]
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("Não foi possível recuperar a requisição OAuth2/OIDC.");

        var authResult = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

        if (!authResult.Succeeded ||
            request.HasPromptValue(PromptValues.Login) ||
            (request.MaxAge is not null &&
             authResult.Properties?.IssuedUtc is not null &&
             DateTimeOffset.UtcNow - authResult.Properties.IssuedUtc > TimeSpan.FromSeconds(request.MaxAge.Value)))
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Forbid(
                    authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.LoginRequired,
                        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "O usuário não está autenticado."
                    }));
            }

            var prompt = string.Join(" ", request.GetPromptValues().Remove(PromptValues.Login));
            var parameters = Request.HasFormContentType
                ? Request.Form.Where(p => p.Key != Parameters.Prompt).ToList()
                : Request.Query.Where(p => p.Key != Parameters.Prompt).ToList();

            if (!string.IsNullOrWhiteSpace(prompt))
                parameters.Add(KeyValuePair.Create(Parameters.Prompt, new StringValues(prompt)));

            return Challenge(
                authenticationSchemes: IdentityConstants.ApplicationScheme,
                properties: new AuthenticationProperties
                {
                    RedirectUri = Request.PathBase + Request.Path + QueryString.Create(parameters)
                });
        }

        var user = await userManager.GetUserAsync(authResult.Principal);
        if (user is null || !await signInManager.CanSignInAsync(user))
        {
            if (user is not null)
            {
                logger.LogWarning(
                    "Sessão SSO invalidada em /connect/authorize pois o usuário não pode mais autenticar. UserId: {UserId}",
                    user.Id);
                await signInManager.SignOutAsync();
            }

            return Challenge(
                authenticationSchemes: IdentityConstants.ApplicationScheme,
                properties: new AuthenticationProperties
                {
                    RedirectUri = Request.PathBase + Request.Path + Request.QueryString
                });
        }

        var scopes = request.GetScopes();
        var resources = await ListResourcesAsync(scopes);
        var (principal, errorResult) = await BuildUserPrincipalAsync(user, scopes, resources, Errors.AccessDenied);
        if (errorResult is not null)
            return errorResult;

        logger.LogInformation(
            "Autorização OIDC concedida. UserId: {UserId}, ClientId: {ClientId}, Scopes: {Scopes}",
            user.Id,
            request.ClientId,
            string.Join(" ", scopes));

        return SignIn(principal!, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [HttpPost("~/connect/token")]
    [IgnoreAntiforgeryToken]
    [EnableRateLimiting(SecurityConfig.TokenPolicy)]
    [Produces("application/json")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("Não foi possível recuperar a requisição OAuth2/OIDC.");

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            var authResult = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            var userId = authResult.Principal?.GetClaim(Claims.Subject);
            var user = !string.IsNullOrWhiteSpace(userId)
                ? await userManager.FindByIdAsync(userId)
                : null;

            if (user is null || !await signInManager.CanSignInAsync(user))
            {
                logger.LogWarning(
                    "Troca de token OAuth2 recusada (invalid_grant). UserId: {UserId}, ClientId: {ClientId}, GrantType: {GrantType}",
                    userId ?? "unknown",
                    request.ClientId,
                    request.GrantType);

                return Forbid(
                    authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
                        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "O token não é mais válido."
                    }));
            }

            var scopes = authResult.Principal!.GetScopes();
            var resources = await ListResourcesAsync(scopes);
            var (principal, errorResult) = await BuildUserPrincipalAsync(user, scopes, resources, Errors.InvalidGrant);
            if (errorResult is not null)
                return errorResult;

            logger.LogInformation(
                "Token OAuth2 emitido. UserId: {UserId}, ClientId: {ClientId}, GrantType: {GrantType}, Scopes: {Scopes}",
                user.Id,
                request.ClientId,
                request.GrantType,
                string.Join(" ", scopes));

            return SignIn(principal!, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsClientCredentialsGrantType())
        {
            var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
                ?? throw new InvalidOperationException("Aplicação cliente não encontrada.");

            var identity = new ClaimsIdentity(
                authenticationType: TokenValidationParameters.DefaultAuthenticationType,
                nameType: Claims.Name,
                roleType: Claims.Role);

            identity.SetClaim(Claims.Subject, await applicationManager.GetClientIdAsync(application));
            identity.SetClaim(Claims.Name, await applicationManager.GetDisplayNameAsync(application));

            var scopes = request.GetScopes();
            var resources = await ListResourcesAsync(scopes);

            identity.SetScopes(scopes);
            identity.SetResources(resources);
            identity.SetDestinations(_ => [Destinations.AccessToken]);

            logger.LogInformation(
                "Token OAuth2 (client_credentials) emitido. ClientId: {ClientId}, Scopes: {Scopes}",
                request.ClientId,
                string.Join(" ", scopes));

            return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        throw new InvalidOperationException("O grant_type informado não é suportado.");
    }

    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    [HttpGet("~/connect/userinfo")]
    [HttpPost("~/connect/userinfo")]
    [IgnoreAntiforgeryToken]
    [Produces("application/json")]
    public async Task<IActionResult> Userinfo()
    {
        var userId = User.GetClaim(Claims.Subject);
        var user = !string.IsNullOrWhiteSpace(userId)
            ? await userManager.FindByIdAsync(userId)
            : null;

        if (user is null)
        {
            return Challenge(
                authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                properties: new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidToken,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "O usuário associado ao token não foi encontrado."
                }));
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [Claims.Subject] = user.Id
        };

        if (User.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = user.Nome;
            if (!string.IsNullOrWhiteSpace(user.UserName))
                claims[Claims.PreferredUsername] = user.UserName;
        }

        if (User.HasScope(Scopes.Email) && !string.IsNullOrWhiteSpace(user.Email))
        {
            claims[Claims.Email] = user.Email;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }

        if (User.HasScope(Scopes.Roles))
        {
            var roles = User.FindAll(Claims.Role)
                .Select(c => c.Value)
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (roles.Length > 0)
                claims[Claims.Role] = roles;
        }

        var permissions = User.FindAll("permission")
            .Select(c => c.Value)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (permissions.Length > 0)
            claims["permission"] = permissions;

        return Ok(claims);
    }

    [HttpGet("~/connect/endsession")]
    [HttpPost("~/connect/endsession")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> EndSession()
    {
        var request = HttpContext.GetOpenIddictServerRequest();
        var cookieAuth = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var userId = cookieAuth.Principal?.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? cookieAuth.Principal?.GetClaim(Claims.Subject)
                     ?? User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? User.GetClaim(Claims.Subject);

        // Proteção contra Logout CSRF: GET sem id_token_hint exige confirmação explícita via POST + AntiForgeryToken
        if (HttpMethods.IsGet(Request.Method) &&
            cookieAuth.Succeeded &&
            string.IsNullOrWhiteSpace(request?.IdTokenHint))
        {
            logger.LogWarning(
                "Requisição GET /connect/endsession sem id_token_hint redirecionada para confirmação explícita. UserId: {UserId}",
                userId ?? "unknown");

            return RedirectToPage("/Account/Logout");
        }

        await signInManager.SignOutAsync();

        logger.LogInformation("Sessão OIDC encerrada (endsession). UserId: {UserId}", userId ?? "unknown");

        return SignOut(
            authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            properties: new AuthenticationProperties
            {
                RedirectUri = "/"
            });
    }

    private async Task<List<string>> ListResourcesAsync(ImmutableArray<string> scopes)
    {
        var resources = new List<string>();
        await foreach (var resource in scopeManager.ListResourcesAsync(scopes))
        {
            resources.Add(resource);
        }
        return resources;
    }

    private async Task<(ClaimsPrincipal? Principal, IActionResult? ErrorResult)> BuildUserPrincipalAsync(
        ApplicationUser user,
        ImmutableArray<string> scopes,
        IReadOnlyCollection<string> resources,
        string errorCode)
    {
        var userClaims = await authRepository.ObterClaimsPorUsuarioAsync(user);
        var userRoles = await authRepository.ObterRolesComSistemaPorUsuarioAsync(user);
        var accessResult = OidcClaimsHelper.FilterAndValidateAccess(userClaims, userRoles, resources);

        if (!accessResult.HasAccess)
        {
            var denied = string.Join(", ", accessResult.DeniedResources);
            logger.LogWarning(
                "Acesso OIDC negado por falta de permissão nos recursos solicitados. UserId: {UserId}, DeniedResources: {DeniedResources}",
                user.Id,
                denied);
            var forbid = Forbid(
                authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                properties: new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = errorCode,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
                        $"Usuário não possui permissão nos recursos solicitados: {denied}."
                }));
            return (null, forbid);
        }

        var identity = new ClaimsIdentity(
            authenticationType: TokenValidationParameters.DefaultAuthenticationType,
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject, user.Id)
                .SetClaim(Claims.Name, user.Nome)
                .SetClaim(Claims.PreferredUsername, user.UserName)
                .SetClaim(Claims.Email, user.Email)
                .SetClaim(Claims.EmailVerified, user.EmailConfirmed);

        foreach (var role in accessResult.AllowedRoles)
        {
            identity.AddClaim(new Claim(Claims.Role, role));
        }

        foreach (var permission in accessResult.AllowedPermissions)
        {
            identity.AddClaim(new Claim("permission", permission.Value));
        }

        identity.SetScopes(scopes);
        identity.SetResources(resources);

        var scopeSet = scopes.ToHashSet(StringComparer.Ordinal);
        identity.SetDestinations(claim =>
        {
            var (toAccess, toId) = OidcClaimsHelper.GetClaimDestinations(claim.Type, scopeSet);
            var destinations = new List<string>(2);
            if (toAccess) destinations.Add(Destinations.AccessToken);
            if (toId) destinations.Add(Destinations.IdentityToken);
            return destinations;
        });

        return (new ClaimsPrincipal(identity), null);
    }
}
