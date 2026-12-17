using System.ComponentModel.DataAnnotations;

namespace Identix.Domain.ViewModel;

public class OAuthClientViewModel
{
    public string Id { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ClientType { get; set; } = "public";
    public bool RequirePkce { get; set; } = true;
    public bool AllowIntrospection { get; set; }
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];
}

public class SaveOAuthClientViewModel
{
    [Required(ErrorMessage = "O ClientId é obrigatório.")]
    [StringLength(100, MinimumLength = 2, ErrorMessage = "O ClientId deve ter entre 2 e 100 caracteres.")]
    public string ClientId { get; set; } = string.Empty;

    [Required(ErrorMessage = "O nome de exibição é obrigatório.")]
    [StringLength(150, MinimumLength = 2, ErrorMessage = "O nome deve ter entre 2 e 150 caracteres.")]
    public string DisplayName { get; set; } = string.Empty;

    [Required(ErrorMessage = "O tipo do cliente é obrigatório.")]
    public string ClientType { get; set; } = "public";

    public bool RequirePkce { get; set; } = true;
    public bool AllowIntrospection { get; set; }
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> GrantTypes { get; set; } = ["authorization_code"];
    public List<string> Scopes { get; set; } = ["openid", "profile", "email"];
}

public class OAuthClientSecretResultViewModel
{
    public string ClientId { get; set; } = string.Empty;
    public string? ClientSecret { get; set; }
}

public class OAuthScopeViewModel
{
    public string Id { get; set; } = string.Empty;

    [Required(ErrorMessage = "O nome do scope é obrigatório.")]
    [StringLength(100, MinimumLength = 2)]
    public string Name { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;
    public List<string> Resources { get; set; } = [];
}
