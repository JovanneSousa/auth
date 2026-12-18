using System.Security.Claims;
using Identix.Application.Services;
using Xunit;

namespace Identix.UnitTests;

public class OidcClaimsHelperTests
{
    [Fact]
    public void FilterAndValidatePermissions_SemRecursosSolicitados_DevePermitirSemClaimsDePermissao()
    {
        var userClaims = new[] { new Claim("permission", "AUTH:LER") };

        var result = OidcClaimsHelper.FilterAndValidatePermissions(userClaims, []);

        Assert.True(result.HasAccess);
        Assert.Empty(result.AllowedPermissions);
        Assert.Empty(result.DeniedResources);
    }

    [Fact]
    public void FilterAndValidatePermissions_UsuarioComMultiplosSistemas_DeveIsolarApenasPermissoesDoRecursoSolicitado()
    {
        var userClaims = new[]
        {
            new Claim("permission", "AUTH:LER"),
            new Claim("permission", "AUTH:ESCREVER"),
            new Claim("permission", "FIN:LER"),
            new Claim("permission", "FIN:TRN_CRIAR"),
            new Claim("permission", "FIN:LER")
        };

        var result = OidcClaimsHelper.FilterAndValidatePermissions(userClaims, ["FIN"]);

        Assert.True(result.HasAccess);
        Assert.Empty(result.DeniedResources);
        Assert.Equal(2, result.AllowedPermissions.Count);
        Assert.All(result.AllowedPermissions, c => Assert.StartsWith("FIN:", c.Value));
        Assert.DoesNotContain(result.AllowedPermissions, c => c.Value.StartsWith("AUTH:"));
    }

    [Fact]
    public void FilterAndValidatePermissions_UsuarioSemPermissaoEmUmDosRecursos_DeveNegarAcessoEInformarRecursoNegado()
    {
        var userClaims = new[]
        {
            new Claim("permission", "FIN:LER")
        };

        var result = OidcClaimsHelper.FilterAndValidatePermissions(userClaims, ["FIN", "AUTH"]);

        Assert.False(result.HasAccess);
        Assert.Empty(result.AllowedPermissions);
        Assert.Single(result.DeniedResources);
        Assert.Equal("AUTH", result.DeniedResources[0]);
    }

    [Fact]
    public void FilterAndValidatePermissions_PrefixoSimilarDeOutroSistema_NaoDeveDarFalsoPositivo()
    {
        var userClaims = new[]
        {
            new Claim("permission", "FINANCEIRO:LER")
        };

        var result = OidcClaimsHelper.FilterAndValidatePermissions(userClaims, ["FIN"]);

        Assert.False(result.HasAccess);
        Assert.Contains("FIN", result.DeniedResources);
    }

    [Fact]
    public void GetClaimDestinations_Permission_DeveIrApenasParaAccessToken()
    {
        var (toAccess, toId) = OidcClaimsHelper.GetClaimDestinations("permission", ["openid", "profile", "email"]);

        Assert.True(toAccess);
        Assert.False(toId);
    }

    [Theory]
    [InlineData("name", new[] { "openid", "profile" }, true, true)]
    [InlineData("name", new[] { "openid" }, true, false)]
    [InlineData("email", new[] { "openid", "email" }, true, true)]
    [InlineData("email", new[] { "openid", "profile" }, true, false)]
    [InlineData("email_verified", new[] { "openid", "email" }, true, true)]
    [InlineData("role", new[] { "openid", "roles" }, true, true)]
    [InlineData("role", new[] { "openid", "profile" }, false, false)]
    [InlineData("sub", new[] { "openid" }, true, true)]
    public void GetClaimDestinations_ClaimsOidc_DevemRespeitarScopesConcedidos(
        string claimType,
        string[] scopes,
        bool expectedAccess,
        bool expectedId)
    {
        var (toAccess, toId) = OidcClaimsHelper.GetClaimDestinations(claimType, scopes);

        Assert.Equal(expectedAccess, toAccess);
        Assert.Equal(expectedId, toId);
    }

    [Fact]
    public void FilterAndValidateAccess_UsuarioComRoleNoSistemaESemClaims_DevePermitirEExporRoleDoSistema()
    {
        var userRoles = new[]
        {
            ("GRAFANA", "GRAFANA:ADMIN"),
            ("AUTH", "AUTH:ADMIN")
        };

        var result = OidcClaimsHelper.FilterAndValidateAccess([], userRoles, ["GRAFANA"]);

        Assert.True(result.HasAccess);
        Assert.Empty(result.AllowedPermissions);
        Assert.Empty(result.DeniedResources);
        Assert.Single(result.AllowedRoles);
        Assert.Equal("GRAFANA:ADMIN", result.AllowedRoles[0]);
    }

    [Fact]
    public void FilterAndValidateAccess_SemRecursosSolicitados_NaoDeveVazarRolesNemPermissoes()
    {
        var userClaims = new[] { new Claim("permission", "AUTH:LER") };
        var userRoles = new[] { ("GRAFANA", "GRAFANA:ADMIN") };

        var result = OidcClaimsHelper.FilterAndValidateAccess(userClaims, userRoles, []);

        Assert.True(result.HasAccess);
        Assert.Empty(result.AllowedPermissions);
        Assert.Empty(result.AllowedRoles);
    }

    [Fact]
    public void FilterAndValidateAccess_UsuarioSemRoleESemClaimNoRecurso_DeveNegarAcesso()
    {
        var userClaims = new[] { new Claim("permission", "FIN:LER") };
        var userRoles = new[] { ("FIN", "FIN:USER") };

        var result = OidcClaimsHelper.FilterAndValidateAccess(userClaims, userRoles, ["GRAFANA"]);

        Assert.False(result.HasAccess);
        Assert.Empty(result.AllowedPermissions);
        Assert.Empty(result.AllowedRoles);
        Assert.Contains("GRAFANA", result.DeniedResources);
    }
}
