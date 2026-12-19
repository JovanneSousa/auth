using System.Collections.Immutable;
using Identix.API.Services;
using Identix.Infra.Data;
using Microsoft.EntityFrameworkCore;
using Moq;
using OpenIddict.Abstractions;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identix.UnitTests;

public class OidcReturnUrlContextResolverTests
{
    private readonly Mock<IOpenIddictScopeManager> _scopeManagerMock = new();
    private readonly Mock<IOpenIddictApplicationManager> _applicationManagerMock = new();
    private readonly ApplicationDbContext _dbContext;

    public OidcReturnUrlContextResolverTests()
    {
        var options = new DbContextOptionsBuilder<ApplicationDbContext>().Options;
        _dbContext = new ApplicationDbContext(options);
    }

    [Fact]
    public async Task ResolveAsync_ComReturnUrlAuthorizeEScopeFin_DeveResolverResourceFin()
    {
        _scopeManagerMock
            .Setup(x => x.ListResourcesAsync(It.IsAny<ImmutableArray<string>>(), It.IsAny<CancellationToken>()))
            .Returns(ToAsyncEnumerable("FIN"));

        var sut = CreateSut();
        var returnUrl = "/connect/authorize?client_id=fin-web&response_type=code&scope=openid%20profile%20email%20fin.api";

        var result = await sut.ResolveAsync(returnUrl);

        Assert.True(result.HasOidcContext);
        Assert.Equal("fin-web", result.ClientId);
        Assert.Single(result.Resources);
        Assert.Contains("FIN", result.Resources);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://evil.com/connect/authorize?client_id=fin-web&scope=fin.api")]
    [InlineData("//evil.com/connect/authorize?client_id=fin-web&scope=fin.api")]
    [InlineData("/\\evil.com/connect/authorize?client_id=fin-web&scope=fin.api")]
    [InlineData("/dashboard")]
    public async Task ResolveAsync_ComUrlInvalidaOuNaoAuthorize_DeveRetornarVazio(string? returnUrl)
    {
        var sut = CreateSut();

        var result = await sut.ResolveAsync(returnUrl);

        Assert.False(result.HasOidcContext);
        Assert.Null(result.ClientId);
        Assert.Empty(result.Resources);
    }

    [Fact]
    public async Task ResolveAsync_SemScopeNaQuery_DeveUsarPermissoesDoClientIdComoFallback()
    {
        var fakeApp = new object();
        _applicationManagerMock
            .Setup(x => x.FindByClientIdAsync("fin-web", It.IsAny<CancellationToken>()))
            .ReturnsAsync(fakeApp);
        _applicationManagerMock
            .Setup(x => x.GetPermissionsAsync(fakeApp, It.IsAny<CancellationToken>()))
            .ReturnsAsync(ImmutableArray.Create($"{Permissions.Prefixes.Scope}fin.api", Permissions.Endpoints.Authorization));
        _scopeManagerMock
            .Setup(x => x.ListResourcesAsync(
                It.Is<ImmutableArray<string>>(s => s.Contains("fin.api")),
                It.IsAny<CancellationToken>()))
            .Returns(ToAsyncEnumerable("FIN"));

        var sut = CreateSut();
        var result = await sut.ResolveAsync("/connect/authorize?client_id=fin-web&response_type=code");

        Assert.True(result.HasOidcContext);
        Assert.Equal("fin-web", result.ClientId);
        Assert.Contains("FIN", result.Resources);
    }

    private OidcReturnUrlContextResolver CreateSut() =>
        new(_scopeManagerMock.Object, _applicationManagerMock.Object, _dbContext);

    private static async IAsyncEnumerable<string> ToAsyncEnumerable(params string[] items)
    {
        foreach (var item in items)
        {
            yield return item;
            await Task.CompletedTask;
        }
    }
}
