using System.Collections.Immutable;
using System.Security.Claims;
using Identix.API.Services;
using Identix.Application.Queries.Interfaces;
using Identix.Application.Services;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Logging;
using Identix.Domain.ViewModel;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Identix.Infra.Notifications;
using Microsoft.AspNetCore.Identity;
using Moq;
using OpenIddict.Abstractions;
using Xunit;

namespace Identix.UnitTests;

public class AdminPanelManagementTests
{
    [Fact]
    public async Task AtualizaSistemaAsync_AoRenomear_DeveSincronizarScopeEMigrarPrefixoDasClaims()
    {
        var notificador = new Notificador();
        var sysRepo = new Mock<ISystemRepository>();
        var authRepo = new Mock<IAuthRepository>();
        var scopeSync = new Mock<IOAuthScopeSyncService>();

        var existing = new SystemEntity { Id = "sys-fin", Name = "FINANCEIRO", Url = "https://fin.local" };
        sysRepo.Setup(r => r.ObterSistemaPorId("sys-fin")).ReturnsAsync(existing);
        sysRepo.Setup(r => r.AtualizarAsync(existing)).ReturnsAsync(true);
        authRepo.Setup(r => r.RenomearPrefixoClaimsPorSistemaAsync("sys-fin", "FINANCEIRO", "FIN")).ReturnsAsync(4);

        var sut = new SystemService(notificador, sysRepo.Object, authRepo.Object, Mock.Of<ISystemQueryService>(), scopeSync.Object);

        var ok = await sut.AtualizaSistemaAsync(new SystemViewModel
        {
            Id = "sys-fin",
            Name = "FIN",
            Url = "https://fin.local",
            Permissoes = []
        });

        Assert.True(ok);
        scopeSync.Verify(s => s.RenameSystemScopeAsync("FINANCEIRO", "FIN", It.IsAny<CancellationToken>()), Times.Once);
        authRepo.Verify(r => r.RenomearPrefixoClaimsPorSistemaAsync("sys-fin", "FINANCEIRO", "FIN"), Times.Once);
    }

    [Fact]
    public async Task AtualizaSistemaAsync_SistemaAuthReservado_DeveBloquearRenomeacao()
    {
        var notificador = new Notificador();
        var sysRepo = new Mock<ISystemRepository>();
        var existing = new SystemEntity { Id = "sys-auth", Name = "AUTH", Url = "https://auth.local" };
        sysRepo.Setup(r => r.ObterSistemaPorId("sys-auth")).ReturnsAsync(existing);

        var sut = new SystemService(notificador, sysRepo.Object, Mock.Of<IAuthRepository>(), Mock.Of<ISystemQueryService>());

        var ok = await sut.AtualizaSistemaAsync(new SystemViewModel
        {
            Id = "sys-auth",
            Name = "IDENTIX",
            Url = "https://auth.local",
            Permissoes = []
        });

        Assert.False(ok);
        Assert.Contains(notificador.ObterNotificacoes(), n => n.Mensagem.Contains("AUTH"));
        sysRepo.Verify(r => r.AtualizarAsync(It.IsAny<SystemEntity>()), Times.Never);
    }

    [Fact]
    public async Task RemoveSistemaAsync_SistemaAuthReservado_DeveBloquearExclusao()
    {
        var notificador = new Notificador();
        var sysRepo = new Mock<ISystemRepository>();
        sysRepo.Setup(r => r.ObterSistemaPorId("sys-auth"))
            .ReturnsAsync(new SystemEntity { Id = "sys-auth", Name = "AUTH", Url = "https://auth.local" });

        var sut = new SystemService(notificador, sysRepo.Object, Mock.Of<IAuthRepository>(), Mock.Of<ISystemQueryService>());

        var ok = await sut.RemoveSistemaAsync("sys-auth");

        Assert.False(ok);
        Assert.Contains(notificador.ObterNotificacoes(), n => n.Mensagem.Contains("AUTH"));
    }

    [Fact]
    public async Task AtualizarRoleAsync_NoSistemaAuthComAutoRegistro_DeveBloquear()
    {
        var notificador = new Notificador();
        var sysRepo = new Mock<ISystemRepository>();
        var authRepo = new Mock<IAuthRepository>();

        authRepo.Setup(r => r.ObterRolePorId("role-1"))
            .ReturnsAsync(new ApplicationRole { Id = "role-1", Name = "Admin", SystemId = "sys-auth" });
        sysRepo.Setup(r => r.ObterSistemaPorId("sys-auth"))
            .ReturnsAsync(new SystemEntity { Id = "sys-auth", Name = "AUTH", Url = "https://auth.local" });

        var sut = new SystemService(notificador, sysRepo.Object, authRepo.Object, Mock.Of<ISystemQueryService>());

        var ok = await sut.AtualizarRoleAsync("role-1", new ApplicationRoleViewModel
        {
            Id = "role-1",
            Name = "Admin",
            SystemId = "sys-auth",
            AllowSelfRegistration = true,
            Claims = []
        });

        Assert.False(ok);
        Assert.Contains(notificador.ObterNotificacoes(), n => n.Mensagem.Contains("auto-registro"));
    }

    [Fact]
    public async Task DesvincularUsuarioRoleAsync_QuandoVinculoExiste_DeveRemoverERetornarTrue()
    {
        var notificador = new Notificador();
        var authRepo = new Mock<IAuthRepository>();
        authRepo.Setup(r => r.ObterRolePorId("role-fin"))
            .ReturnsAsync(new ApplicationRole { Id = "role-fin", Name = "Usuario", SystemId = "sys-fin" });
        authRepo.Setup(r => r.UsuarioPossuiRolePorIdAsync("user-1", "role-fin")).ReturnsAsync(true);
        authRepo.Setup(r => r.RemoverUserRolePorIdAsync("user-1", "role-fin")).ReturnsAsync(true);

        var sut = new SystemService(notificador, Mock.Of<ISystemRepository>(), authRepo.Object, Mock.Of<ISystemQueryService>());

        var ok = await sut.DesvincularUsuarioRoleAsync("sys-fin", "user-1", "role-fin");

        Assert.True(ok);
        authRepo.Verify(r => r.RemoverUserRolePorIdAsync("user-1", "role-fin"), Times.Once);
    }

    [Fact]
    public async Task AdicionaClaim_SemPrefixoDoSistema_DeveRejeitar()
    {
        var notificador = new Notificador();
        var sysRepo = new Mock<ISystemRepository>();
        var authRepo = new Mock<IAuthRepository>();

        authRepo.Setup(r => r.ObterRolePorId("role-fin"))
            .ReturnsAsync(new ApplicationRole { Id = "role-fin", Name = "Usuario", SystemId = "sys-fin" });
        sysRepo.Setup(r => r.ObterSistemaPorId("sys-fin"))
            .ReturnsAsync(new SystemEntity { Id = "sys-fin", Name = "FIN", Url = "https://fin.local" });

        var sut = new SystemService(notificador, sysRepo.Object, authRepo.Object, Mock.Of<ISystemQueryService>());

        var ok = await sut.AdicionaClaim(new ApplicationClaimViewModel("role-fin", "TRN_LER"));

        Assert.False(ok);
        Assert.Contains(notificador.ObterNotificacoes(), n => n.Mensagem.Contains("FIN:"));
        authRepo.Verify(r => r.SalvaRoleClaim(It.IsAny<ApplicationRole>(), It.IsAny<Claim>()), Times.Never);
    }

    [Fact]
    public async Task OAuthManagementService_CriarClienteComScopeInexistente_DeveRejeitarAntesDeSalvar()
    {
        var notificador = new Notificador();
        var appManager = new Mock<IOpenIddictApplicationManager>();
        var scopeManager = new Mock<IOpenIddictScopeManager>();

        appManager.Setup(m => m.FindByClientIdAsync("fin-web", It.IsAny<CancellationToken>()))
            .ReturnsAsync((object?)null);
        scopeManager.Setup(m => m.FindByNameAsync("scope.inexistente", It.IsAny<CancellationToken>()))
            .ReturnsAsync((object?)null);

        var sut = new OAuthManagementService(
            appManager.Object,
            scopeManager.Object,
            notificador,
            Mock.Of<IAppLogger<OAuthManagementService>>());

        var result = await sut.CriarClienteAsync(new SaveOAuthClientViewModel
        {
            ClientId = "fin-web",
            DisplayName = "Fin Web",
            ClientType = "public",
            GrantTypes = ["authorization_code"],
            RedirectUris = ["https://fin.example.com/auth/callback"],
            Scopes = ["openid", "profile", "scope.inexistente"]
        });

        Assert.Null(result);
        Assert.Contains(notificador.ObterNotificacoes(), n => n.Mensagem.Contains("scope.inexistente"));
        appManager.Verify(m => m.CreateAsync(It.IsAny<OpenIddictApplicationDescriptor>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task OAuthManagementService_RenameSystemScope_DeveCriarNovoMigrarClientsERemoverAntigo()
    {
        var notificador = new Notificador();
        var appManager = new Mock<IOpenIddictApplicationManager>();
        var scopeManager = new Mock<IOpenIddictScopeManager>();

        var fakeApp = new object();
        var fakeOldScope = new object();

        scopeManager.Setup(m => m.FindByNameAsync("fin.api", It.IsAny<CancellationToken>()))
            .ReturnsAsync((object?)null);
        scopeManager.Setup(m => m.FindByNameAsync("financeiro.api", It.IsAny<CancellationToken>()))
            .ReturnsAsync(fakeOldScope);

        appManager.Setup(m => m.ListAsync(null, null, It.IsAny<CancellationToken>()))
            .Returns(ToAsyncEnumerable(fakeApp));
        appManager.Setup(m => m.GetPermissionsAsync(fakeApp, It.IsAny<CancellationToken>()))
            .ReturnsAsync(ImmutableArray.Create("scp:openid", "scp:financeiro.api"));
        appManager.Setup(m => m.PopulateAsync(It.IsAny<OpenIddictApplicationDescriptor>(), fakeApp, It.IsAny<CancellationToken>()))
            .Callback<OpenIddictApplicationDescriptor, object, CancellationToken>((desc, _, _) =>
            {
                desc.Permissions.Add("scp:openid");
                desc.Permissions.Add("scp:financeiro.api");
            })
            .Returns(ValueTask.CompletedTask);

        OpenIddictApplicationDescriptor? capturedUpdatedDescriptor = null;
        appManager.Setup(m => m.UpdateAsync(fakeApp, It.IsAny<OpenIddictApplicationDescriptor>(), It.IsAny<CancellationToken>()))
            .Callback<object, OpenIddictApplicationDescriptor, CancellationToken>((_, desc, _) => capturedUpdatedDescriptor = desc)
            .Returns(ValueTask.CompletedTask);

        var sut = new OAuthManagementService(
            appManager.Object,
            scopeManager.Object,
            notificador,
            Mock.Of<IAppLogger<OAuthManagementService>>());

        await sut.RenameSystemScopeAsync("FINANCEIRO", "FIN");

        scopeManager.Verify(
            m => m.CreateAsync(
                It.Is<OpenIddictScopeDescriptor>(d => d.Name == "fin.api" && d.Resources.Contains("FIN")),
                It.IsAny<CancellationToken>()),
            Times.Once);
        Assert.NotNull(capturedUpdatedDescriptor);
        Assert.Contains("scp:fin.api", capturedUpdatedDescriptor!.Permissions);
        Assert.DoesNotContain("scp:financeiro.api", capturedUpdatedDescriptor.Permissions);
        scopeManager.Verify(m => m.DeleteAsync(fakeOldScope, It.IsAny<CancellationToken>()), Times.Once);
    }

    private static async IAsyncEnumerable<object> ToAsyncEnumerable(params object[] items)
    {
        foreach (var item in items)
        {
            yield return item;
            await Task.CompletedTask;
        }
    }
}
