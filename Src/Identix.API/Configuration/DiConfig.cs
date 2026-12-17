using Identix.API.Services;
using Identix.Application.Queries;
using Identix.Application.Queries.Interfaces;
using Identix.Application.Services;
using Identix.Infra.Interfaces;
using Identix.Infra.Notifications;
using Identix.Infra.Repositories;

namespace Identix.API.Configuration;

public static class DiConfig
{
    public static async Task<WebApplicationBuilder> AddDiConfig(this WebApplicationBuilder builder)
    {
        // Infra
        builder.Services.AddScoped<INotificador, Notificador>();

        // Repositories
        builder.Services.AddScoped<IAuthRepository, AuthRepository>();
        builder.Services.AddScoped<ISystemRepository, SystemRepository>();

        // Services
        builder.Services.AddScoped<IAuthService, AuthService>();
        builder.Services.AddScoped<ISystemService, SystemService>();
        builder.Services.AddScoped<OAuthManagementService>();
        builder.Services.AddScoped<IOAuthScopeSyncService>(sp => sp.GetRequiredService<OAuthManagementService>());

        // Querys
        builder.Services.AddScoped<ISystemQueryService, SystemQueryService>();
        builder.Services.AddScoped<IAuthQueryService, AuthQueryService>();

        return builder;
    }
}
