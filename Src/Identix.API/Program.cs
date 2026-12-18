using Asp.Versioning.ApiExplorer;
using Identix.API.Configuration;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Data;
using Identix.Infra.Identity;
using Identix.Infra.Logging;
using Jovanne.Jwks;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

builder.AddLoggingConfig();

// Add services to the container.

builder.Services.AddControllers();
await builder
    .AddDbContextConfig()
    .AddCorsConfig()
    .AddSettingsConfig()
    .AddDiConfig();

builder.Services
    .AddRazorPages();

var configuredIssuer = builder.Configuration["JwtSettings:Issuer"];
if (string.IsNullOrWhiteSpace(configuredIssuer))
    throw new InvalidOperationException("Configuração obrigatória 'JwtSettings:Issuer' não encontrada.");

var allowHttpJwks = builder.Environment.IsDevelopment();

builder.Services
    .AddJovanneJwksFull<
        ApplicationUser, 
        ApplicationRole, 
        ApplicationDbContext>
        (builder.Configuration, allowHttpJwks);

builder.AddOpenIddictConfig(configuredIssuer);
builder.AddSecurityConfig();

builder.AddMessageBus();

builder.Services.AddEndpointsApiExplorer();
builder.AddApiVersioningConfig();

var app = builder.Build();

app.UseForwardedHeaders();
app.UseSecurityHeaders();
app.UseObservabilityPipeline();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    var apiVersionProvider = app.Services.GetRequiredService<IApiVersionDescriptionProvider>();
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        foreach (var description in apiVersionProvider.ApiVersionDescriptions)
        {
            options.SwaggerEndpoint(
                $"/swagger/{description.GroupName}/swagger.json",
                $"Identix API {description.GroupName.ToUpperInvariant()}");
        }
    });
}
else
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

app.UseWhen(
    ctx => CorsConfig.IsOidcDiscoveryPath(ctx.Request.Path),
    branch => branch.UseCors(CorsConfig.OidcDiscoveryPolicy));

app.UseWhen(
    ctx => !CorsConfig.IsOidcDiscoveryPath(ctx.Request.Path),
    branch => branch.UseCors(app.Environment.IsDevelopment() ? "Total" : "Production"));

app.UseStaticFiles();

app.UseRouting();
app.UseRateLimiter();

app.UseAuthentication();
app.UseMiddleware<Identix.API.Middlewares.ActorLoggingMiddleware>();
app.UseAuthorization();

app.UseJwksDiscovery();

app.MapControllers();
app.MapRazorPages();

app.MapFallbackToFile("index.html");

var startupLogger = app.Services.GetRequiredService<IAppLogger<Program>>();
try
{
    startupLogger.LogInformation(
        "Iniciando Identix API no ambiente {Environment}",
        SerilogLokiConfigurator.NormalizeEnvironment(app.Environment.EnvironmentName));
    app.Run();
}
catch (Exception ex)
{
    startupLogger.LogCritical(ex, "Identix API encerrada inesperadamente durante a inicialização/execução");
    throw;
}
finally
{
    SerilogLokiConfigurator.FlushAndClose();
}

public partial class Program;