using Asp.Versioning.ApiExplorer;
using Auth.Api.Configuration;
using Auth.Infra.Data;
using Auth.Infra.Identity;
using Jovanne.Jwks;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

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

builder.Services.PostConfigureAll<JwtBearerOptions>(options =>
{
    options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
    options.TokenValidationParameters.ValidateIssuer = true;
    options.TokenValidationParameters.ValidIssuer = configuredIssuer;
    options.TokenValidationParameters.ValidateAudience = true;
    options.TokenValidationParameters.ValidAudience = "AUTH";
});

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

builder = await builder.AddMessageBus();

builder.Services.AddEndpointsApiExplorer();
builder.AddApiVersioningConfig();

var app = builder.Build();

app.UseForwardedHeaders();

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
                $"Auth Api {description.GroupName.ToUpperInvariant()}");
        }
    });
    app.UseCors("Total");
}
else
{
    app.UseHsts();
    app.UseHttpsRedirection();
    app.UseCors("Production");
}

app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.UseJwksDiscovery();

app.MapControllers();
app.MapRazorPages();

app.MapFallbackToFile("index.html");

app.Run();