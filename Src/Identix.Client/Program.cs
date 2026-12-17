using Identix.Client;
using Identix.Client.Service;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Authentication;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using MudBlazor.Services;

var builder = WebAssemblyHostBuilder.CreateDefault(args);

builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");
builder.Services.AddMudServices();

var baseAddress = builder.HostEnvironment.IsDevelopment()
    ? new Uri("http://localhost:5071")
    : new Uri(builder.HostEnvironment.BaseAddress);

builder.Services.AddOidcAuthentication(options =>
{
    options.ProviderOptions.Authority = baseAddress.ToString().TrimEnd('/');
    options.ProviderOptions.ClientId = "auth-client";
    options.ProviderOptions.ResponseType = "code";
    options.ProviderOptions.DefaultScopes.Clear();
    options.ProviderOptions.DefaultScopes.Add("openid");
    options.ProviderOptions.DefaultScopes.Add("profile");
    options.ProviderOptions.DefaultScopes.Add("email");
    options.ProviderOptions.DefaultScopes.Add("offline_access");
    options.ProviderOptions.DefaultScopes.Add("auth.api");
    options.ProviderOptions.PostLogoutRedirectUri = builder.HostEnvironment.BaseAddress;
    options.UserOptions.NameClaim = "name";
});

builder.Services.AddHttpClient("AuthApi", client => client.BaseAddress = baseAddress)
    .AddHttpMessageHandler(sp =>
    {
        var handler = sp.GetRequiredService<AuthorizationMessageHandler>();
        handler.ConfigureHandler(authorizedUrls: [baseAddress.ToString()]);
        return handler;
    });

builder.Services.AddScoped(sp => sp.GetRequiredService<IHttpClientFactory>().CreateClient("AuthApi"));
builder.Services.AddScoped<IApiService, ApiService>();

await builder.Build().RunAsync();
