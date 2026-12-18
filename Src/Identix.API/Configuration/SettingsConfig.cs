using Identix.Domain.Entities;
using Identix.Domain.Extensions;

namespace Identix.API.Configuration
{
    public static class SettingsConfig
    {
        public static WebApplicationBuilder AddSettingsConfig(this WebApplicationBuilder builder)
        {
            builder.Services.Configure<AppTokenSettings>(
                builder.Configuration.GetSection("AppTokenSettings"));

            builder.Services.Configure<FrontEndSettings>(
                builder.Configuration.GetSection("FrontEndSettings"));

            builder.Services.Configure<OAuthSettings>(
                builder.Configuration.GetSection("OAuthSettings"));

            builder.Services.Configure<ObservabilitySettings>(
                builder.Configuration.GetSection(ObservabilitySettings.SectionName));

            builder.Services.Configure<EmailSettings>(
                builder.Configuration.GetSection(EmailSettings.SectionName));
            return builder;
        }
    }
}
