using Identix.Domain.Entities;
using Identix.Infra.Logging;
using Microsoft.Extensions.Logging;
using Moq;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Xunit;

namespace Identix.UnitTests;

public class LoggingAdapterTests
{
    private sealed class InMemoryLogSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];
        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }

    private sealed record SampleAuthPayload(string UserId, string Email, string Password, string AccessToken, string System);

    [Theory]
    [InlineData("Password")]
    [InlineData("userPassword")]
    [InlineData("Senha")]
    [InlineData("AccessToken")]
    [InlineData("refresh_token")]
    [InlineData("ClientSecret")]
    [InlineData("Authorization")]
    [InlineData("Cookie")]
    [InlineData("Email")]
    [InlineData("UserEmail")]
    [InlineData("SigningCertificateBase64")]
    public void SensitiveDataSanitizer_ShouldFlagSensitiveKeys(string key)
    {
        Assert.True(SensitiveDataSanitizer.IsSensitiveKey(key));
        Assert.Equal(SensitiveDataSanitizer.RedactedValue, SensitiveDataSanitizer.SanitizeValue(key, "valor-secreto"));
    }

    [Theory]
    [InlineData("UserId")]
    [InlineData("ClientId")]
    [InlineData("RemoteIp")]
    [InlineData("CorrelationId")]
    [InlineData("System")]
    [InlineData("GrantType")]
    public void SensitiveDataSanitizer_ShouldPreserveSafeKeys(string key)
    {
        Assert.False(SensitiveDataSanitizer.IsSensitiveKey(key));
        Assert.Equal("valor-seguro", SensitiveDataSanitizer.SanitizeValue(key, "valor-seguro"));
    }

    [Fact]
    public void SerilogPipeline_ShouldRedactScalarAndDestructuredSensitiveProperties()
    {
        var sink = new InMemoryLogSink();
        using var serilogLogger = new LoggerConfiguration()
            .MinimumLevel.Debug()
            .Enrich.With<SensitiveDataEnricher>()
            .Destructure.With<SensitiveDataDestructuringPolicy>()
            .WriteTo.Sink(sink)
            .CreateLogger();

        var payload = new SampleAuthPayload("usr-123", "alice@example.com", "S3nh@Forte!", "eyJhbGci...", "AUTH");
        serilogLogger.Information(
            "Evento de teste. UserId: {UserId}, Email: {Email}, Payload: {@Payload}",
            "usr-123",
            "alice@example.com",
            payload);

        var logEvent = Assert.Single(sink.Events);

        Assert.Equal("\"usr-123\"", logEvent.Properties["UserId"].ToString());
        Assert.Equal($"\"{SensitiveDataSanitizer.RedactedValue}\"", logEvent.Properties["Email"].ToString());

        var structure = Assert.IsType<StructureValue>(logEvent.Properties["Payload"]);
        var props = structure.Properties.ToDictionary(p => p.Name, p => p.Value.ToString());

        Assert.Equal("\"usr-123\"", props["UserId"]);
        Assert.Equal("\"AUTH\"", props["System"]);
        Assert.Equal($"\"{SensitiveDataSanitizer.RedactedValue}\"", props["Email"]);
        Assert.Equal($"\"{SensitiveDataSanitizer.RedactedValue}\"", props["Password"]);
        Assert.Equal($"\"{SensitiveDataSanitizer.RedactedValue}\"", props["AccessToken"]);
    }

    [Fact]
    public void StructuredAppLoggerAdapter_BeginScope_ShouldSanitizeSensitiveProperties()
    {
        IReadOnlyDictionary<string, object?>? capturedState = null;
        var mockLogger = new Mock<ILogger<LoggingAdapterTests>>();
        mockLogger
            .Setup(l => l.BeginScope(It.IsAny<Dictionary<string, object?>>()))
            .Callback<Dictionary<string, object?>>(state => capturedState = state)
            .Returns(Mock.Of<IDisposable>());

        var adapter = new StructuredAppLoggerAdapter<LoggingAdapterTests>(mockLogger.Object);

        using var scope = adapter.BeginScope(new Dictionary<string, object?>
        {
            ["CorrelationId"] = "corr-001",
            ["RemoteIp"] = "127.0.0.1",
            ["Email"] = "user@example.com",
            ["Authorization"] = "Bearer secret"
        });

        Assert.NotNull(capturedState);
        Assert.Equal("corr-001", capturedState!["CorrelationId"]);
        Assert.Equal("127.0.0.1", capturedState["RemoteIp"]);
        Assert.Equal(SensitiveDataSanitizer.RedactedValue, capturedState["Email"]);
        Assert.Equal(SensitiveDataSanitizer.RedactedValue, capturedState["Authorization"]);
    }

    [Fact]
    public void SerilogLokiConfigurator_WhenLokiEnabledWithoutValidUri_ShouldThrow()
    {
        var config = new LoggerConfiguration();
        var settings = new ObservabilitySettings
        {
            ServiceName = "identix-api",
            Loki = new LokiSettings
            {
                Enabled = true,
                Uri = ""
            }
        };

        Assert.Throws<InvalidOperationException>(() =>
            SerilogLokiConfigurator.Configure(config, settings, "Development", isDevelopment: true));
    }

    [Fact]
    public void SerilogLokiConfigurator_WhenLokiDisabled_ShouldConfigureWithoutError()
    {
        var config = new LoggerConfiguration();
        var settings = new ObservabilitySettings
        {
            ServiceName = "identix-api",
            Loki = new LokiSettings
            {
                Enabled = false,
                Uri = null
            }
        };

        SerilogLokiConfigurator.Configure(config, settings, "Production", isDevelopment: false);
        using var logger = config.CreateLogger();
        Assert.NotNull(logger);
    }

    [Theory]
    [InlineData("Production", "prd")]
    [InlineData("prod", "prd")]
    [InlineData("PRD", "prd")]
    [InlineData("Staging", "hml")]
    [InlineData("Homolog", "hml")]
    [InlineData("Homologation", "hml")]
    [InlineData("hml", "hml")]
    [InlineData("Preview", "hml")]
    [InlineData("Development", "dev")]
    [InlineData("dev", "dev")]
    [InlineData("  QA  ", "qa")]
    [InlineData("", "prd")]
    [InlineData(null, "prd")]
    public void SerilogLokiConfigurator_NormalizeEnvironment_ShouldMapToGrafanaStandard(string? input, string expected)
    {
        Assert.Equal(expected, SerilogLokiConfigurator.NormalizeEnvironment(input));
    }

    [Theory]
    [InlineData("hml", "Production", "hml")]
    [InlineData("staging", "Production", "hml")]
    [InlineData("", "Development", "dev")]
    [InlineData(null, "Preview", "hml")]
    public void SerilogLokiConfigurator_ResolveEnvironment_ShouldPreferConfiguredEnvOverride(
        string? configuredEnv,
        string? hostEnv,
        string expected)
    {
        Assert.Equal(expected, SerilogLokiConfigurator.ResolveEnvironment(configuredEnv, hostEnv));
    }
}
