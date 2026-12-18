using System.Text.Json;
using Identix.Application.Events;
using Identix.Application.Services.Email;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Identix.UnitTests;

public class EmailTemplateAndFactoryTests
{
    private readonly EmbeddedEmailTemplateRenderer _renderer = new();
    private readonly Mock<ICorrelationIdAccessor> _correlationIdAccessorMock = new();

    public EmailTemplateAndFactoryTests()
    {
        _correlationIdAccessorMock
            .Setup(x => x.GetCorrelationId())
            .Returns("corr-abc-987");
    }

    [Fact]
    public void Render_PasswordReset_DeveRenderizarHtmlETextoComVariaveis()
    {
        var resetLink = "https://identix.local/auth?email=jovane%40exemplo.com&token=abc%2B123";

        var rendered = _renderer.Render(
            EmailMessageFactory.PasswordResetTemplateName,
            new Dictionary<string, string>
            {
                ["UserName"] = "Jovane",
                ["ResetLink"] = resetLink,
                ["FromName"] = "Identix"
            });

        Assert.Contains("Olá, Jovane", rendered.HtmlBody);
        Assert.Contains("https://identix.local/auth?email=jovane%40exemplo.com&amp;token=abc%2B123", rendered.HtmlBody);
        Assert.Contains("Identix", rendered.HtmlBody);

        Assert.Contains("Olá, Jovane.", rendered.TextBody);
        Assert.Contains(resetLink, rendered.TextBody);
        Assert.DoesNotContain("&amp;", rendered.TextBody);
    }

    [Fact]
    public void Render_ComCaracteresHtmlNoNome_DeveFazerHtmlEncodeApenasNoHtml()
    {
        var maliciousName = "<script>alert('xss')</script>";

        var rendered = _renderer.Render(
            EmailMessageFactory.PasswordResetTemplateName,
            new Dictionary<string, string>
            {
                ["UserName"] = maliciousName,
                ["ResetLink"] = "https://identix.local/auth?token=1",
                ["FromName"] = "Identix"
            });

        Assert.DoesNotContain("<script>", rendered.HtmlBody);
        Assert.Contains("&lt;script&gt;", rendered.HtmlBody);
        Assert.Contains(maliciousName, rendered.TextBody);
    }

    [Fact]
    public void Render_TemplateInexistente_DeveLancarInvalidOperationException()
    {
        var ex = Assert.Throws<InvalidOperationException>(() =>
            _renderer.Render("TemplateQueNaoExiste", new Dictionary<string, string>()));

        Assert.Contains("Template de e-mail embutido não encontrado", ex.Message);
    }

    [Fact]
    public void CreatePasswordResetEvent_DeveMontarContratoCompletoESerializarEmCamelCase()
    {
        var settings = Options.Create(new EmailSettings
        {
            SchemaVersion = "1.0",
            SourceService = "identix-api",
            FromName = "Identix",
            ReplyTo = "suporte@exemplo.com"
        });

        var factory = new EmailMessageFactory(_renderer, settings, _correlationIdAccessorMock.Object);
        var resetLink = "http://localhost:5071/auth?email=usuario%40exemplo.com&token=tok123";

        var emailEvent = factory.CreatePasswordResetEvent(
            to: "usuario@exemplo.com",
            userName: "Jovane",
            resetLink: resetLink,
            userId: "123");

        Assert.True(Guid.TryParse(emailEvent.EventId, out _));
        Assert.Equal("1.0", emailEvent.SchemaVersion);
        Assert.Equal("identix-api", emailEvent.SourceService);
        Assert.Equal("usuario@exemplo.com", emailEvent.To);
        Assert.Equal("Redefinição de Senha", emailEvent.Subject);
        Assert.Contains("Olá, Jovane", emailEvent.HtmlBody);
        Assert.Contains("Olá, Jovane.", emailEvent.TextBody);
        Assert.Equal("Identix", emailEvent.FromName);
        Assert.Equal("suporte@exemplo.com", emailEvent.ReplyTo);
        Assert.True(emailEvent.Sensitive);
        Assert.Equal("123", emailEvent.Metadata["userId"]);
        Assert.Equal("corr-abc-987", emailEvent.Metadata["correlationId"]);
        Assert.Equal("EmailIntegrationEvent", emailEvent.GetType().Name);

        var json = JsonSerializer.Serialize(emailEvent, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal(emailEvent.EventId, root.GetProperty("eventId").GetString());
        Assert.Equal("1.0", root.GetProperty("schemaVersion").GetString());
        Assert.Equal("identix-api", root.GetProperty("sourceService").GetString());
        Assert.Equal("usuario@exemplo.com", root.GetProperty("to").GetString());
        Assert.Equal("Redefinição de Senha", root.GetProperty("subject").GetString());
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("htmlBody").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("textBody").GetString()));
        Assert.Equal("Identix", root.GetProperty("fromName").GetString());
        Assert.Equal("suporte@exemplo.com", root.GetProperty("replyTo").GetString());
        Assert.True(root.GetProperty("sensitive").GetBoolean());
        Assert.Equal("123", root.GetProperty("metadata").GetProperty("userId").GetString());
        Assert.Equal("corr-abc-987", root.GetProperty("metadata").GetProperty("correlationId").GetString());
    }

    [Fact]
    public void CreatePasswordResetEvent_NomeVazioEReplyToEmBranco_DeveUsarFallbackSeguro()
    {
        var settings = Options.Create(new EmailSettings
        {
            SchemaVersion = "1.0",
            SourceService = "identix-api",
            FromName = "Identix",
            ReplyTo = "   "
        });

        var factory = new EmailMessageFactory(_renderer, settings, _correlationIdAccessorMock.Object);

        var emailEvent = factory.CreatePasswordResetEvent(
            to: "usuario@exemplo.com",
            userName: " ",
            resetLink: "http://localhost:5071/auth?email=usuario%40exemplo.com&token=tok123",
            userId: "123");

        Assert.Contains("Olá, usuário", emailEvent.HtmlBody);
        Assert.Contains("Olá, usuário.", emailEvent.TextBody);
        Assert.Null(emailEvent.ReplyTo);
    }
}
