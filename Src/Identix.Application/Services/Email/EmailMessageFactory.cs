using Identix.Application.Events;
using Identix.Domain.Entities;
using Identix.Domain.Ports.Messaging;
using Microsoft.Extensions.Options;

namespace Identix.Application.Services.Email;

public sealed class EmailMessageFactory(
    IEmailTemplateRenderer templateRenderer,
    IOptions<EmailSettings> emailSettings,
    ICorrelationIdAccessor correlationIdAccessor) : IEmailMessageFactory
{
    public const string PasswordResetTemplateName = "PasswordReset";
    private const string PasswordResetSubject = "Redefinição de Senha";
    private const string DefaultUserDisplayName = "usuário";

    private readonly EmailSettings _settings = emailSettings.Value;

    public EmailIntegrationEvent CreatePasswordResetEvent(
        string to,
        string? userName,
        string resetLink,
        string userId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(to);
        ArgumentException.ThrowIfNullOrWhiteSpace(resetLink);
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);

        var displayName = string.IsNullOrWhiteSpace(userName)
            ? DefaultUserDisplayName
            : userName.Trim();

        var fromName = string.IsNullOrWhiteSpace(_settings.FromName)
            ? "Identix"
            : _settings.FromName.Trim();

        var rendered = templateRenderer.Render(
            PasswordResetTemplateName,
            new Dictionary<string, string>
            {
                ["UserName"] = displayName,
                ["ResetLink"] = resetLink,
                ["FromName"] = fromName
            });

        var correlationId = correlationIdAccessor.GetCorrelationId();

        return new EmailIntegrationEvent
        {
            EventId = Guid.NewGuid().ToString(),
            SchemaVersion = string.IsNullOrWhiteSpace(_settings.SchemaVersion) ? "1.0" : _settings.SchemaVersion.Trim(),
            SourceService = string.IsNullOrWhiteSpace(_settings.SourceService) ? "identix-api" : _settings.SourceService.Trim(),
            To = to.Trim(),
            Subject = PasswordResetSubject,
            HtmlBody = rendered.HtmlBody,
            TextBody = rendered.TextBody,
            FromName = fromName,
            ReplyTo = string.IsNullOrWhiteSpace(_settings.ReplyTo) ? null : _settings.ReplyTo.Trim(),
            Sensitive = true,
            Metadata = new Dictionary<string, string>
            {
                ["userId"] = userId,
                ["correlationId"] = correlationId
            }
        };
    }
}
