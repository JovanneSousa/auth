using Identix.Application.Events;

namespace Identix.Application.Services.Email;

public interface IEmailMessageFactory
{
    EmailIntegrationEvent CreatePasswordResetEvent(
        string to,
        string? userName,
        string resetLink,
        string userId);
}
