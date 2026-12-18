namespace Identix.Application.Services.Email;

public interface IEmailTemplateRenderer
{
    RenderedEmailTemplate Render(string templateName, IReadOnlyDictionary<string, string> variables);
}
