using System.Collections.Concurrent;
using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Unicode;

namespace Identix.Application.Services.Email;

public sealed class EmbeddedEmailTemplateRenderer : IEmailTemplateRenderer
{
    private const string ResourcePrefix = "Identix.Application.Templates.Email";
    private static readonly HtmlEncoder SafeHtmlEncoder = HtmlEncoder.Create(
        UnicodeRanges.BasicLatin,
        UnicodeRanges.Latin1Supplement);
    private readonly Assembly _assembly = typeof(EmbeddedEmailTemplateRenderer).Assembly;
    private readonly ConcurrentDictionary<string, string> _templateCache = new(StringComparer.Ordinal);

    public RenderedEmailTemplate Render(string templateName, IReadOnlyDictionary<string, string> variables)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateName);
        ArgumentNullException.ThrowIfNull(variables);

        var htmlTemplate = LoadTemplate($"{ResourcePrefix}.{templateName}.template.html");
        var textTemplate = LoadTemplate($"{ResourcePrefix}.{templateName}.template.txt");

        var htmlBody = ApplyVariables(htmlTemplate, variables, htmlEncode: true);
        var textBody = ApplyVariables(textTemplate, variables, htmlEncode: false);

        return new RenderedEmailTemplate(htmlBody, textBody);
    }

    private string LoadTemplate(string resourceName)
    {
        return _templateCache.GetOrAdd(resourceName, name =>
        {
            using var stream = _assembly.GetManifestResourceStream(name)
                ?? throw new InvalidOperationException($"Template de e-mail embutido não encontrado: '{name}'.");

            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        });
    }

    private static string ApplyVariables(
        string template,
        IReadOnlyDictionary<string, string> variables,
        bool htmlEncode)
    {
        var result = template;
        foreach (var (key, rawValue) in variables)
        {
            var value = rawValue ?? string.Empty;
            var replacement = htmlEncode ? SafeHtmlEncoder.Encode(value) : value;
            result = result.Replace($"{{{{{key}}}}}", replacement, StringComparison.Ordinal);
        }

        return result;
    }
}
