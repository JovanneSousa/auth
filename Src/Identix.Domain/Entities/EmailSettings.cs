namespace Identix.Domain.Entities;

public class EmailSettings
{
    public const string SectionName = "EmailSettings";

    public string SchemaVersion { get; set; } = "1.0";
    public string SourceService { get; set; } = "identix-api";
    public string FromName { get; set; } = "Identix";
    public string? ReplyTo { get; set; }
    public string? ResetPasswordBaseUrl { get; set; }
}
