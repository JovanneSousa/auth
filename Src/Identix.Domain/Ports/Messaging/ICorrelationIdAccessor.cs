namespace Identix.Domain.Ports.Messaging;

public interface ICorrelationIdAccessor
{
    string GetCorrelationId();
}
