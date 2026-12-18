using Identix.Domain.Entities;
using Identix.Domain.Exceptions;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Interfaces;
using Identix.Infra.Logging;

namespace Identix.Application.Services
{
    public abstract class BaseService
    {
        protected readonly INotificador _notificador;
        protected readonly IAppLogger<BaseService> _baseLogger;

        protected BaseService(INotificador notificador, IAppLogger<BaseService>? logger = null)
        {
            _notificador = notificador;
            _baseLogger = logger ?? NullAppLogger<BaseService>.Instance;
        }

        protected async Task<T?> ExecuteAsync<T>(Func<Task<T>> action)
        {
            try
            {
                return await action();
            }
            catch (DatabaseException ex)
            {
                _baseLogger.LogError(ex, "Erro de banco de dados capturado em {ServiceType}", GetType().Name);
                return RetornaErroProcessamento<T>($"Erro no banco: {ex.Message}");
            }
        }

        protected async Task ExecuteAsync(Func<Task> action)
        {
            await ExecuteAsync(async () =>
            {
                await action();
                return true;
            });
        }

        protected T? RetornaSerieErrosProcessamento<T>(IEnumerable<string> erros)
        {
            foreach (var erro in erros)
                _notificador.Handle(erro);
            return default(T?);
        }

        protected T? RetornaErroProcessamento<T>(string erro)
            => _notificador.Handle<T>(erro);
    }
}
