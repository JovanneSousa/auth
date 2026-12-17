using Identix.Application.Services;
using Identix.Domain.Ports.Logging;
using Identix.Infra.Data;
using Identix.Infra.Interfaces;
using Microsoft.EntityFrameworkCore;
using System.Data;

namespace Identix.Application.Queries
{
    public abstract class BaseQueryService : BaseService
    {
        private readonly ApplicationDbContext _context;
        public BaseQueryService(
            ApplicationDbContext context, 
            INotificador notificador,
            IAppLogger<BaseQueryService>? logger = null) : base(notificador, logger)
        {
            _context = context;
        }

        private async Task<IDbConnection> GetConnection()
        {
            var connection = _context.Database.GetDbConnection();

            if (connection.State != ConnectionState.Open)
                await connection.OpenAsync();

            return connection;
        }

        protected async Task<T?> ExecuteQueryAsync<T>(Func<IDbConnection, Task<T>> action)
            => await ExecuteAsync(async () =>
            {
                var connection = await GetConnection();
                return await action(connection);
            });
    }
}
