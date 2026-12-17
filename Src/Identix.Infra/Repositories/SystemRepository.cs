using Identix.Application.Repositories;
using Identix.Domain.Entities;
using Identix.Infra.Data;
using Identix.Infra.Identity;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using System.Reflection.Metadata.Ecma335;

namespace Identix.Infra.Repositories
{
    public class SystemRepository : BaseRepository, ISystemRepository
    {
        private readonly ApplicationDbContext _context;

        public SystemRepository(ApplicationDbContext context)
        {
            _context = context;
        }

        public async Task<bool> AdicionarAsync(SystemEntity system)
            => await ExecuteAsync(async () =>
                {
                    await _context.SystemEntity.AddAsync(system);
                    await _context.SaveChangesAsync();
                    return true;
                });

        public async Task<bool> AtualizarAsync(SystemEntity system)
            => await ExecuteAsync(async () =>
                {
                    if (_context.Entry(system).State == EntityState.Detached)
                        _context.Update(system);

                    await _context.SaveChangesAsync();
                    return true;
                });

        public async Task<bool> RemoverAsync(SystemEntity system)
            => await ExecuteAsync(async () =>
                {
                    _context.SystemEntity.Remove(system);
                    await _context.SaveChangesAsync();
                    return true;
                });

        public async Task<IEnumerable<SystemEntity>> ObterTodosSistemasAsync()
            => await ExecuteAsync(async () => await _context.SystemEntity.AsNoTracking().ToListAsync());

        public async Task<IEnumerable<SystemEntity>> ObterSistemasPorRolesAsync(IEnumerable<string> systemIds)
        {
            return await ExecuteAsync(async () => 
                    await _context.SystemEntity
                        .AsNoTracking()
                        .Where(s => systemIds.Contains(s.Id))
                        .ToListAsync());
        }

        public async Task<SystemEntity?> ObterSistemaPorId(string id)
            => await ExecuteAsync(async () => await _context.SystemEntity.FirstOrDefaultAsync(s => s.Id == id));

        public async Task<SystemEntity?> ObterSistemaPorNome(string nome)
        {
            return await ExecuteAsync(
                async () => await _context.SystemEntity.AsNoTracking().FirstOrDefaultAsync(s => s.Name == nome)
                );
        }

        public async Task<bool> AdicionaRole(ApplicationRole role)
        {
            return await ExecuteAsync(
                async () =>
                {
                    await _context.AddAsync(role);
                    await _context.SaveChangesAsync();
                    return true;
                });
        }
    }
}
