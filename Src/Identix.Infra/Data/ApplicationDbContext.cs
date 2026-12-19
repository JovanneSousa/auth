using Identix.Infra.Identity;
using Identix.Domain.Entities;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using NetDevPack.Security.Jwt.Store.EntityFrameworkCore;
using NetDevPack.Security.Jwt.Core.Model;


namespace Identix.Infra.Data
{
    public class ApplicationDbContext 
        : IdentityDbContext<ApplicationUser, ApplicationRole, string>, ISecurityKeyContext, IDataProtectionKeyContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
        {
        }

        public DbSet<SystemEntity> SystemEntity { get; set; }
        public DbSet<KeyMaterial> SecurityKeys { get; set; }
        public DbSet<RefreshToken> RefreshTokens { get; set; }
        public DbSet<DataProtectionKey> DataProtectionKeys { get; set; } = null!;

        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.UseOpenIddict();
            builder.Entity<SystemEntity>(entity =>
            {
                entity.HasKey(s => s.Id);

                entity.Property(s => s.Name)
                    .IsRequired()
                    .HasMaxLength(100);

                entity.Property(s => s.Url)
                    .HasMaxLength(200);
            });

            builder.Entity<ApplicationRole>(entity =>
            {
                entity.HasIndex(r => new { r.SystemId, r.Name })
                    .IsUnique();

                entity.Property(r => r.SystemId)
                    .IsRequired();

                entity.Property(r => r.AllowSelfRegistration)
                    .HasDefaultValue(false);
            });
        }
    }
}
