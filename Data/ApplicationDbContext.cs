
using CYBP.Models;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CYBP.Data;

public class ApplicationDbContext(
    DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<ApplicationUser>(options)
{
    public DbSet<LoginSecuritySettings> LoginSecuritySettings
        => Set<LoginSecuritySettings>();

    public DbSet<LoginCaptchaChallenge> LoginCaptchaChallenges
        => Set<LoginCaptchaChallenge>();
    public DbSet<CanaryEvent> CanaryEvents => Set<CanaryEvent>();
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<LoginSecuritySettings>()
            .HasData(new LoginSecuritySettings
            {
                Id = 1,
                MaxFailedLoginAttempts = 5,
                LockoutDurationMinutes = 15
            });
    }
}
