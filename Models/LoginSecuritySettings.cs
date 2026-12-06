
using System.ComponentModel.DataAnnotations;

namespace CYBP.Models;

public class LoginSecuritySettings
{
    public int Id { get; set; } = 1;

    [Range(1, 20)]
    public int MaxFailedLoginAttempts { get; set; } = 5;

    public int LockoutDurationMinutes { get; set; } = 15;
}
