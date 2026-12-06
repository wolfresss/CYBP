
namespace CYBP.Models;

public class LoginCaptchaChallenge
{
    public Guid Id { get; set; }

    // variant  np. "3, 6, 9, ?, 15"
    public string Question { get; set; } = "";


    public string ProtectedAnswer { get; set; } = "";

    public DateTime CreatedAtUtc { get; set; }

    public DateTime ExpiresAtUtc { get; set; }

    // Null oznacza: nie zostało jeszcze wykorzystane.
    public DateTime? UsedAtUtc { get; set; }
}
