
namespace CYBP.Models;

public class SecurityLogEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string User { get; set; } = "Anonymous";

    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;

    public string? IpAddress { get; set; }

    public string Action { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    public string Result { get; set; } = string.Empty;

    // Skrót poprzedniego wpisu w dzienniku
    public string? PreviousHash { get; set; }

    // Skrót SHA3-256 bieżącego wpisu
    public string Hash { get; set; } = string.Empty;
}
