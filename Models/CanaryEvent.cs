
namespace CYBP.Models;

public class CanaryEvent
{
    public int Id { get; set; }

    public string TokenType { get; set; } = "";

    public string Description { get; set; } = "";

    public DateTime TriggeredAtUtc { get; set; }

    public string? SourceIp { get; set; }
}
