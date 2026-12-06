
using CYBP.Data;
using CYBP.Models;

namespace CYBP.Services;

public class CanaryService
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<CanaryService> _logger;

    public CanaryService(
        ApplicationDbContext context,
        ILogger<CanaryService> logger)
    {
        _context = context;
        _logger = logger;
    }

    public async Task TriggerAsync(
        string tokenType,
        string description)
    {
        var canaryEvent = new CanaryEvent
        {
            TokenType = tokenType,
            Description = description,
            TriggeredAtUtc = DateTime.UtcNow
        };

        _context.CanaryEvents.Add(canaryEvent);
        await _context.SaveChangesAsync();

        _logger.LogWarning(
            "CANARY ALERT! Type: {TokenType}, Description: {Description}",
            tokenType,
            description);
    }
}
