
using CYBP.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using System.Security.Cryptography;
using System.Text;

namespace CYBP.Controllers;

[AllowAnonymous]
[Route("canary")]
public class CanaryController : Controller
{
    private readonly CanaryService _canaryService;
    private readonly IConfiguration _configuration;

    public CanaryController(
        CanaryService canaryService,
        IConfiguration configuration)
    {
        _canaryService = canaryService;
        _configuration = configuration;
    }

    [HttpGet("{token}")]
    public async Task<IActionResult> Trigger(string token)
    {
        var expectedToken = _configuration["Canary:UrlToken"];

        if (string.IsNullOrWhiteSpace(expectedToken))
            return NotFound();

        byte[] suppliedBytes = Encoding.UTF8.GetBytes(token);
        byte[] expectedBytes = Encoding.UTF8.GetBytes(expectedToken);

        bool valid = suppliedBytes.Length == expectedBytes.Length &&
            CryptographicOperations.FixedTimeEquals(
                suppliedBytes,
                expectedBytes);

        if (!valid)
            return NotFound();

        await _canaryService.TriggerAsync(
            "UrlToken",
            "Odwiedzono unikalny adres Canarytoken.");

        return Content(
            "Zarejestrowano zdarzenie Canarytoken.",
            "text/plain");
    }
}
