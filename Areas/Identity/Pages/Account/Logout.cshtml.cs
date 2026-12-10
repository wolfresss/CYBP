
using CYBP.Models;
using CYBP.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace CYBP.Areas.Identity.Pages.Account;

public class LogoutModel : PageModel
{
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ILogger<LogoutModel> _logger;
    private readonly SecurityLogService _securityLog;

    public LogoutModel(
        SignInManager<ApplicationUser> signInManager,
        ILogger<LogoutModel> logger,
        SecurityLogService securityLog)
    {
        _signInManager = signInManager;
        _logger = logger;
        _securityLog = securityLog;
    }

    public async Task<IActionResult> OnPost(string? returnUrl = null)
    {
        // Pobranie loginu przed wylogowaniem.
        var userName = User.Identity?.Name ?? "Anonymous";

        // Zapis zdarzenia w dzienniku bezpieczeństwa.
        await _securityLog.AddAsync(new SecurityLogEntry
        {
            User = userName,
            TimestampUtc = DateTime.UtcNow,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            Action = "Logout",
            Description = "Użytkownik wylogował się z systemu.",
            Result = "Success"
        });

        await _signInManager.SignOutAsync();

        _logger.LogInformation("User logged out.");

        if (returnUrl != null)
        {
            return LocalRedirect(returnUrl);
        }

        return RedirectToPage();
    }
}
