using System.Linq;
using System;
using System.ComponentModel.DataAnnotations;
using System.Net.Http;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using CYBP.Models;
using CYBP.Services;

namespace CYBP.Areas.Identity.Pages.Account.Manage;

public class ChangePasswordModel : PageModel
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ILogger<ChangePasswordModel> _logger;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IConfiguration _configuration;
    private readonly SecurityLogService _securityLog;

    public ChangePasswordModel(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ILogger<ChangePasswordModel> logger,
        IHttpClientFactory httpClientFactory,
        IConfiguration configuration,
        SecurityLogService securityLog)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _logger = logger;
        _httpClientFactory = httpClientFactory;
        _configuration = configuration;
        _securityLog = securityLog;
    }

    [BindProperty]
    public InputModel Input { get; set; } = default!;

    [BindProperty]
    public string? TurnstileToken { get; set; }

    public string TurnstileSiteKey =>
        _configuration["Turnstile:SiteKey"] ?? "";

    [TempData]
    public string? StatusMessage { get; set; }

    public class InputModel
    {
        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "Current password")]
        public string OldPassword { get; set; } = default!;

        [Required]
        [StringLength(100,
            ErrorMessage = "The {0} must be at least {2} and at max {1} characters long.",
            MinimumLength = 6)]
        [DataType(DataType.Password)]
        [Display(Name = "New password")]
        public string NewPassword { get; set; } = default!;

        [DataType(DataType.Password)]
        [Display(Name = "Confirm new password")]
        [Compare("NewPassword",
            ErrorMessage = "The new password and confirmation password do not match.")]
        public string? ConfirmPassword { get; set; }
    }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);

        if (user == null)
            return NotFound();

        var hasPassword = await _userManager.HasPasswordAsync(user);

        if (!hasPassword)
            return RedirectToPage("./SetPassword");

        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
            return Page();

        var user = await _userManager.GetUserAsync(User);

        if (user == null)
            return NotFound();

        string userName = user.UserName ?? user.Email ?? "Unknown";
        string? ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Weryfikacja Cloudflare Turnstile
        bool captchaValid = await VerifyTurnstileAsync(TurnstileToken);

        if (!captchaValid)
        {
            await LogEventAsync(
                userName,
                ipAddress,
                "PasswordChangeCaptchaFailed",
                "Nieudana weryfikacja Cloudflare Turnstile podczas zmiany hasła.",
                "Failure");

            ModelState.AddModelError(
                string.Empty,
                "Potwierdzenie CAPTCHA jest nieprawidłowe lub wygasło. Spróbuj ponownie.");

            return Page();
        }

        var changePasswordResult = await _userManager.ChangePasswordAsync(
            user,
            Input.OldPassword,
            Input.NewPassword);

        if (!changePasswordResult.Succeeded)
        {
            foreach (var error in changePasswordResult.Errors)
            {
                ModelState.AddModelError(string.Empty, error.Description);
            }

            await LogEventAsync(
                userName,
                ipAddress,
                "PasswordChangeFailed",
                "Nieudana próba zmiany hasła. Przyczyna: " +
                string.Join("; ", changePasswordResult.Errors.Select(e => e.Code)),
                "Failure");

            return Page();
        }

        await _signInManager.RefreshSignInAsync(user);

        await LogEventAsync(
            userName,
            ipAddress,
            "PasswordChange",
            "Użytkownik pomyślnie zmienił hasło.",
            "Success");

        _logger.LogInformation("User changed their password successfully.");

        StatusMessage = "Hasło zostało zmienione.";

        return RedirectToPage();
    }

    private async Task LogEventAsync(
        string userName,
        string? ipAddress,
        string action,
        string description,
        string result)
    {
        await _securityLog.AddAsync(new SecurityLogEntry
        {
            User = userName,
            IpAddress = ipAddress,
            Action = action,
            Description = description,
            Result = result
        });
    }

    private async Task<bool> VerifyTurnstileAsync(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return false;

        string? secretKey = _configuration["Turnstile:SecretKey"];

        if (string.IsNullOrWhiteSpace(secretKey))
        {
            _logger.LogError("Brak konfiguracji Turnstile:SecretKey.");
            return false;
        }

        try
        {
            var client = _httpClientFactory.CreateClient();

            using var content = new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["secret"] = secretKey,
                    ["response"] = token
                });

            using var response = await client.PostAsync(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                content);

            if (!response.IsSuccessStatusCode)
                return false;

            string json = await response.Content.ReadAsStringAsync();

            using var document = JsonDocument.Parse(json);

            return document.RootElement.TryGetProperty(
                "success", out var success)
                && success.GetBoolean();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Błąd weryfikacji Cloudflare Turnstile.");
            return false;
        }
    }
}
