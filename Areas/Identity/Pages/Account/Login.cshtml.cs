
using Microsoft.Extensions.Configuration;
using CYBP.Data;
using CYBP.Models;
using CYBP.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

namespace CYBP.Areas.Identity.Pages.Account;

public class LoginModel : PageModel
{
    private readonly CanaryService _canaryService;
    private readonly SecurityLogService _securityLog;
    private readonly EmailAlertService _emailAlertService;
    private readonly IConfiguration _configuration;
    private readonly LoginCaptchaService _captchaService;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ApplicationDbContext _context;
    private readonly ILogger<LoginModel> _logger;

    public LoginModel(
        CanaryService canaryService,
        SecurityLogService securityLog,
        EmailAlertService emailAlertService,
        IConfiguration configuration,
        LoginCaptchaService captchaService,
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        ApplicationDbContext context,
        ILogger<LoginModel> logger)
    {
        _canaryService = canaryService;
        _securityLog = securityLog;
        _emailAlertService = emailAlertService;
        _configuration = configuration;
        _captchaService = captchaService;
        _signInManager = signInManager;
        _userManager = userManager;
        _context = context;
        _logger = logger;
    }

    [BindProperty]
    public string? Website { get; set; }

    [BindProperty]
    public string CaptchaAnswer { get; set; } = "";

    [BindProperty]
    public Guid CaptchaId { get; set; }

    public string CaptchaQuestion { get; set; } = "";

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public IList<AuthenticationScheme>? ExternalLogins { get; set; }

    public string? ReturnUrl { get; set; }

    [TempData]
    public string? ErrorMessage { get; set; }

    public class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = "";

        [Required]
        [DataType(DataType.Password)]
        public string Password { get; set; } = "";

        [Display(Name = "Remember me?")]
        public bool RememberMe { get; set; }
    }

    private async Task LogEventAsync(
        string action,
        string description,
        string result,
        string? user = null)
    {
        await _securityLog.AddAsync(new SecurityLogEntry
        {
            User = user ?? Input.Email ?? "Anonymous",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            Action = action,
            Description = description,
            Result = result
        });
    }

    // Logowanie nieudanej próby i sprawdzanie progu alertu.
    private async Task LogFailedLoginAndCheckAlertAsync(
        string description,
        string? user = null)
    {
        string login = user ?? Input.Email ?? "Anonymous";

        await LogEventAsync(
            "Login",
            description,
            "Failure",
            login);

        var now = DateTime.UtcNow;
        var cutoff = now.AddMinutes(-5);

        var logs = await _securityLog.GetAllAsync();

        int failedAttempts = logs.Count(entry =>
            entry.Action == "Login" &&
            entry.Result == "Failure" &&
            string.Equals(
                entry.User,
                login,
                StringComparison.OrdinalIgnoreCase) &&
            entry.TimestampUtc >= cutoff &&
            entry.TimestampUtc <= now);

        // Alert wysyłany przy osiągnięciu dokładnie 5 prób.
        if (failedAttempts == 5)
        {
            string ip = HttpContext.Connection.RemoteIpAddress?.ToString()
                        ?? "Nieznany";

            await _emailAlertService.SendAlertAsync(
                "CYBP - ALERT: 5 nieudanych prób logowania",
                $"Wykryto 5 nieudanych prób logowania na jedno konto " +
                $"w ciągu ostatnich 5 minut.\n\n" +
                $"Konto: {login}\n" +
                $"Liczba prób: {failedAttempts}\n" +
                $"Adres IP ostatniej próby: {ip}\n" +
                $"Czas UTC: {now:yyyy-MM-dd HH:mm:ss}\n\n" +
                "Zalecana jest weryfikacja aktywności w dzienniku bezpieczeństwa.");
        }
    }

    private async Task GenerateCaptchaAsync()
    {
        var generated = _captchaService.Generate();

        var challenge = new LoginCaptchaChallenge
        {
            Id = Guid.NewGuid(),
            Question = generated.Question,
            ProtectedAnswer = generated.ProtectedAnswer,
            CreatedAtUtc = DateTime.UtcNow,
            ExpiresAtUtc = DateTime.UtcNow.AddMinutes(2)
        };

        _context.LoginCaptchaChallenges.Add(challenge);
        await _context.SaveChangesAsync();

        CaptchaId = challenge.Id;
        CaptchaQuestion = challenge.Question;
    }

    private async Task<bool> ValidateAndConsumeCaptchaAsync()
    {
        var now = DateTime.UtcNow;

        var challenge = await _context.LoginCaptchaChallenges
            .AsNoTracking()
            .FirstOrDefaultAsync(c =>
                c.Id == CaptchaId &&
                c.UsedAtUtc == null &&
                c.ExpiresAtUtc > now);

        if (challenge == null)
            return false;

        bool answerCorrect = _captchaService.Validate(
            challenge.ProtectedAnswer,
            CaptchaAnswer);

        int updated = await _context.LoginCaptchaChallenges
            .Where(c =>
                c.Id == CaptchaId &&
                c.UsedAtUtc == null &&
                c.ExpiresAtUtc > now)
            .ExecuteUpdateAsync(setters =>
                setters.SetProperty(c => c.UsedAtUtc, now));

        return updated == 1 && answerCorrect;
    }

    private async Task PreparePageAsync()
    {
        ExternalLogins = (
            await _signInManager.GetExternalAuthenticationSchemesAsync()
        ).ToList();

        await GenerateCaptchaAsync();
    }

    public async Task OnGetAsync(string? returnUrl = null)
    {
        if (!string.IsNullOrEmpty(ErrorMessage))
        {
            ModelState.AddModelError(
                string.Empty,
                ErrorMessage);
        }

        ReturnUrl = returnUrl ?? Url.Content("~/");

        await HttpContext.SignOutAsync(
            IdentityConstants.ExternalScheme);

        await PreparePageAsync();
    }

    public async Task<IActionResult> OnPostAsync(
        string? returnUrl = null)
    {
        returnUrl ??= Url.Content("~/");
        ReturnUrl = returnUrl;

        // HONEYPOT
        if (!string.IsNullOrWhiteSpace(Website))
        {
            _logger.LogWarning(
                "Honeypot triggered during login attempt.");

            await LogEventAsync(
                "Honeypot",
                "Wykryto wypełnienie ukrytego pola formularza logowania.",
                "Failure");

            ModelState.AddModelError(
                string.Empty,
                "Nie udało się zalogować. Sprawdź dane i spróbuj ponownie.");

            await PreparePageAsync();
            return Page();
        }

        if (!ModelState.IsValid)
        {
            await PreparePageAsync();
            return Page();
        }

        // KONTO-PUŁAPKA
        var canaryEmail = _configuration["Canary:AccountEmail"];

        if (!string.IsNullOrWhiteSpace(canaryEmail) &&
            string.Equals(
                Input.Email.Trim(),
                canaryEmail,
                StringComparison.OrdinalIgnoreCase))
        {
            await _canaryService.TriggerAsync(
                "DecoyAccount",
                "Wykryto próbę logowania na konto-pułapkę.");

            await LogEventAsync(
                "CanaryAccountLoginAttempt",
                "Wykryto próbę logowania na konto-pułapkę.",
                "Failure");

            // Natychmiastowy alert e-mail.
            var ip = HttpContext.Connection.RemoteIpAddress?.ToString()
                     ?? "Nieznany";

            await _emailAlertService.SendAlertAsync(
                "CYBP - ALERT: Próba logowania na konto-pułapkę",
                $"Wykryto próbę logowania na konto-pułapkę.\n\n" +
                $"Konto-pułapka: {canaryEmail}\n" +
                $"Adres IP: {ip}\n" +
                $"Czas UTC: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}\n\n" +
                "Sprawdź dziennik bezpieczeństwa aplikacji CYBP.");

            ModelState.AddModelError(
                string.Empty,
                "Nieprawidłowy login lub hasło.");

            await PreparePageAsync();
            return Page();
        }

        // CAPTCHA
        if (!await ValidateAndConsumeCaptchaAsync())
        {
            await LogEventAsync(
                "CaptchaFailure",
                "Nieprawidłowa lub wygasła CAPTCHA podczas logowania.",
                "Failure");

            ModelState.AddModelError(
                string.Empty,
                "Nieprawidłowa lub wygasła CAPTCHA. Spróbuj ponownie.");

            await PreparePageAsync();
            return Page();
        }

        // Ustawienia bezpieczeństwa.
        var settings = await _context.LoginSecuritySettings
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == 1);

        if (settings == null)
        {
            _logger.LogError("Login security settings not found.");

            ModelState.AddModelError(
                string.Empty,
                "Nie można obecnie przetworzyć logowania.");

            await PreparePageAsync();
            return Page();
        }

        var user = await _userManager.FindByEmailAsync(Input.Email);

        if (user == null)
        {
            await LogFailedLoginAndCheckAlertAsync(
                "Nieudana próba logowania. Konto nie istnieje.");

            ModelState.AddModelError(
                string.Empty,
                "Nieprawidłowy login lub hasło.");

            await PreparePageAsync();
            return Page();
        }

        if (!user.IsActive)
        {
            await LogFailedLoginAndCheckAlertAsync(
                "Nieudana próba logowania na nieaktywne konto.",
                user.Email);

            ModelState.AddModelError(
                string.Empty,
                "Nieprawidłowy login lub hasło.");

            await PreparePageAsync();
            return Page();
        }

        if (!user.LockoutEnabled)
        {
            await _userManager.SetLockoutEnabledAsync(user, true);
        }

        // Sprawdzenie aktualnej blokady.
        var currentLockout =
            await _userManager.GetLockoutEndDateAsync(user);

        if (currentLockout.HasValue &&
            currentLockout.Value > DateTimeOffset.UtcNow)
        {
            await LogEventAsync(
                "LoginBlocked",
                "Odrzucono próbę logowania na zablokowane konto.",
                "Failure",
                user.Email);

            ShowLockoutMessage(currentLockout.Value);

            await PreparePageAsync();
            return Page();
        }

        // Weryfikacja hasła bez automatycznego lockout Identity.
        var result = await _signInManager.CheckPasswordSignInAsync(
            user,
            Input.Password,
            lockoutOnFailure: false);

        if (result.Succeeded)
        {
            await _userManager.ResetAccessFailedCountAsync(user);

            await LogEventAsync(
                "Login",
                "Użytkownik zalogował się poprawnie.",
                "Success",
                user.Email);

            _logger.LogInformation("User logged in.");

            await _signInManager.SignInAsync(
                user,
                Input.RememberMe);

            return LocalRedirect(returnUrl);
        }

        if (result.RequiresTwoFactor)
        {
            return RedirectToPage(
                "./LoginWith2fa",
                new
                {
                    ReturnUrl = returnUrl,
                    RememberMe = Input.RememberMe
                });
        }

        if (result.IsLockedOut)
        {
            var lockoutEnd =
                await _userManager.GetLockoutEndDateAsync(user);

            await LogEventAsync(
                "LoginBlocked",
                "Konto jest zablokowane przez mechanizm Identity.",
                "Failure",
                user.Email);

            if (lockoutEnd.HasValue)
                ShowLockoutMessage(lockoutEnd.Value);

            await PreparePageAsync();
            return Page();
        }

        if (result.IsNotAllowed)
        {
            await LogFailedLoginAndCheckAlertAsync(
                "Logowanie zostało odrzucone przez mechanizm Identity.",
                user.Email);

            ModelState.AddModelError(
                string.Empty,
                "Logowanie jest obecnie niedozwolone.");

            await PreparePageAsync();
            return Page();
        }

        // Zwiększenie licznika błędnych prób.
        await _userManager.AccessFailedAsync(user);

        var failedAttempts =
            await _userManager.GetAccessFailedCountAsync(user);

        await LogFailedLoginAndCheckAlertAsync(
            $"Nieudana próba logowania. Liczba błędnych prób: {failedAttempts}.",
            user.Email);

        _logger.LogWarning(
            "Failed login attempt. User: {UserId}, Attempts: {Attempts}",
            user.Id,
            failedAttempts);

        // Blokada po osiągnięciu limitu.
        if (failedAttempts >= settings.MaxFailedLoginAttempts)
        {
            var lockoutEnd = DateTimeOffset.UtcNow.AddMinutes(
                settings.LockoutDurationMinutes);

            await _userManager.SetLockoutEndDateAsync(
                user,
                lockoutEnd);

            await _userManager.ResetAccessFailedCountAsync(user);

            await LogEventAsync(
                "AccountLocked",
                $"Konto zablokowano po osiągnięciu limitu {settings.MaxFailedLoginAttempts} błędnych prób.",
                "Success",
                user.Email);

            _logger.LogWarning(
                "Account locked after reaching failed login limit. User: {UserId}",
                user.Id);

            ShowLockoutMessage(lockoutEnd);

            await PreparePageAsync();
            return Page();
        }

        ModelState.AddModelError(
            string.Empty,
            "Nieprawidłowy login lub hasło.");

        await PreparePageAsync();
        return Page();
    }

    private void ShowLockoutMessage(DateTimeOffset lockoutEnd)
    {
        var remaining = lockoutEnd - DateTimeOffset.UtcNow;

        if (remaining <= TimeSpan.Zero)
            return;

        string time = string.Format(
            "{0:D2}:{1:D2}",
            (int)remaining.TotalMinutes,
            remaining.Seconds);

        ModelState.AddModelError(
            string.Empty,
            $"Konto zostało tymczasowo zablokowane. " +
            $"Pozostały czas blokady: {time}.");
    }
}
