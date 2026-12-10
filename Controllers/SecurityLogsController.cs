
using CYBP.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System;
using System.Linq;
using System.Threading.Tasks;
using System.Text;
using System.Text.Json;

namespace CYBP.Controllers;

[Authorize(Roles = "Administrator,Audytor")]
public class SecurityLogsController : Controller
{
    private readonly SecurityLogService _securityLog;

    public SecurityLogsController(SecurityLogService securityLog)
    {
        _securityLog = securityLog;
    }

    [HttpPost]
    [Authorize(Roles = "Administrator")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> VerifyIntegrity()
    {
        var result = await _securityLog.VerifyIntegrityAsync();

        TempData["IntegrityIsValid"] = result.IsValid;
        TempData["IntegrityCheckedEntries"] = result.CheckedEntries;
        TempData["IntegrityInvalidEntry"] = result.InvalidEntry;
        TempData["IntegrityMessage"] = result.Message;

        // Zapis informacji o wykonaniu kontroli.
        await _securityLog.AddAsync(new CYBP.Models.SecurityLogEntry
        {
            User = User.Identity?.Name ?? "Administrator",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            Action = "SecurityLogIntegrityCheck",
            Description = "Przeprowadzono weryfikację integralności dziennika bezpieczeństwa.",
            Result = result.IsValid ? "Success" : "Failure"
        });

        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var logs = await _securityLog.GetAllAsync();

        var sortedLogs = logs
            .OrderByDescending(x => x.TimestampUtc)
            .ToList();

        ViewBag.LogCount = logs.Count;
        ViewBag.DisplayedLogCount = sortedLogs.Count;

        ViewBag.UserFilter = "";
        ViewBag.ActionFilter = "";
        ViewBag.DateFrom = "";
        ViewBag.DateTo = "";

        ViewBag.Actions = logs
            .Select(x => x.Action)
            .Distinct()
            .OrderBy(x => x)
            .ToList();

        return View(sortedLogs);
    }

    [HttpGet]
    [HttpGet]
    public async Task<IActionResult> Filter()
    {
        // Bezpośredni odczyt parametrów z adresu URL.
        string user = Request.Query["user"].ToString();
        string action = Request.Query["action"].ToString();
        string dateFromString = Request.Query["dateFrom"].ToString();
        string dateToString = Request.Query["dateTo"].ToString();

        DateTime? dateFrom = null;
        DateTime? dateTo = null;

        if (DateTime.TryParse(dateFromString, out var parsedFrom))
        {
            dateFrom = parsedFrom;
        }

        if (DateTime.TryParse(dateToString, out var parsedTo))
        {
            dateTo = parsedTo;
        }

        // Diagnostyka.
        ViewBag.DebugUser = string.IsNullOrWhiteSpace(user) ? "(puste)" : user;
        ViewBag.DebugAction = string.IsNullOrWhiteSpace(action) ? "(puste)" : action;
        ViewBag.DebugDateFrom = dateFromString == "" ? "(puste)" : dateFromString;
        ViewBag.DebugDateTo = dateToString == "" ? "(puste)" : dateToString;

        // Pobranie wszystkich wpisów.
        var allLogs = await _securityLog.GetAllAsync();

        var logs = allLogs.AsEnumerable();

        // Filtr użytkownika.
        if (!string.IsNullOrWhiteSpace(user))
        {
            logs = logs.Where(x =>
                !string.IsNullOrWhiteSpace(x.User) &&
                x.User.Contains(
                    user.Trim(),
                    StringComparison.OrdinalIgnoreCase));
        }

        // Filtr rodzaju zdarzenia.
        if (!string.IsNullOrWhiteSpace(action))
        {
            logs = logs.Where(x =>
                string.Equals(
                    x.Action,
                    action,
                    StringComparison.OrdinalIgnoreCase));
        }

        // Filtr daty początkowej.
        if (dateFrom.HasValue)
        {
            logs = logs.Where(x =>
                x.TimestampUtc.Date >= dateFrom.Value.Date);
        }

        // Filtr daty końcowej.
        if (dateTo.HasValue)
        {
            logs = logs.Where(x =>
                x.TimestampUtc.Date <= dateTo.Value.Date);
        }

        var filteredLogs = logs
            .OrderByDescending(x => x.TimestampUtc)
            .ToList();

        ViewBag.LogCount = allLogs.Count;
        ViewBag.DisplayedLogCount = filteredLogs.Count;

        ViewBag.UserFilter = user;
        ViewBag.ActionFilter = action;
        ViewBag.DateFrom = dateFromString;
        ViewBag.DateTo = dateToString;

        ViewBag.Actions = allLogs
            .Select(x => x.Action)
            .Distinct()
            .OrderBy(x => x)
            .ToList();

        return View("Index", filteredLogs);
    }

    [HttpGet]
    public async Task<IActionResult> Export()
    {
        var logs = await _securityLog.GetAllAsync();

        var sortedLogs = logs
            .OrderByDescending(x => x.TimestampUtc)
            .ToList();

        var json = JsonSerializer.Serialize(
            sortedLogs,
            new JsonSerializerOptions
            {
                WriteIndented = true
            });

        return File(
            Encoding.UTF8.GetBytes(json),
            "application/json",
            $"security-log-{DateTime.UtcNow:yyyyMMdd-HHmmss}.json");
    }
}
