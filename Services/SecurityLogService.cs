
using Org.BouncyCastle.Crypto.Digests;
using System.Text;
using System.Text.Json;
using CYBP.Models;

namespace CYBP.Services;

public class SecurityLogService
{
    private readonly string _filePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private readonly JsonSerializerOptions _jsonOptions = new()
    {
        WriteIndented = true
    };

    public SecurityLogService(IWebHostEnvironment environment)
    {
        var directory = Path.Combine(
            environment.ContentRootPath,
            "App_Data"
        );

        Directory.CreateDirectory(directory);

        _filePath = Path.Combine(
            directory,
            "security-log.json"
        );
    }

    // Dodawanie nowego zdarzenia
    public async Task AddAsync(SecurityLogEntry entry)
    {
        await _lock.WaitAsync();

        try
        {
            var entries = await ReadInternalAsync();

            // Oczyszczenie danych tekstowych
            entry.User = Clean(entry.User);
            entry.IpAddress = Clean(entry.IpAddress);
            entry.Action = Clean(entry.Action);
            entry.Description = Clean(entry.Description);
            entry.Result = Clean(entry.Result);

            entry.TimestampUtc = DateTime.UtcNow;

            // Powiązanie z poprzednim wpisem
            entry.PreviousHash = entries.Count > 0
                ? entries[^1].Hash
                : null;

            // Obliczenie skrótu SHA3-256
            entry.Hash = CalculateHash(entry);

            entries.Add(entry);

            var json = JsonSerializer.Serialize(
                entries,
                _jsonOptions
            );

            await File.WriteAllTextAsync(
                _filePath,
                json,
                Encoding.UTF8
            );
        }
        finally
        {
            _lock.Release();
        }
    }

    // Odczyt wszystkich zdarzeń
    public async Task<List<SecurityLogEntry>> GetAllAsync()
    {
        await _lock.WaitAsync();

        try
        {
            return await ReadInternalAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    // Wczytanie dziennika z pliku JSON
    private async Task<List<SecurityLogEntry>> ReadInternalAsync()
    {
        if (!File.Exists(_filePath))
        {
            return new List<SecurityLogEntry>();
        }

        var json = await File.ReadAllTextAsync(_filePath);

        return JsonSerializer.Deserialize<List<SecurityLogEntry>>(
            json,
            _jsonOptions
        ) ?? new List<SecurityLogEntry>();
    }

    // Obliczanie skrótu SHA3-256
    private static string CalculateHash(SecurityLogEntry entry)
    {
        var data = JsonSerializer.Serialize(new
        {
            entry.Id,
            entry.User,
            entry.TimestampUtc,
            entry.IpAddress,
            entry.Action,
            entry.Description,
            entry.Result,
            entry.PreviousHash
        });

        var bytes = Encoding.UTF8.GetBytes(data);

        // Przenośna implementacja SHA3-256
        var digest = new Sha3Digest(256);

        digest.BlockUpdate(bytes, 0, bytes.Length);

        var hashBytes = new byte[digest.GetDigestSize()];

        digest.DoFinal(hashBytes, 0);

        return Convert.ToHexString(hashBytes);
    }

    // Ograniczenie ryzyka Log Injection
    private static string Clean(string? value)
    {
        return (value ?? string.Empty)
            .Replace("\r", " ")
            .Replace("\n", " ")
            .Trim();
    }

    // Weryfikacja integralności dziennika
    public async Task<(bool IsValid, int CheckedEntries, int InvalidEntry, string Message)>
        VerifyIntegrityAsync()
    {
        await _lock.WaitAsync();

        try
        {
            // Sprawdzenie istnienia pliku
            if (!File.Exists(_filePath))
            {
                return (
                    true,
                    0,
                    0,
                    "Dziennik nie zawiera jeszcze żadnych wpisów."
                );
            }

            // Odczyt wpisów
            var entries = await ReadInternalAsync();

            string? expectedPreviousHash = null;

            for (int i = 0; i < entries.Count; i++)
            {
                var entry = entries[i];

                // Sprawdzenie poprawności wpisu
                if (entry == null)
                {
                    return (
                        false,
                        i,
                        i + 1,
                        $"Nieprawidłowy wpis nr {i + 1}."
                    );
                }

                // Sprawdzenie powiązania z poprzednim wpisem
                if (!string.Equals(
                    entry.PreviousHash,
                    expectedPreviousHash,
                    StringComparison.OrdinalIgnoreCase))
                {
                    return (
                        false,
                        i + 1,
                        i + 1,
                        $"Nieprawidłowy PreviousHash we wpisie nr {i + 1}."
                    );
                }

                // Ponowne obliczenie SHA3-256
                string calculatedHash = CalculateHash(entry);

                if (string.IsNullOrWhiteSpace(entry.Hash) ||
                    !string.Equals(
                        entry.Hash,
                        calculatedHash,
                        StringComparison.OrdinalIgnoreCase))
                {
                    return (
                        false,
                        i + 1,
                        i + 1,
                        $"Wykryto modyfikację wpisu nr {i + 1}."
                    );
                }

                // Zapamiętanie hash następnego wpisu
                expectedPreviousHash = entry.Hash;
            }

            return (
                true,
                entries.Count,
                0,
                "Integralność dziennika została potwierdzona."
            );
        }
        catch (JsonException)
        {
            return (
                false,
                0,
                -1,
                "Plik dziennika zawiera nieprawidłową strukturę JSON."
            );
        }
        catch (Exception)
        {
            return (
                false,
                0,
                -1,
                "Wystąpił błąd podczas weryfikacji dziennika."
            );
        }
        finally
        {
            _lock.Release();
        }
    }
}
