
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace CYBP.Services;

public class LoginCaptchaService
{
    private readonly IDataProtector _protector;

    public LoginCaptchaService(IDataProtectionProvider provider)
    {
        _protector = provider.CreateProtector(
            "CYBP.LoginCaptcha.Answer.v1");
    }

    public (string Question, string ProtectedAnswer) Generate()
    {
        if (RandomNumberGenerator.GetInt32(2) == 0)
            return GenerateNumberSequence();

        return GenerateLetterSequence();
    }

    private (string Question, string ProtectedAnswer)
        GenerateNumberSequence()
    {
        int start = RandomNumberGenerator.GetInt32(1, 10);
        int step = RandomNumberGenerator.GetInt32(2, 6);
        int missing = RandomNumberGenerator.GetInt32(1, 4);

        var numbers = Enumerable.Range(0, 5)
            .Select(i => start + i * step)
            .ToArray();

        string answer = numbers[missing].ToString();
        numbers[missing] = 0;

        string[] display = numbers
            .Select((n, i) => i == missing ? "?" : n.ToString())
            .ToArray();

        string question = string.Join(", ", display);

        return (question, _protector.Protect(answer));
    }

    private (string Question, string ProtectedAnswer)
        GenerateLetterSequence()
    {
        int start = RandomNumberGenerator.GetInt32(0, 10);
        int step = RandomNumberGenerator.GetInt32(1, 4);
        int missing = RandomNumberGenerator.GetInt32(1, 4);

        var letters = Enumerable.Range(0, 5)
            .Select(i => (char)('A' + start + i * step))
            .ToArray();

        string answer = letters[missing].ToString();
        letters[missing] = '?';

        string question = string.Join(", ", letters);

        return (question, _protector.Protect(answer));
    }

    public bool Validate(string protectedAnswer, string? userAnswer)
    {
        if (string.IsNullOrWhiteSpace(userAnswer))
            return false;

        try
        {
            string correctAnswer = _protector.Unprotect(protectedAnswer);

            return string.Equals(
                correctAnswer,
                userAnswer.Trim(),
                StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}
