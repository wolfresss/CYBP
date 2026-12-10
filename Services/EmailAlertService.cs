
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace CYBP.Services;

public class EmailAlertService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<EmailAlertService> _logger;

    public EmailAlertService(
        IConfiguration configuration,
        ILogger<EmailAlertService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public async Task SendAlertAsync(string subject, string message)
    {
        var smtpServer = _configuration["Email:SmtpServer"];
        var port = _configuration.GetValue<int>("Email:Port");
        var sender = _configuration["Email:Sender"];
        var username = _configuration["Email:Username"];
        var password = _configuration["Email:Password"];
        var recipient = _configuration["Email:Recipient"];

        if (string.IsNullOrWhiteSpace(recipient))
            recipient = sender;

        if (string.IsNullOrWhiteSpace(smtpServer) ||
            port <= 0 ||
            string.IsNullOrWhiteSpace(sender) ||
            string.IsNullOrWhiteSpace(username) ||
            string.IsNullOrWhiteSpace(password) ||
            string.IsNullOrWhiteSpace(recipient))
        {
            _logger.LogError("Brak wymaganej konfiguracji SMTP.");
            return;
        }

        using var client = new SmtpClient();

        try
        {
            client.Timeout = 30000;

            var email = new MimeMessage();

            email.From.Add(MailboxAddress.Parse(sender));
            email.To.Add(MailboxAddress.Parse(recipient));
            email.Subject = subject;
            email.Body = new TextPart("plain")
            {
                Text = message
            };

            _logger.LogInformation(
                "SMTP: łączenie z {Server}:{Port}.",
                smtpServer,
                port);

            await client.ConnectAsync(
                smtpServer,
                port,
                SecureSocketOptions.StartTls);

            _logger.LogInformation(
                "SMTP: TLS ustanowiony. Mechanizmy: {Mechanisms}.",
                string.Join(", ", client.AuthenticationMechanisms));

            if (!client.IsConnected || !client.IsSecure)
            {
                throw new InvalidOperationException(
                    "Połączenie SMTP nie jest bezpieczne.");
            }

            // Nie wymuszamy konkretnego mechanizmu.
            // MailKit wybierze odpowiedni mechanizm obsługiwany przez serwer.
            await client.AuthenticateAsync(username, password);

            _logger.LogInformation(
                "SMTP: uwierzytelnianie zakończone.");

            await client.SendAsync(email);

            _logger.LogInformation(
                "SMTP: wiadomość wysłana. Temat: {Subject}.",
                subject);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Nie udało się wysłać alertu e-mail.");

            Console.WriteLine(ex);
        }
        finally
        {
            if (client.IsConnected)
            {
                try
                {
                    await client.DisconnectAsync(true);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Błąd podczas rozłączania SMTP.");
                }
            }
        }
    }
}
