using System.ComponentModel.DataAnnotations;

namespace CYBP.Models;

public class AdminLoginSecurityViewModel
{
    [Range(1, 20, ErrorMessage = "Limit musi wynosić od 1 do 20.")]
    [Display(Name = "Maksymalna liczba błędnych prób")]
    public int MaxFailedLoginAttempts { get; set; }
}