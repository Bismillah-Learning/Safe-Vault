using System.Net.Mail;
using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Safe_Vault.Pages;

[ResponseCache(Location = ResponseCacheLocation.None, NoStore = true)]
public class IndexModel(UserStore users, IPasswordHasher<string> passwords) : PageModel
{
    private static readonly Regex UsernamePattern = new(@"\A[A-Za-z0-9_]{3,32}\z");

    public string? Error { get; private set; }

    public IActionResult OnPostRegister([FromForm] string? username, [FromForm] string? email, [FromForm] string? password)
    {
        email = email?.Trim();
        if (username is null || !UsernamePattern.IsMatch(username) ||
            username.Equals("admin", StringComparison.OrdinalIgnoreCase) ||
            email is not { Length: <= 254 } || email.Any(char.IsControl) ||
            !MailAddress.TryCreate(email, out var address) || address.Address != email ||
            !Safe_Vault.User.IsValidPassword(password))
        {
            return ShowError(400, "Enter a valid username, email and password.");
        }

        var user = new Safe_Vault.User(username, email, passwords.HashPassword(username, password), "User");
        return users.Add(user) ? RedirectToPage() : ShowError(409, "This username is already taken.");
    }

    public async Task<IActionResult> OnPostLoginAsync([FromForm] string? username, [FromForm] string? password)
    {
        if (username is null || !UsernamePattern.IsMatch(username) || !Safe_Vault.User.IsValidPassword(password))
            return ShowError(401, "Invalid username or password.");

        var user = users.Find(username);
        if (user is null || passwords.VerifyHashedPassword(user.Username, user.PasswordHash, password) == PasswordVerificationResult.Failed)
            return ShowError(401, "Invalid username or password.");

        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Email, user.Email),
            new Claim(ClaimTypes.Role, user.Role)
        }, CookieAuthenticationDefaults.AuthenticationScheme);

        await HttpContext.SignInAsync(new ClaimsPrincipal(identity));
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostLogoutAsync()
    {
        await HttpContext.SignOutAsync();
        return RedirectToPage();
    }

    private IActionResult ShowError(int statusCode, string message)
    {
        Response.StatusCode = statusCode;
        Error = message;
        return Page();
    }
}
