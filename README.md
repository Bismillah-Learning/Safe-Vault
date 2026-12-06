# SafeVault

SafeVault is a small ASP.NET Core app with registration, login and an admin page. It stores accounts in a local SQLite file.

## Run locally

Use the .NET 11 SDK. Run `dotnet dev-certs https --trust`, then `dotnet run` and open `https://localhost:7199`.

To create the `admin` account, set `SafeVault__AdminPassword` in your shell before starting the app. Use a password of at least 12 characters. SafeVault uses this setting only when the account is first created.

```powershell
$env:SafeVault__AdminPassword = [System.Net.NetworkCredential]::new('', (Read-Host 'Admin password' -AsSecureString)).Password
dotnet run
Remove-Item Env:SafeVault__AdminPassword
```

## Security changes

- SQLite inserts and lookups use bound parameters to prevent SQL injection.
- The forms validate account fields on the server, and Razor HTML-encodes displayed usernames and emails to prevent XSS.
- ASP.NET Core Identity hashes passwords with salted PBKDF2. Login uses a secure, HTTP-only cookie, forms require an antiforgery token, and `/admin` requires the `Admin` role. Registration always assigns the `User` role.

Run `dotnet test tests/SafeVault.Tests.csproj` to check these behaviors against the app and a temporary SQLite database.

GitHub Copilot reviewed the validation, SQL parameters, HTML encoding and role checks. Its review prompted tests for blank, oversized and non-ASCII usernames.
