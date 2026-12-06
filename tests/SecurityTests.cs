using System.Net;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using Safe_Vault;

public class SecurityTests
{
    private const string Password = "sample test password";
    private const string AdminPassword = "separate admin test password";
    private string databasePath = null!;
    private WebApplicationFactory<Program> app = null!;

    [OneTimeSetUp]
    public void StartApp()
    {
        databasePath = Path.Combine(Path.GetTempPath(), $"safevault-{Guid.NewGuid():N}.db");
        app = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SafeVault:DatabasePath"] = databasePath,
                ["SafeVault:AdminPassword"] = AdminPassword
            }));
            builder.ConfigureServices(services => services.AddDataProtection().UseEphemeralDataProtectionProvider());
        });
    }

    [OneTimeTearDown]
    public async Task StopApp()
    {
        await app.DisposeAsync();
        SqliteConnection.ClearAllPools();
        File.Delete(databasePath);
    }

    [TestCase("", "user@example.test", Password)]
    [TestCase("this_username_exceeds_the_maximum_length", "user@example.test", Password)]
    [TestCase("andré", "user@example.test", Password)]
    [TestCase("O'Connor", "user@example.test", Password)]
    [TestCase("<b>name</b>", "user@example.test", Password)]
    [TestCase("valid_user", "<b>email</b>", Password)]
    [TestCase("valid_user", "user@example.test", "short")]
    [TestCase("ADMIN", "user@example.test", Password)]
    public async Task RegistrationRejectsInvalidInput(string username, string email, string password)
    {
        using var client = CreateClient();
        using var response = await PostForm(client, "Register", ("username", username), ("email", email), ("password", password));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("Enter a valid username, email and password."));
    }

    [TestCase("o'connor@example.test", "quoted_email")]
    [TestCase("\"<b>note</b>\"@example.test", "markup_email")]
    public async Task EmailIsStoredLiterallyAndEncodedOnThePage(string email, string username)
    {
        using var client = CreateClient();
        using var registration = await Register(client, username, email);
        Assert.That(registration.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));

        var users = new UserStore(databasePath);
        var user = users.Find(username) ?? throw new AssertionException("The user was not saved.");
        Assert.That(user.Email, Is.EqualTo(email));
        Assert.That(user.PasswordHash, Is.Not.Empty.And.Not.EqualTo(Password));
        Assert.That(users.Find("O'Connor"), Is.Null);

        using var login = await Login(client, username, Password);
        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        var page = await client.GetStringAsync("/");
        Assert.That(page, Does.Contain(HtmlEncoder.Default.Encode(email)));
        Assert.That(page, Does.Not.Contain(email));
    }

    [Test]
    public async Task DuplicateUsernameDoesNotReplaceTheAccount()
    {
        using var client = CreateClient();
        using var registration = await Register(client, "original_user", "original@example.test");
        Assert.That(registration.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        using var duplicate = await Register(client, "ORIGINAL_USER", "other@example.test");
        Assert.That(duplicate.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        Assert.That(new UserStore(databasePath).Find("original_user")?.Email, Is.EqualTo("original@example.test"));
    }

    [Test]
    public async Task LoginRejectsWrongPasswordsAndRequiresAntiforgeryToken()
    {
        using var client = CreateClient();
        using var registration = await Register(client, "login_user", "login@example.test");
        Assert.That(registration.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));

        using var wrongPassword = await Login(client, "login_user", "incorrect password");
        Assert.That(wrongPassword.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "login_user",
            ["password"] = Password
        });
        using var missingToken = await client.PostAsync("/?handler=Login", form);
        Assert.That(missingToken.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task AdminPageRequiresTheAdminRole()
    {
        using var client = CreateClient();
        using var anonymous = await client.GetAsync("/admin");
        Assert.That(anonymous.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        Assert.That(anonymous.Headers.Location?.AbsolutePath, Is.EqualTo("/"));

        using var registration = await PostForm(client, "Register", ("username", "regular_user"),
            ("email", "regular@example.test"), ("password", Password), ("role", "Admin"));
        Assert.That(registration.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        using var login = await Login(client, "regular_user", Password);
        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        using var forbidden = await client.GetAsync("/admin");
        Assert.That(forbidden.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));

        using var admin = CreateClient();
        using var adminLogin = await Login(admin, "admin", AdminPassword);
        Assert.That(adminLogin.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        var cookie = adminLogin.Headers.GetValues("Set-Cookie").Single();
        Assert.That(cookie, Does.Contain("; secure").And.Contain("; httponly").IgnoreCase);
        Assert.That(await admin.GetStringAsync("/admin"), Is.EqualTo("Admin dashboard"));

        using var logout = await PostForm(admin, "Logout");
        Assert.That(logout.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
        using var loggedOut = await admin.GetAsync("/admin");
        Assert.That(loggedOut.StatusCode, Is.EqualTo(HttpStatusCode.Redirect));
    }

    private HttpClient CreateClient() => app.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false
    });

    private static Task<HttpResponseMessage> Register(HttpClient client, string username, string email) =>
        PostForm(client, "Register", ("username", username), ("email", email), ("password", Password));

    private static Task<HttpResponseMessage> Login(HttpClient client, string username, string password) =>
        PostForm(client, "Login", ("username", username), ("password", password));

    private static async Task<HttpResponseMessage> PostForm(HttpClient client, string handler, params (string Key, string Value)[] values)
    {
        var page = await client.GetStringAsync("/");
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        Assert.That(token, Is.Not.Empty);
        var fields = values.ToDictionary(pair => pair.Key, pair => pair.Value);
        fields["__RequestVerificationToken"] = WebUtility.HtmlDecode(token);
        using var form = new FormUrlEncodedContent(fields);
        return await client.PostAsync($"/?handler={handler}", form);
    }
}
