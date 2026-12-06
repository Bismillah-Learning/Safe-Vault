using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Safe_Vault;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();
builder.Services.AddAntiforgery(options => options.Cookie.SecurePolicy = CookieSecurePolicy.Always);
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Events.OnRedirectToAccessDenied = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
    });
builder.Services.AddAuthorization();
builder.Services.Configure<PasswordHasherOptions>(options => options.IterationCount = 210_000);
builder.Services.AddSingleton<IPasswordHasher<string>, PasswordHasher<string>>();
builder.Services.AddSingleton(services => new UserStore(
    services.GetRequiredService<IConfiguration>()["SafeVault:DatabasePath"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "safevault.db")));

var app = builder.Build();
var users = app.Services.GetRequiredService<UserStore>();
users.Initialize();

var adminPassword = app.Configuration["SafeVault:AdminPassword"];
if (adminPassword is not null && users.Find("admin") is null)
{
    if (!User.IsValidPassword(adminPassword))
        throw new InvalidOperationException("The admin password must contain 12 to 128 characters and cannot be blank.");

    var hasher = app.Services.GetRequiredService<IPasswordHasher<string>>();
    users.Add(new User("admin", "admin@example.test", hasher.HashPassword("admin", adminPassword), "Admin"));
}

if (!app.Environment.IsDevelopment())
    app.UseHsts();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapRazorPages();
app.MapGet("/admin", () => Results.Text("Admin dashboard"))
    .RequireAuthorization(policy => policy.RequireRole("Admin"));

app.Run();

public partial class Program { }
