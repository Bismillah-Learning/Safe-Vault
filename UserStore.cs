using System.Diagnostics.CodeAnalysis;
using Microsoft.Data.Sqlite;

namespace Safe_Vault;

public record User(string Username, string Email, string PasswordHash, string Role)
{
    public static bool IsValidPassword([NotNullWhen(true)] string? password) =>
        password is { Length: >= 12 and <= 128 } && !string.IsNullOrWhiteSpace(password);
}

public sealed class UserStore(string databasePath)
{
    private readonly string connectionString = new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString();

    public void Initialize()
    {
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Users (
                Username TEXT PRIMARY KEY COLLATE NOCASE NOT NULL,
                Email TEXT NOT NULL,
                PasswordHash TEXT NOT NULL,
                Role TEXT NOT NULL CHECK (Role IN ('User', 'Admin'))
            )
            """;
        command.ExecuteNonQuery();
    }

    public bool Add(User user)
    {
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Users (Username, Email, PasswordHash, Role)
            VALUES ($username, $email, $passwordHash, $role)
            ON CONFLICT (Username) DO NOTHING
            """;
        command.Parameters.AddWithValue("$username", user.Username);
        command.Parameters.AddWithValue("$email", user.Email);
        command.Parameters.AddWithValue("$passwordHash", user.PasswordHash);
        command.Parameters.AddWithValue("$role", user.Role);
        return command.ExecuteNonQuery() == 1;
    }

    public User? Find(string username)
    {
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Username, Email, PasswordHash, Role FROM Users WHERE Username = $username";
        command.Parameters.AddWithValue("$username", username);
        using var reader = command.ExecuteReader();
        return reader.Read()
            ? new User(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3))
            : null;
    }
}
