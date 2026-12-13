using AuthService.Domain;
using AuthService.Repositories;
using MongoDB.Bson;
using System.Text;

namespace AuthService.Services;

public class AdminSeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        // Read admin credentials from environment variables
        var email = Environment.GetEnvironmentVariable("ADMIN_EMAIL");
        var password = Environment.GetEnvironmentVariable("ADMIN_PASSWORD");

        // Skip if credentials are not provided
        if (string.IsNullOrWhiteSpace(email) ||
            string.IsNullOrWhiteSpace(password))
            return;

        // Validate password length
        if (password.Length < 8 ||
            Encoding.UTF8.GetByteCount(password) > 72)
        {
            throw new InvalidOperationException(
                "Invalid admin password length.");
        }

        // Access the required services
        using var scope = services.CreateScope();

        var repository = scope.ServiceProvider
            .GetRequiredService<IUserRepository>();

        var passwordService = scope.ServiceProvider
            .GetRequiredService<PasswordService>();

        // Prevent duplicate accounts
        var existingUser = await repository.GetByEmailAsync(email);

        if (existingUser != null)
            return;

        // Hash the admin password
        var passwordHash = passwordService.HashPassword(password);

        // Create the admin account
        var admin = new User(
            ObjectId.GenerateNewId().ToString(),
            email,
            passwordHash,
            Role.Admin,
            null
        );

        // Save admin in MongoDB
        await repository.CreateAsync(admin);

        Console.WriteLine("Admin account created successfully.");
    }
}