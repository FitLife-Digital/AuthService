using System.Net.Mail;
using MongoDB.Bson;

namespace AuthService.Domain;

public class User
{
    public string Id { get; private set; }
    public string Email { get; private set; }
    public string PasswordHash { get; private set; }
    public Role Role { get; private set; }
    public string? MemberId { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public User(string id, string email, string passwordHash,
        Role role, string? memberId)
    {
        if (!MailAddress.TryCreate(email, out _))
            throw new ArgumentException("Invalid email.");

        if (string.IsNullOrWhiteSpace(passwordHash))
            throw new ArgumentException("Password hash is required.");

        if (!Enum.IsDefined(role))
            throw new ArgumentException("Invalid role.");

        if (role == Role.Member &&
            !ObjectId.TryParse(memberId, out _))
            throw new ArgumentException("Valid member ID is required.");

        Id = id;
        Email = email;
        PasswordHash = passwordHash;
        Role = role;
        MemberId = role == Role.Member ? memberId : null;
        CreatedAt = DateTime.UtcNow;
    }
}