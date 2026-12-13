using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using AuthService.Domain;

namespace AuthService.Dtos;

// Request data for logging in
// Reject JSON properties that are not defined in the DTO
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class LoginRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    [MinLength(8)]
    public string Password { get; set; } = string.Empty;
}

// Request data for creating a user account
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class CreateUserRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    [MinLength(8)]
    public string Password { get; set; } = string.Empty;

    [Required]
    public Role? Role { get; set; }

    // Validate the MongoDB member ID format
    [RegularExpression("^[a-f0-9]{24}$")]
    public string? MemberId { get; set; }
}

// Response containing the JWT token
public class TokenResponse
{
    public string AccessToken { get; set; } = string.Empty;
    public string TokenType { get; set; } = "Bearer";
    public int ExpiresIn { get; set; } = 3600;
}

// User information returned without password hash
public class UserResponse
{
    public string Id { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public Role Role { get; set; }
    public string? MemberId { get; set; }
    public DateTime CreatedAt { get; set; }
}