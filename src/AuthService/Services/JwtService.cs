using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using AuthService.Domain;

namespace AuthService.Services;

public class JwtService
{
    private readonly string _issuer;
    private readonly string _secret;

    // Receive issuer and secret from Vault through Program.cs
    public JwtService(string issuer, string secret)
    {
        _issuer = issuer;
        _secret = secret;
    }

    // Generate a JWT for an authenticated user
    public string GenerateToken(User user)
    {
        // Add user information to the token
        var claims = new List<Claim>
        {
            new Claim("sub", user.Id),
            new Claim("email", user.Email),
            new Claim("role", user.Role.ToString())
        };

        // Only members receive a memberId claim
        if (user.Role == Role.Member && user.MemberId != null)
        {
            claims.Add(new Claim("memberId", user.MemberId));
        }

        // Convert the secret into a signing key
        var key = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(_secret));

        // Sign the token using HS256
        var credentials = new SigningCredentials(
            key, SecurityAlgorithms.HmacSha256);

        // Create the JWT token
        var token = new JwtSecurityToken(
            issuer: _issuer,                         // Who creates the token
            audience: "fitlife-api",                  // Who accepts the token
            claims: claims,                           // User information
            expires: DateTime.UtcNow.AddMinutes(60),  // Token lifetime
            signingCredentials: credentials          // Token signature
        );

        // Return the generated JWT as a string
        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}