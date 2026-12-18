using AuthService.Domain;
using AuthService.Services;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Text;

namespace AuthService.Tests.Unit.Services;

// Unit tests for the claims and signature checks other services depend on.
[TestClass]
public class JwtServiceEdgeCaseTests
{
    private const string Secret = "FitLife-Test-Secret-Key-For-Unit-Testing-Only";
    private readonly JwtService _service = new("fitlife-auth", Secret);
    private readonly User _member = new("65a000000000000000000001", "m@fitlife.dk", "hash", Role.Member, "507f1f77bcf86cd799439011");

    private static JwtSecurityToken Read(string token) => new JwtSecurityTokenHandler().ReadJwtToken(token);

    [TestMethod]
    public void Token_ShouldContainSubjectAndEmail()
    {
        var token = Read(_service.GenerateToken(_member));

        Assert.AreEqual("65a000000000000000000001", token.Claims.First(c => c.Type == "sub").Value);
        Assert.AreEqual("m@fitlife.dk", token.Claims.First(c => c.Type == "email").Value);
    }

    [TestMethod]
    public void Token_ShouldUseHs256()
    {
        Assert.AreEqual(SecurityAlgorithms.HmacSha256, Read(_service.GenerateToken(_member)).Header.Alg);
    }

    [TestMethod]
    public void Token_ShouldNotContainPasswordHash()
    {
        var token = Read(_service.GenerateToken(_member));

        Assert.IsFalse(token.Claims.Any(c => c.Value == "hash"));
    }

    [TestMethod]
    public void Token_SignedWithOtherSecret_ShouldFailValidation()
    {
        var token = new JwtService("fitlife-auth", "Another-Secret-Key-That-Is-Long-Enough-123").GenerateToken(_member);

        Assert.ThrowsExactly<SecurityTokenSignatureKeyNotFoundException>(() => Validate(token));
    }

    [TestMethod]
    public void Token_WithWrongIssuer_ShouldFailValidation()
    {
        var token = new JwtService("someone-else", Secret).GenerateToken(_member);

        Assert.ThrowsExactly<SecurityTokenInvalidIssuerException>(() => Validate(token));
    }

    [TestMethod]
    public void Trainer_ShouldGetTrainerRoleAndNoMemberId()
    {
        var trainer = new User("65a000000000000000000002", "t@fitlife.dk", "hash", Role.Trainer, null);

        var token = Read(_service.GenerateToken(trainer));

        Assert.AreEqual("Trainer", token.Claims.First(c => c.Type == "role").Value);
        Assert.IsFalse(token.Claims.Any(c => c.Type == "memberId"));
    }

    private static void Validate(string token) =>
        new JwtSecurityTokenHandler().ValidateToken(token, new TokenValidationParameters
        {
            ValidIssuer = "fitlife-auth",
            ValidAudience = "fitlife-api",
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Secret))
        }, out _);
}
