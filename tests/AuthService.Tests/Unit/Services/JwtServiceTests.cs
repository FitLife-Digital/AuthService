using AuthService.Domain;
using AuthService.Services;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;
using MongoDB.Bson;
using System.Text;

namespace AuthService.Tests.Unit.Services;

[TestClass]
public class JwtServiceTests
{
    // Test credentials only - not real Vault credentials
    private readonly JwtService _jwtService = new JwtService(
        "fitlife-auth",
        "FitLife-Test-Secret-Key-For-Unit-Testing-Only"
    );

    // Test 1: Check that a JWT token is generated
    [TestMethod]
    public void GenerateToken_ShouldReturnToken()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        Assert.IsFalse(string.IsNullOrWhiteSpace(token));
    }

    // Test 2: Check that the token contains the correct role
    [TestMethod]
    public void GenerateToken_ShouldContainCorrectRole()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        var jwt = new JwtSecurityTokenHandler()
            .ReadJwtToken(token);

        var role = jwt.Claims
            .First(c => c.Type == "role").Value;

        Assert.AreEqual("Admin", role);
    }

    // Test 3: Check that members receive a memberId claim
    [TestMethod]
    public void GenerateToken_MemberShouldContainMemberId()
    {
        var memberId = ObjectId.GenerateNewId().ToString();

        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "member@fitlife.dk",
            "testHash",
            Role.Member,
            memberId
        );

        var token = _jwtService.GenerateToken(user);

        var jwt = new JwtSecurityTokenHandler()
            .ReadJwtToken(token);

        var claim = jwt.Claims
            .First(c => c.Type == "memberId").Value;

        Assert.AreEqual(memberId, claim);
    }

    // Test 4: Check that admins do not receive a memberId claim
    [TestMethod]
    public void GenerateToken_AdminShouldNotContainMemberId()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        var jwt = new JwtSecurityTokenHandler()
            .ReadJwtToken(token);

        Assert.IsFalse(
            jwt.Claims.Any(c => c.Type == "memberId"));
    }

    // Test 5: Check that the issuer and audience are correct
    [TestMethod]
    public void GenerateToken_ShouldContainIssuerAndAudience()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        var jwt = new JwtSecurityTokenHandler()
            .ReadJwtToken(token);

        Assert.AreEqual("fitlife-auth", jwt.Issuer);
        Assert.IsTrue(jwt.Audiences.Contains("fitlife-api"));
    }

    // Test 6: Check that the token expires after 60 minutes
    [TestMethod]
    public void GenerateToken_ShouldExpireAfter60Minutes()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        var jwt = new JwtSecurityTokenHandler()
            .ReadJwtToken(token);

        var minutes = (jwt.ValidTo - DateTime.UtcNow)
            .TotalMinutes;

        Assert.IsTrue(minutes >= 59 && minutes <= 60);
    }

    // Test 7: Check that the JWT has a valid signature
    [TestMethod]
    public void GenerateToken_ShouldHaveValidSignature()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        var token = _jwtService.GenerateToken(user);

        // Configure JWT validation rules
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,

            ValidIssuer = "fitlife-auth",
            ValidAudience = "fitlife-api",

            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(
                    "FitLife-Test-Secret-Key-For-Unit-Testing-Only"))
        };

        // Validate the generated token
        var principal = new JwtSecurityTokenHandler()
            .ValidateToken(token, parameters, out _);

        Assert.IsNotNull(principal);
    }
}