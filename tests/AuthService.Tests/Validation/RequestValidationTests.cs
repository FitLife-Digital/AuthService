using AuthService.Domain;
using AuthService.Dtos;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace AuthService.Tests.Validation;

// Validation tests: DataAnnotations on the request DTOs (applied by
// [ApiController] before the action runs) and the strict JSON contract.
[TestClass]
public class RequestValidationTests
{
    private static List<ValidationResult> Validate(object model)
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(model, new ValidationContext(model), results, true);
        return results;
    }

    private static bool Fails(object model, string property) => Validate(model).Any(r => r.MemberNames.Contains(property));

    [TestMethod]
    public void Login_Valid_ShouldPass()
    {
        Assert.IsEmpty(Validate(new LoginRequest { Email = "a@fitlife.dk", Password = "Password123!" }));
    }

    [TestMethod]
    public void Login_InvalidEmail_ShouldFail()
    {
        Assert.IsTrue(Fails(new LoginRequest { Email = "nope", Password = "Password123!" }, "Email"));
    }

    [TestMethod]
    public void Login_PasswordShorterThan8_ShouldFail()
    {
        Assert.IsTrue(Fails(new LoginRequest { Email = "a@fitlife.dk", Password = "short" }, "Password"));
    }

    [TestMethod]
    public void CreateUser_MissingRole_ShouldFail()
    {
        Assert.IsTrue(Fails(new CreateUserRequest { Email = "a@fitlife.dk", Password = "Password123!" }, "Role"));
    }

    [TestMethod]
    [DataRow("507F1F77BCF86CD799439011")]
    [DataRow("507f1f77bcf86cd79943901")]
    [DataRow("member-1")]
    public void CreateUser_MemberIdNotLowercaseObjectId_ShouldFail(string memberId)
    {
        var request = new CreateUserRequest { Email = "a@fitlife.dk", Password = "Password123!", Role = Role.Member, MemberId = memberId };

        Assert.IsTrue(Fails(request, "MemberId"));
    }

    [TestMethod]
    public void CreateUser_ValidMember_ShouldPass()
    {
        var request = new CreateUserRequest { Email = "a@fitlife.dk", Password = "Password123!", Role = Role.Member, MemberId = "507f1f77bcf86cd799439011" };

        Assert.IsEmpty(Validate(request));
    }

    [TestMethod]
    public void LoginJson_WithUnknownProperty_ShouldBeRejected()
    {
        const string json = """{"email":"a@fitlife.dk","password":"Password123!","role":"Admin"}""";

        Assert.ThrowsExactly<JsonException>(() => JsonSerializer.Deserialize<LoginRequest>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    }

    [TestMethod]
    public void CreateUserJson_WithUnknownProperty_ShouldBeRejected()
    {
        const string json = """{"email":"a@fitlife.dk","password":"Password123!","role":0,"isAdmin":true}""";

        Assert.ThrowsExactly<JsonException>(() => JsonSerializer.Deserialize<CreateUserRequest>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
    }

    [TestMethod]
    public void UserResponse_ShouldNotExposePasswordHash()
    {
        Assert.IsNull(typeof(UserResponse).GetProperty("PasswordHash"));
    }
}
