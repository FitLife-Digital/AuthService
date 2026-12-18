using AuthService.Services;

namespace AuthService.Tests.Unit.Services;

// Unit tests for BCrypt hashing behaviour that the login flow relies on.
[TestClass]
public class PasswordServiceEdgeCaseTests
{
    private readonly PasswordService _service = new();

    [TestMethod]
    public void SamePassword_ShouldProduceDifferentHashes()
    {
        Assert.AreNotEqual(_service.HashPassword("Password123!"), _service.HashPassword("Password123!"));
    }

    [TestMethod]
    public void Hash_ShouldBeBCryptFormat()
    {
        StringAssert.StartsWith(_service.HashPassword("Password123!"), "$2");
    }

    [TestMethod]
    public void Verify_ShouldBeCaseSensitive()
    {
        var hash = _service.HashPassword("Password123!");

        Assert.IsFalse(_service.VerifyPassword("password123!", hash));
    }

    [TestMethod]
    public void Verify_UnicodePassword_ShouldWork()
    {
        var hash = _service.HashPassword("Rødgrød-med-fløde1");

        Assert.IsTrue(_service.VerifyPassword("Rødgrød-med-fløde1", hash));
    }
}
